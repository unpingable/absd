extern crate std;
use super::*;
use crate::bind_plan::{
    Acpi, Caps, ContainCheck, Decision, Entry, Firmware, Ivrs, Snapshot, TABLE, plan, render,
    render_records,
};
use crate::dma_policy;
use std::string::String;
use std::vec::Vec;

fn source(name: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

fn at(bus: u8, device: u8, function: u8) -> Function {
    Function {
        bus,
        device,
        function,
    }
}

fn function(place: (u8, u8, u8), vendor: u16, id: u16, class: u32) -> PciFunction {
    PciFunction {
        at: at(place.0, place.1, place.2),
        vendor,
        device: id,
        class,
        header: if class >> 8 == 0x0604 { 1 } else { 0 },
        subsystem: 0,
        bus_master_as_found: false,
        caps: Caps::Read {
            msi: true,
            msix: true,
            msi_capable: 0,
        },
        contain: ContainCheck::Unchecked,
    }
}

fn fw(mut f: PciFunction) -> PciFunction {
    f.bus_master_as_found = true;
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

const QEMU: Platform = Platform {
    firmware: Firmware::Bios,
    hypervisor: true,
    serial: true,
    ..BARE
};

const AMD: Platform = Platform {
    ivrs: Ivrs::Valid,
    ..BARE
};

/// A machine holding one device of every driver in the table, physical
/// identities where the driver has one, plus a bridge, a display left
/// bus-mastering and a second NVMe controller.
fn physical() -> Vec<PciFunction> {
    std::vec![
        function((0, 0, 0), 0x8086, 0x5904, 0x060000),
        fw(function((0, 2, 0), 0x8086, 0x5916, 0x030000)),
        fw(function((0, 0x14, 0), 0x8086, 0x9d2f, 0x0c0330)),
        fw(function((0, 0x17, 0), 0x8086, 0x9d03, 0x010601)),
        fw(function((0, 0x1c, 0), 0x8086, 0x9d10, 0x060400)),
        function((0, 0x1f, 6), 0x8086, 0x15b7, 0x020000),
        function((1, 0, 0), 0x10ec, 0x8125, 0x020000),
        function((2, 0, 0), 0x8086, 0x100e, 0x020000),
        fw(function((4, 0, 0), 0x144d, 0xa808, 0x010802)),
        function((5, 0, 0), 0x15b7, 0x5006, 0x010802),
        function((6, 0, 0), 0x1af4, 0x1042, 0x010000),
        function((6, 1, 0), 0x1af4, 0x1059, 0x040100),
        function((7, 1, 1), 0x8086, 0x7010, 0x010180),
        function((8, 0, 0), 0x8086, 0x2822, 0x010400),
    ]
}

/// QEMU's identities for the same drivers.
fn emulated() -> Vec<PciFunction> {
    let mut ahci = function((0, 0x1f, 2), 0x8086, 0x2922, 0x010601);
    ahci.subsystem = 0x1100_1af4;
    std::vec![
        function((0, 0, 0), 0x8086, 0x29c0, 0x060000),
        function((0, 1, 1), 0x8086, 0x7010, 0x010180),
        function((0, 2, 0), 0x8086, 0x100e, 0x020000),
        function((0, 3, 0), 0x1b36, 0x0010, 0x010802),
        function((0, 4, 0), 0x1b36, 0x000d, 0x0c0330),
        nec((0, 5, 0), 0x1100_1af4),
        function((0, 6, 0), 0x1af4, 0x1042, 0x010000),
        function((0, 7, 0), 0x1af4, 0x1059, 0x040100),
        ahci,
    ]
}

/// `nec-usb-xhci`: a physical part's ID; QEMU's model carries QEMU's
/// subsystem, the part its own.
fn nec(place: (u8, u8, u8), subsystem: u32) -> PciFunction {
    let mut f = function(place, 0x1033, 0x0194, 0x0c0330);
    f.subsystem = subsystem;
    f
}

fn machines() -> Vec<(&'static str, Vec<PciFunction>, Platform)> {
    std::vec![
        ("physical", physical(), BARE),
        ("physical-amd-vi", physical(), AMD),
        ("physical-dmar", physical(), Platform { dmar: true, ..BARE }),
        ("qemu", emulated(), QEMU),
        ("qemu-hidden-hypervisor", emulated(), BARE),
        ("physical-ids-under-hypervisor", physical(), QEMU),
    ]
}

/// The table with the named drivers switched to the planner (`*` for all).
fn switched(drivers: &[&str]) -> &'static [Row] {
    let mut table: Vec<Row> = TABLE.to_vec();
    for row in &mut table {
        row.planner_decides = drivers.contains(&"*") || drivers.contains(&row.driver);
    }
    std::boxed::Box::leak(table.into_boxed_slice())
}

/// Every combination of the two profile words.
const PROFILES: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

fn selections() -> Vec<Vec<Selected<'static>>> {
    let pick = |driver: &'static str, place: (u8, u8, u8)| Selected {
        driver,
        at: at(place.0, place.1, place.2),
    };
    std::vec![
        std::vec![],
        std::vec![pick("nvme", (4, 0, 0))],
        std::vec![pick("nvme", (5, 0, 0)), pick("xhci", (0, 0x14, 0))],
        std::vec![
            pick("e1000", (2, 0, 0)),
            pick("i219", (0, 0x1f, 6)),
            pick("ahci-census", (0, 0x17, 0)),
        ],
    ]
}

/// Every owner a driver arms with, the two outside `DECLARATIONS` included.
fn owners() -> Vec<&'static str> {
    let mut owners: Vec<&'static str> = dma_policy::DECLARATIONS
        .iter()
        .map(|declaration| declaration.owner)
        .collect();
    owners.push(dma_policy::RTL8125_CONTAINED.owner);
    owners.push(dma_policy::UDEV.owner);
    owners.push("edu");
    owners
}

// ---- Step 0: the seam ------------------------------------------------

/// A row whose switch is off is not decided by the planner: whatever the
/// machine, the request, the collection state or the domain state, the
/// seam's answer is `Today`, on which `dma::admit` adds nothing to the
/// decision it took before.
#[test]
fn an_unmigrated_row_is_never_decided_by_the_planner() {
    let table = switched(&[]);
    for (name, functions, platform) in machines() {
        for selected in selections() {
            for (experimental, dev_vm) in PROFILES {
                let facts = Facts {
                    platform,
                    functions: &functions,
                    request: Request {
                        dev_vm,
                        experimental,
                        selected: &selected,
                        disk: crate::disk_select::Disk::Default,
                    },
                };
                for owner in owners() {
                    for function in &functions {
                        for live in [false, true] {
                            for facts in [None, Some(&facts)] {
                                assert_eq!(
                                    consult(table, facts, owner, function.at, live),
                                    Gate::Today,
                                    "{name} {owner}"
                                );
                            }
                        }
                    }
                    assert_eq!(
                        choose(table, Some(&facts), owner, |_, _| panic!("refused")),
                        Choice::Today
                    );
                }
            }
        }
    }
    // An owner with no row (the udev experiment, the AMD-Vi test device) is
    // never the planner's, whatever the switches say.
    let all = switched(&["*"]);
    for owner in ["udev", "edu", "xhci-second"] {
        assert_eq!(consult(all, None, owner, at(0, 0, 0), false), Gate::Today);
    }
}

/// The kernel's seam turns `Today` and `Arm` into "continue with the
/// earlier rule" and only `Refuse` into a refusal, asks only under the
/// recording profile, and follows the containment and requester checks. A textual check of src/dma.rs, which host tests cannot
/// run.
#[test]
fn the_kernel_seam_adds_only_refusals() {
    let dma = source("src/dma.rs");
    assert!(dma.contains(
        "absd_kernel::bind_admit::Gate::Today | absd_kernel::bind_admit::Gate::Arm(_) => Ok(()),"
    ));
    assert!(dma.contains(
        "    if policy == Profile::Enforced {\n        return Ok(());\n    }\n    match crate::bind::gate("
    ));
    // Only a discovered keyboard with live direct-DMA permission can
    // select Recording on a failed contain boot. Both paths still ask
    // arm_check, the planner and the common declaration policy.
    assert!(dma.contains(
        "    let direct =\n        declaration.owner == dma_policy::XHCI.owner && crate::contain::bare_keyboard(function);\n    let policy = if direct {\n        Profile::Recording\n    } else {\n        profile()\n    };"
    ));
    assert!(dma.contains(
        "    let decision = if direct && !contain_latched() && crate::contain::keyboard_holds(function) {\n        Ok(())\n    } else if direct {\n        Err(Refusal::Hold(\"keyboard-translation-unknown\"))\n    } else {\n        gate(function, declaration.owner)\n    }\n    .and_then(|()| crate::contain::arm_check(function).map_err(Refusal::Hold))\n    .and_then(|()| plan_gate(function, declaration.owner, policy))\n    .and_then(|()| dma_policy::admit(policy, &effective, witness));"
    ));
    // One caller of the planner in the seam, and the plan boot and the seam
    // share one collector.
    assert_eq!(dma.matches("crate::bind::gate(").count(), 1);
    assert!(source("src/bind_plan_boot.rs").contains("bind::collect(info, total_size)"));
    assert!(source("src/bind.rs").contains("facts().as_ref(),"));
    assert_eq!(
        source("src/bind.rs")
            .matches("acpi_boot::plan_tables(")
            .count(),
        1
    );
}

fn binds(table: &'static [Row], facts: &Facts<'_>, owner: &str, function: &PciFunction) -> bool {
    let row = bind_plan::row_for_owner(table, owner).unwrap();
    matches!(
        bind_plan::resolve_for(row, function, &facts.platform, &facts.request, table),
        Some(Binding::Bind { .. })
    )
}

/// A migrated row arms when and only when the planner says `Bind` for that
/// driver and function, and every refusal has a name.
#[test]
fn a_migrated_row_arms_exactly_when_the_planner_binds() {
    let table = switched(&["*"]);
    let mut arms = 0;
    let mut refusals = 0;
    for (name, functions, platform) in machines() {
        for selected in selections() {
            for (experimental, dev_vm) in PROFILES {
                let facts = Facts {
                    platform,
                    functions: &functions,
                    request: Request {
                        dev_vm,
                        experimental,
                        selected: &selected,
                        disk: crate::disk_select::Disk::Default,
                    },
                };
                for declaration in dma_policy::DECLARATIONS {
                    let owner = declaration.owner;
                    for function in &functions {
                        let gate = consult(table, Some(&facts), owner, function.at, true);
                        let bind = binds(table, &facts, owner, function);
                        match gate {
                            Gate::Arm(_) => {
                                assert!(bind, "{name} {owner} {:?}", function.at);
                                arms += 1;
                            }
                            Gate::Refuse(why) => {
                                assert!(!bind, "{name} {owner} {:?}", function.at);
                                assert!(!why.name().is_empty());
                                refusals += 1;
                            }
                            Gate::Today => panic!("{name} {owner}: not decided"),
                        }
                    }
                }
            }
        }
    }
    assert!(arms > 20 && refusals > 200, "{arms} {refusals}");
}

/// The cases by name, on the physical machine: nothing uncontained arms
/// without the profile and its own selection.
#[test]
fn physical_devices_arm_only_selected_inside_the_profile() {
    let table = switched(&["*"]);
    let functions = physical();
    let none = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    let gate = |facts: &Facts<'_>, owner, place: (u8, u8, u8)| {
        consult(
            table,
            Some(facts),
            owner,
            at(place.0, place.1, place.2),
            false,
        )
    };
    let not_selected = Gate::Refuse(Why::Plan(Reason::NotSelected));
    assert_eq!(gate(&none, "nvme", (4, 0, 0)), not_selected);
    assert_eq!(gate(&none, "nvme", (5, 0, 0)), not_selected);
    assert_eq!(gate(&none, "e1000", (2, 0, 0)), not_selected);
    assert_eq!(gate(&none, "i219-spt", (0, 0x1f, 6)), not_selected);
    assert_eq!(gate(&none, "ahci-census", (0, 0x17, 0)), not_selected);
    // The laptop's xHCI in this fixture has MSI-X, so it is refused only
    // for not being selected.
    assert_eq!(gate(&none, "xhci", (0, 0x14, 0)), not_selected);
    assert_eq!(
        gate(&none, "ata-bmide", (7, 1, 1)),
        Gate::Refuse(Why::Plan(Reason::VmOnly))
    );
    assert_eq!(
        gate(&none, "virtio-blk", (6, 0, 0)),
        Gate::Refuse(Why::Plan(Reason::VmOnly))
    );
    assert_eq!(
        gate(&none, "rtl8125", (1, 0, 0)),
        Gate::Refuse(Why::Plan(Reason::NeedsContainment))
    );
    // P2: the AHCI is offered by selection, as the NVMe.
    assert_eq!(gate(&none, "ahci", (0, 0x17, 0)), not_selected);
    // A driver asking about a function that is not its own.
    assert_eq!(
        gate(&none, "nvme", (2, 0, 0)),
        Gate::Refuse(Why::NotThisDriver)
    );
    assert_eq!(
        gate(&none, "nvme", (0, 0x1c, 0)),
        Gate::Refuse(Why::NotThisDriver)
    );
    assert_eq!(
        gate(&none, "nvme", (9, 0, 0)),
        Gate::Refuse(Why::FunctionNotPlanned)
    );
    assert_eq!(
        consult(table, None, "nvme", at(4, 0, 0), false),
        Gate::Refuse(Why::NotCollected)
    );

    // The profile alone binds nothing.
    let profile = Facts {
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &[],
            disk: crate::disk_select::Disk::Default,
        },
        ..none
    };
    assert_eq!(gate(&profile, "nvme", (4, 0, 0)), not_selected);
    // One selection binds that device and no other of its class.
    let one = [Selected {
        driver: "nvme",
        at: at(5, 0, 0),
    }];
    let selected = Facts {
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &one,
            disk: crate::disk_select::Disk::Default,
        },
        ..none
    };
    assert_eq!(
        gate(&selected, "nvme", (5, 0, 0)),
        Gate::Arm(Under::ExperimentalSelected)
    );
    assert_eq!(gate(&selected, "nvme", (4, 0, 0)), not_selected);
    assert_eq!(gate(&selected, "xhci", (0, 0x14, 0)), not_selected);
    // The selection without the profile (which the parser refuses before
    // this is ever asked) binds nothing either.
    let unprofiled = Facts {
        request: Request {
            dev_vm: false,
            experimental: false,
            selected: &one,
            disk: crate::disk_select::Disk::Default,
        },
        ..none
    };
    assert_eq!(gate(&unprofiled, "nvme", (5, 0, 0)), not_selected);
}

/// The virtual development profile: the emulated devices bind as before,
/// named host-mediated (an assumption). It needs the `dev-vm` word, an
/// observed hypervisor and an emulated identity; none alone binds.
#[test]
fn the_development_profile_binds_the_emulated_devices_host_mediated() {
    let table = switched(&["*"]);
    let functions = emulated();
    let facts = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::DEV_VM,
    };
    let gate = |facts: &Facts<'_>, owner, place: (u8, u8, u8)| {
        consult(
            table,
            Some(facts),
            owner,
            at(place.0, place.1, place.2),
            false,
        )
    };
    for (owner, place) in [
        ("ata-bmide", (0, 1, 1)),
        ("e1000", (0, 2, 0)),
        ("nvme", (0, 3, 0)),
        ("xhci", (0, 4, 0)),
        ("virtio-blk", (0, 6, 0)),
        ("virtio-sound", (0, 7, 0)),
        ("ahci", (0, 0x1f, 2)),
        ("ahci-census", (0, 0x1f, 2)),
    ] {
        assert_eq!(
            gate(&facts, owner, place),
            Gate::Arm(Under::HostMediated),
            "{owner}"
        );
    }
    // `nec-usb-xhci` is in the profile by QEMU's subsystem ID; the
    // physical part with the same ID, passed through, is not.
    assert_eq!(
        gate(&facts, "xhci", (0, 5, 0)),
        Gate::Arm(Under::HostMediated)
    );
    let real = [nec((0, 5, 0), 0x0194_1033)];
    assert_eq!(
        consult(
            table,
            Some(&Facts {
                functions: &real,
                ..facts
            }),
            "xhci",
            at(0, 5, 0),
            false
        ),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    // The same devices with the hypervisor bit hidden are physical devices
    // as far as the kernel can tell.
    let hidden = Facts {
        platform: BARE,
        ..facts
    };
    for (owner, place) in [
        ("e1000", (0, 2, 0)),
        ("nvme", (0, 3, 0)),
        ("xhci", (0, 4, 0)),
    ] {
        assert_eq!(
            gate(&hidden, owner, place),
            Gate::Refuse(Why::Plan(Reason::NotSelected)),
            "{owner}"
        );
    }
    assert_eq!(
        gate(&hidden, "ata-bmide", (0, 1, 1)),
        Gate::Refuse(Why::Plan(Reason::VmOnly))
    );
    // The word on a machine without the hypervisor bit binds nothing
    // either.
    let word_only = Facts {
        platform: BARE,
        ..facts
    };
    assert_eq!(
        gate(&word_only, "nvme", (0, 3, 0)),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    assert_eq!(
        gate(&word_only, "ata-bmide", (0, 1, 1)),
        Gate::Refuse(Why::Plan(Reason::VmOnly))
    );
    // A physical identity under a hypervisor (passthrough) is not in the
    // profile.
    let passthrough = physical();
    let facts = Facts {
        platform: QEMU,
        functions: &passthrough,
        request: Request::DEV_VM,
    };
    assert_eq!(
        gate(&facts, "nvme", (4, 0, 0)),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    // The profile is decided in one place.
    let plan = source("src/bind_plan.rs");
    // The hypervisor bit is read by the profile, by the description of
    // today's unmigrated drivers, and by the platform line; `decide` reads
    // it only through the profile.
    assert_eq!(plan.matches("platform.hypervisor").count(), 3);
    assert_eq!(
        plan.matches("development_profile(platform, request)")
            .count(),
        1
    );
}

/// Owner 2026-12-03: "The hypervisor bit must not silently authorize
/// otherwise prohibited DMA." Under QEMU with the bit set and no `dev-vm`,
/// no emulated DMA device arms, on any machine, by any owner, and the
/// QEMU-only drivers are refused by name.
#[test]
fn the_hypervisor_bit_alone_binds_nothing() {
    // Review R2-B1: on the shipped table. A row the planner does not decide
    // returns `Today` and keeps whatever rule its driver had, so every DMA
    // row must be the planner's for this property to hold of the kernel.
    for row in TABLE.iter().filter(|row| row.dma) {
        assert!(row.planner_decides, "{} decides DMA itself", row.driver);
    }
    for table in [TABLE, switched(&["*"])] {
        the_bit_alone_binds_nothing_in(table);
    }
}

fn the_bit_alone_binds_nothing_in(table: &'static [Row]) {
    for functions in [emulated(), physical()] {
        let facts = Facts {
            platform: QEMU,
            functions: &functions,
            request: Request::NONE,
        };
        assert!(!bind_plan::development_profile(&QEMU, &Request::NONE));
        for owner in owners() {
            for function in &functions {
                let gate = consult(table, Some(&facts), owner, function.at, false);
                assert!(!matches!(gate, Gate::Arm(_)), "{owner} {:?}", function.at);
                // `Today` would hand the decision back to the driver's own
                // rule: no DMA driver may get it.
                if table.iter().any(|row| row.dma && row.driver == owner) {
                    assert_ne!(gate, Gate::Today, "{owner} {:?}", function.at);
                }
            }
        }
    }
    let functions = emulated();
    let facts = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::NONE,
    };
    for (owner, place, why) in [
        ("ata-bmide", (0, 1, 1), Reason::VmOnly),
        ("virtio-sound", (0, 7, 0), Reason::VmOnly),
        ("e1000", (0, 2, 0), Reason::NotSelected),
        ("nvme", (0, 3, 0), Reason::NotSelected),
    ] {
        assert_eq!(
            consult(
                table,
                Some(&facts),
                owner,
                at(place.0, place.1, place.2),
                false
            ),
            Gate::Refuse(Why::Plan(why)),
            "{owner}"
        );
    }
    // The plan says the same: nothing under the profile, no install line.
    let mut entries = [Entry::EMPTY; 16];
    let summary = plan(
        &Snapshot {
            functions: &functions,
            seen: functions.len(),
            platform: QEMU,
            request: Request::NONE,
        },
        TABLE,
        &mut entries,
    );
    assert_eq!(summary.host_mediated, 0);
    assert_eq!(summary.install_candidate, None);
}

/// No fallback: a contained binding arms only inside its live domain, and a
/// driver with a contained path is never offered the uncontained route.
#[test]
fn nothing_arms_bare_because_containment_was_unavailable() {
    let table = switched(&["*"]);
    // The operator's read-only checks accepted both functions.
    let functions: Vec<PciFunction> = physical()
        .into_iter()
        .map(|mut function| {
            if [at(1, 0, 0), at(0, 0x17, 0)].contains(&function.at) {
                function.contain = ContainCheck::Containable;
            }
            function
        })
        .collect();
    let amd = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    for (owner, place) in [("rtl8125", (1, 0, 0)), ("ahci", (0, 0x17, 0))] {
        let place = at(place.0, place.1, place.2);
        assert_eq!(
            consult(table, Some(&amd), owner, place, false),
            Gate::Refuse(Why::DomainNotLive),
            "{owner}"
        );
        assert_eq!(
            consult(table, Some(&amd), owner, place, true),
            Gate::Arm(Under::Contained("amd-vi")),
            "{owner}"
        );
    }
    // Without a usable backend the RTL8125 is refused, and selecting it
    // changes nothing (the parser refuses such a selection as well). The
    // AHCI (P2) binds only by its exact selection, never by its domain.
    let chosen = [
        Selected {
            driver: "rtl8125",
            at: at(1, 0, 0),
        },
        Selected {
            driver: "ahci",
            at: at(0, 0x17, 0),
        },
    ];
    for platform in [BARE, Platform { dmar: true, ..BARE }] {
        let facts = Facts {
            platform,
            functions: &functions,
            request: Request {
                dev_vm: false,
                experimental: true,
                selected: &chosen,
                disk: crate::disk_select::Disk::Default,
            },
        };
        assert_eq!(
            consult(table, Some(&facts), "ahci", at(0, 0x17, 0), false),
            Gate::Arm(Under::ExperimentalSelected)
        );
        let (owner, place) = ("rtl8125", (1, 0, 0));
        for live in [false, true] {
            assert!(
                matches!(
                    consult(
                        table,
                        Some(&facts),
                        owner,
                        at(place.0, place.1, place.2),
                        live
                    ),
                    Gate::Refuse(Why::Plan(
                        Reason::VmOnly | Reason::NeedsContainment | Reason::BackendAbsent
                    ))
                ),
                "{owner}"
            );
        }
    }
}

// ---- Steps 1 and 2: the default storage probe -------------------------

/// The text between two markers of a kernel source file.
fn between(text: &str, from: &str, to: &str) -> String {
    let start = text.find(from).unwrap_or_else(|| panic!("no `{from}`"));
    let end = text[start..]
        .find(to)
        .unwrap_or_else(|| panic!("no `{to}` after `{from}`"));
    String::from(&text[start..start + end])
}

/// A boot with no storage word on a physical machine: the NVMe controller
/// is refused by name, the ATA function is emulated-only, and nothing is
/// chosen for either driver.
#[test]
fn a_default_boot_binds_no_physical_storage() {
    let functions = physical();
    let facts = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    let mut refused = Vec::new();
    assert_eq!(
        choose(TABLE, Some(&facts), "nvme", |at, why| refused
            .push((at, why))),
        Choice::Refused
    );
    assert_eq!(
        refused,
        [
            (at(4, 0, 0), Why::Plan(Reason::NotSelected)),
            (at(5, 0, 0), Why::Plan(Reason::NotSelected))
        ]
    );
    assert_eq!(
        choose(TABLE, Some(&facts), "ata-bmide", |_, _| {}),
        Choice::Refused
    );
    assert_eq!(
        consult(TABLE, Some(&facts), "nvme", at(4, 0, 0), false),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    // A machine with no bus-master IDE function has nothing to refuse: the
    // legacy ports are simply not probed.
    let none = [function((4, 0, 0), 0x144d, 0xa808, 0x010802)];
    let facts = Facts {
        functions: &none,
        ..facts
    };
    assert_eq!(
        choose(TABLE, Some(&facts), "ata-bmide", |_, _| panic!()),
        Choice::Absent
    );
    // Under QEMU both emulated devices are chosen, host-mediated.
    let functions = emulated();
    let facts = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::DEV_VM,
    };
    assert_eq!(
        choose(TABLE, Some(&facts), "nvme", |_, _| panic!()),
        Choice::Bind(at(0, 3, 0))
    );
    assert_eq!(
        choose(TABLE, Some(&facts), "ata-bmide", |_, _| panic!()),
        Choice::Bind(at(0, 1, 1))
    );
}

/// The kernel's probe sites ask before they claim or touch anything, a
/// refused NVMe function ends the probe, and the legacy ports are reached
/// only through the planner or the `ata-legacy` word. Textual: these files
/// are in the kernel binary.
#[test]
fn the_default_storage_probe_asks_the_planner_before_touching_a_device() {
    let nvme = source("src/nvme.rs");
    let probe = between(&nvme, "fn probe_at(", "\n}\n");
    let asked = probe
        .find("refusals.choose(dma_policy::NVME.owner)")
        .unwrap();
    assert!(
        asked
            < probe
                .find("probe_controller(function, contained, selection, set, refusals)")
                .unwrap()
    );
    assert!(
        probe.find("direct_endpoint(at, \"nvme\")").unwrap()
            < probe.find("probe_controller(").unwrap()
    );
    let controller = between(&nvme, "fn probe_controller(", "\n}\n");
    for touch in [
        "pci::claim(function, \"nvme\")",
        "found.disable_before_probe(limits, function)",
        "pci::enable_memory(function)",
        "mmio::map(",
    ] {
        assert!(controller.contains(touch), "{touch}");
        assert!(
            !probe.contains(touch),
            "{touch} before controller admission"
        );
    }
    assert!(probe.contains("return Err(NvmeError::Refused(Refusal::Binding));"));
    // Outside the planner's `Today` arm the driver does not search for a
    // function of its own.
    assert_eq!(probe.matches("pci::find(").count(), 1);

    let block = source("src/block.rs");
    let refused = between(
        &block,
        "Err(nvme::NvmeError::Refused(nvme::Refusal::Binding)) => {",
        "        Err(error) => {",
    );
    assert!(refused.contains("if !legacy_ata {\n                return Err(BlockError::Absent);"));
    let ata = between(
        &block,
        "    if !legacy_ata\n",
        "    let sectors = ata::probe()?;",
    );
    assert!(ata.contains("refusals.choose(dma_policy::ATA_BMIDE.owner)"));
    assert!(ata.contains("return Err(BlockError::Absent);"));
    // Review R2-S6: the `ata-pio` row is asked before the legacy ports.
    assert!(ata.contains("crate::bind::choose_row_observing(\"ata-pio\","));
    assert_eq!(block.matches("ata::probe()").count(), 1);
    assert!(block.contains("let legacy_ata = crate::bind::legacy_ata();"));
    assert!(source("src/main.rs").contains("b\"ata-legacy\""));

    let ata = source("src/ata.rs");
    let dma = between(&ata, "fn dma_probe(", "\n}\n");
    assert!(
        dma.find("crate::bind::permit(dma_policy::ATA_BMIDE.owner, function)")
            .unwrap()
            < dma.find("pci::claim(function, \"ata-bmide\")").unwrap()
    );
}

/// Review R2-S6: the legacy-port driver binds only where the plan shows an
/// IDE-class function for it; on a machine with none the plan prints no
/// `ata-pio` binding and the boot drives no legacy port.
#[test]
fn the_legacy_ports_bind_only_where_an_ide_function_is() {
    let with_ide = physical();
    let ide = with_ide
        .iter()
        .find(|function| function.class >> 8 == 0x0101)
        .unwrap()
        .at;
    let facts = Facts {
        platform: BARE,
        functions: &with_ide,
        request: Request::NONE,
    };
    assert_eq!(
        choose_row(TABLE, Some(&facts), "ata-pio", |_, _| panic!()),
        Choice::Bind(ide)
    );
    let without: Vec<PciFunction> = with_ide
        .iter()
        .copied()
        .filter(|function| function.class >> 8 != 0x0101)
        .collect();
    let facts = Facts {
        platform: BARE,
        functions: &without,
        request: Request::NONE,
    };
    assert_eq!(
        choose_row(TABLE, Some(&facts), "ata-pio", |_, _| panic!()),
        Choice::Absent
    );
    // Without facts nothing is bound.
    assert_eq!(
        choose_row(TABLE, None, "ata-pio", |_, _| panic!()),
        Choice::Refused
    );
}

// ---- Step 3: `net` and the emulated-only drivers ----------------------

/// `net` binds the 82540 only where the planner does: under the QEMU
/// development profile, or selected. An 82540 on a physical machine is
/// refused with the words to add. The same for virtio-sound.
#[test]
fn net_does_not_arm_an_e1000_on_bare_metal() {
    let functions = physical();
    let bare = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    let mut refused = Vec::new();
    assert_eq!(
        choose(TABLE, Some(&bare), "e1000", |at, why| refused
            .push((at, why))),
        Choice::Refused
    );
    assert_eq!(refused, [(at(2, 0, 0), Why::Plan(Reason::NotSelected))]);
    assert_eq!(
        consult(TABLE, Some(&bare), "virtio-sound", at(6, 1, 0), false),
        Gate::Refuse(Why::Plan(Reason::VmOnly))
    );
    let one = [Selected {
        driver: "e1000",
        at: at(2, 0, 0),
    }];
    let selected = Facts {
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &one,
            disk: crate::disk_select::Disk::Default,
        },
        ..bare
    };
    assert_eq!(
        choose(TABLE, Some(&selected), "e1000", |_, _| panic!()),
        Choice::Bind(at(2, 0, 0))
    );
    let functions = emulated();
    let qemu = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::DEV_VM,
    };
    assert_eq!(
        choose(TABLE, Some(&qemu), "e1000", |_, _| panic!()),
        Choice::Bind(at(0, 2, 0))
    );
    assert_eq!(
        consult(TABLE, Some(&qemu), "virtio-sound", at(0, 7, 0), false),
        Gate::Arm(Under::HostMediated)
    );
    // The probe sites ask before the claim.
    let e1000 = source("src/e1000.rs");
    let probe = between(
        &e1000,
        "pub fn probe() -> Result<Identity, NicError> {",
        "\n}\n",
    );
    assert!(
        probe
            .find("crate::bind::choose(dma_policy::E1000.owner)")
            .unwrap()
            < probe.find("pci::claim(function, \"e1000\")").unwrap()
    );
    assert!(probe.contains("=> return Err(NicError::Binding),"));
    let sound = source("src/virtio_sound.rs");
    assert!(
        sound
            .find("crate::bind::permit(dma_policy::VIRTIO_SOUND.owner, f)")
            .unwrap()
            < sound.find("pci::claim(f, \"virtio-sound\")").unwrap()
    );
}

// ---- Step 4: `net-i219` and `usb-keyboard` are bind requests ----------

/// The words still choose the backend and the input path; the device binds
/// only contained, in the development profile, or selected. Otherwise the
/// refusal says what to add.
#[test]
fn net_i219_and_usb_keyboard_bind_only_where_the_planner_does() {
    let functions = physical();
    let bare = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    for (owner, driver, place) in [
        ("i219-spt", "i219", at(0, 0x1f, 6)),
        ("xhci", "xhci", at(0, 0x14, 0)),
    ] {
        assert_eq!(driver_name(TABLE, owner), driver);
        let mut refused = Vec::new();
        assert_eq!(
            choose(TABLE, Some(&bare), owner, |at, why| refused.push((at, why))),
            Choice::Refused
        );
        assert_eq!(refused, [(place, Why::Plan(Reason::NotSelected))]);
        let mut line = String::new();
        refusal_line(
            &mut line,
            driver_name(TABLE, owner),
            place,
            refused[0].1,
            false,
        )
        .unwrap();
        let add = line
            .lines()
            .nth(1)
            .and_then(|hint| hint.strip_prefix("DMA BIND HINT append "))
            .unwrap();
        let words = words(add).unwrap();
        let selected = Facts {
            request: words.request(),
            ..bare
        };
        assert!(check_selections(&selected, TABLE).is_ok());
        assert_eq!(
            choose(TABLE, Some(&selected), owner, |_, _| panic!()),
            Choice::Bind(place)
        );
        assert_eq!(
            consult(TABLE, Some(&selected), owner, place, false),
            Gate::Arm(Under::ExperimentalSelected)
        );
    }
    // A controller with neither MSI-X nor MSI is refused for that, selected
    // or not, and the driver reports it as the missing interrupt route.
    let mut no_msix = physical();
    no_msix[2].caps = Caps::Read {
        msi: false,
        msix: false,
        msi_capable: 0,
    };
    assert_eq!(
        consult(
            TABLE,
            Some(&Facts {
                functions: &no_msix,
                ..bare
            }),
            "xhci",
            at(0, 0x14, 0),
            false
        ),
        Gate::Refuse(Why::Plan(Reason::NeedsMsi))
    );
    let xhci = source("src/xhci.rs");
    let probe = between(
        &xhci,
        "fn probe(plan: Plan, installer_set: Option<usize>) -> Result<Controller, Failure> {",
        "XHCI CLAIMED",
    );
    let asked = probe
        .find("crate::bind::refusal(dma_policy::XHCI.owner, function)")
        .unwrap();
    assert!(asked < probe.find("pci::claim(function, \"xhci\")").unwrap());
    let protected_check = probe.find("contain::claim_admits").unwrap();
    assert!(protected_check < probe.find("pci::claim(function, \"xhci\")").unwrap());
    let install = between(
        &xhci,
        "pub fn initialize_installer_keyboards(",
        "pub fn installer_keyboards_ready()",
    );
    assert!(
        install.find("contain::prepare_installer_xhci").unwrap()
            < install.find("portable::initialize").unwrap()
    );
    assert!(probe.contains("Some(_) => return Err(XhciError::Refused(Refusal::Binding)),"));
    // Nothing between the selection and the claim touches the controller.
    for touch in ["legacy::handoff(", "mmio::map(", "pci::memory_bar"] {
        assert!(!probe.contains(touch), "{touch}");
    }
    let i219 = source("src/i219_device.rs");
    let probe = between(
        &i219,
        "pub fn probe() -> Result<Identity, Error> {",
        "\n}\n",
    );
    assert!(
        probe
            .find("crate::bind::choose(dma_policy::I219.owner)")
            .unwrap()
            < probe.find("initialize_device(chosen, true)").unwrap()
    );
    assert!(probe.contains("=> return Err(Error::Binding),"));
}

// ---- Step 5: the AHCI census ------------------------------------------

/// `ahci-census` no longer touches a physical controller it was not told
/// to: each controller is asked for before the claim.
#[test]
fn the_census_touches_a_physical_controller_only_when_selected() {
    let functions = physical();
    let bare = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    let sata = at(0, 0x17, 0);
    assert_eq!(
        consult(TABLE, Some(&bare), "ahci-census", sata, false),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    let one = [Selected {
        driver: "ahci-census",
        at: sata,
    }];
    let selected = Facts {
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &one,
            disk: crate::disk_select::Disk::Default,
        },
        ..bare
    };
    assert!(check_selections(&selected, TABLE).is_ok());
    assert_eq!(
        consult(TABLE, Some(&selected), "ahci-census", sata, false),
        Gate::Arm(Under::ExperimentalSelected)
    );
    // The census selection does not bind the block driver on the same
    // controller: the block driver needs its own exact selection (P2).
    assert_eq!(
        consult(TABLE, Some(&selected), "ahci", sata, false),
        Gate::Refuse(Why::Plan(Reason::NotSelected))
    );
    // QEMU's controller, by its subsystem ID, under the profile.
    let functions = emulated();
    let qemu = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::DEV_VM,
    };
    assert_eq!(
        consult(TABLE, Some(&qemu), "ahci-census", at(0, 0x1f, 2), false),
        Gate::Arm(Under::HostMediated)
    );
    let ahci = source("src/ahci.rs");
    let walk = between(
        &ahci,
        "fn controller(function: pci::Function, totals: &mut Totals) {",
        "\n}\n",
    );
    assert!(
        walk.find("crate::bind::permit(dma_policy::AHCI.owner, function)")
            .unwrap()
            < walk.find("pci::claim(function, \"ahci-census\")").unwrap()
    );
    assert!(
        walk.find("crate::bind::permit(dma_policy::AHCI.owner, function)")
            .unwrap()
            < walk.find("pci::memory_bar(function, ABAR)").unwrap()
    );
}

// ---- Step 6: firmware-left bus mastering ------------------------------

/// A machine's command registers and its devices' stop sequences: which
/// functions have Bus Master Enable set, which ignore the clear, which
/// sequences fail and how, and every device operation in order.
struct Registers {
    enabled: Vec<Function>,
    sticky: Vec<Function>,
    failing: Vec<(Function, Failure)>,
    /// Functions `ready` refuses, and why.
    unready: Vec<(Function, Failure)>,
    ops: Vec<Op>,
    /// Shared with the announcement callback, which runs between the
    /// device operations.
    log: std::rc::Rc<std::cell::RefCell<Vec<Op>>>,
    /// How many operations had been logged at each `show`.
    shown: Vec<usize>,
    /// Functions whose stop claim was handed over to contain custody.
    handed: Vec<Function>,
    /// The xHCI the boot's explicit `dma-contain=` word names.
    contain_xhci: Option<Function>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Op {
    Announce(Function),
    Stop(Function, Sequence),
    Clear(Function),
}

impl Registers {
    fn of(functions: &[PciFunction]) -> Registers {
        Registers {
            enabled: functions
                .iter()
                .filter(|function| function.bus_master_as_found)
                .map(|function| function.at)
                .collect(),
            sticky: Vec::new(),
            failing: Vec::new(),
            unready: Vec::new(),
            ops: Vec::new(),
            log: Default::default(),
            shown: Vec::new(),
            handed: Vec::new(),
            contain_xhci: None,
        }
    }
    fn push(&mut self, op: Op) {
        self.log.borrow_mut().push(op);
        self.ops = self.log.borrow().clone();
    }
    fn master(&self, place: Function) -> bool {
        self.enabled.iter().any(|found| same(*found, place))
    }
    fn touched(&self, place: Function) -> bool {
        self.ops.iter().any(|op| match op {
            Op::Stop(at, _) | Op::Clear(at) => same(*at, place),
            Op::Announce(_) => false,
        })
    }
    fn clears(&self) -> Vec<Function> {
        self.ops
            .iter()
            .filter_map(|op| match op {
                Op::Clear(at) => Some(*at),
                _ => None,
            })
            .collect()
    }
}

impl MasterControl for Registers {
    fn ready(&mut self, at: Function, _: Sequence) -> Result<(), Failure> {
        match self.unready.iter().find(|(place, _)| same(*place, at)) {
            Some((_, failure)) => Err(*failure),
            None => Ok(()),
        }
    }
    fn stop(&mut self, at: Function, sequence: Sequence) -> Result<(), Failure> {
        self.push(Op::Stop(at, sequence));
        match self.failing.iter().find(|(place, _)| same(*place, at)) {
            Some((_, failure)) => Err(*failure),
            None => Ok(()),
        }
    }
    fn clear(&mut self, at: Function) {
        self.push(Op::Clear(at));
        if !self.sticky.iter().any(|found| same(*found, at)) {
            self.enabled.retain(|found| !same(*found, at));
        }
    }
    fn enabled(&mut self, at: Function) -> bool {
        self.master(at)
    }
    fn show(&mut self) {
        let logged = self.log.borrow().len();
        self.shown.push(logged);
    }
    fn hand_over(&mut self, at: Function) {
        self.handed.push(at);
    }
}

fn quiesced(
    functions: &[PciFunction],
    platform: Platform,
    request: Request<'_>,
    scope: Quiesce,
    registers: &mut Registers,
) -> (Quiesced, Vec<(Function, Master)>) {
    let facts = Facts {
        platform,
        functions,
        request,
    };
    let mut seen = Vec::new();
    let log = registers.log.clone();
    let tally = quiesce(
        TABLE,
        &facts,
        scope,
        registers.contain_xhci,
        registers,
        |function, _| log.borrow_mut().push(Op::Announce(function.at)),
        |function, outcome| seen.push((function.at, outcome)),
    );
    registers.ops = registers.log.borrow().clone();
    // Every write to a device follows its announcement.
    for (index, op) in registers.ops.iter().enumerate() {
        if let Op::Stop(at, _) = op {
            assert_eq!(registers.ops[..index].last(), Some(&Op::Announce(*at)));
            // ...and is on the screen before the write (Codex r6, 6).
            assert!(registers.shown.contains(&index), "{at:?} not shown");
        }
    }
    (tally, seen)
}

/// The default on a physical machine: the declined NVMe and SATA
/// functions are stopped by their drivers' sequences, confirmed idle, and
/// only then cleared; the bridge and the display are never touched, and
/// the display is unresolved. (Composed: the unbound xHCI is stopped by
/// xhci-contain's non-binding, `Sequence::XhciHandoffHalt`.)
#[test]
fn firmware_masters_are_cleared_only_after_their_stop_sequence() {
    let functions = physical();
    let mut registers = Registers::of(&functions);
    let (tally, seen) = quiesced(
        &functions,
        BARE,
        Request::NONE,
        Quiesce::Resolved,
        &mut registers,
    );
    assert_eq!(
        seen,
        [
            (at(0, 2, 0), Master::Unresolved(Unresolved::Display)),
            (at(0, 0x14, 0), Master::Cleared(Sequence::XhciHandoffHalt)),
            (at(0, 0x17, 0), Master::Cleared(Sequence::AhciPortStop)),
            (at(0, 0x1c, 0), Master::Left(Left::Bridge)),
            (at(4, 0, 0), Master::Cleared(Sequence::NvmeDisable)),
        ]
    );
    assert_eq!(
        registers.ops,
        [
            Op::Announce(at(0, 0x14, 0)),
            Op::Stop(at(0, 0x14, 0), Sequence::XhciHandoffHalt),
            Op::Clear(at(0, 0x14, 0)),
            Op::Announce(at(0, 0x17, 0)),
            Op::Stop(at(0, 0x17, 0), Sequence::AhciPortStop),
            Op::Clear(at(0, 0x17, 0)),
            Op::Announce(at(4, 0, 0)),
            Op::Stop(at(4, 0, 0), Sequence::NvmeDisable),
            Op::Clear(at(4, 0, 0)),
        ]
    );
    for (place, outcome) in &seen {
        assert_eq!(
            registers.master(*place),
            !matches!(outcome, Master::Cleared(_)),
            "{place:?}"
        );
    }
    assert_eq!(
        tally,
        Quiesced {
            cleared: 3,
            bridges: 1,
            display: 1,
            ..Quiesced::default()
        }
    );
    assert_eq!((tally.unresolved(), tally.masters_left()), (1, 1));
}

/// A stop sequence that does not confirm idle, or that finds firmware
/// owning the device, leaves Bus Master Enable untouched and the function
/// unresolved; a clear that does not read back is unresolved too.
#[test]
fn an_unconfirmed_stop_never_clears() {
    let functions = physical();
    for (failure, expected) in [
        (
            Failure::Unconfirmed("ready-stays-set"),
            Unresolved::StopFailed("ready-stays-set"),
        ),
        (
            Failure::FirmwareOwned("bios-owned"),
            Unresolved::FirmwareOwned("bios-owned"),
        ),
    ] {
        let mut registers = Registers::of(&functions);
        registers.failing.push((at(4, 0, 0), failure));
        let (tally, seen) = quiesced(
            &functions,
            BARE,
            Request::NONE,
            Quiesce::Resolved,
            &mut registers,
        );
        assert!(seen.contains(&(at(4, 0, 0), Master::Unresolved(expected))));
        assert_eq!(registers.clears(), [at(0, 0x14, 0), at(0, 0x17, 0)]);
        assert!(registers.master(at(4, 0, 0)));
        assert_eq!(tally.cleared, 2);
        assert_eq!(tally.unresolved(), 2);
    }
    let mut registers = Registers::of(&functions);
    registers.sticky.push(at(4, 0, 0));
    let (tally, seen) = quiesced(
        &functions,
        BARE,
        Request::NONE,
        Quiesce::Resolved,
        &mut registers,
    );
    assert!(seen.contains(&(at(4, 0, 0), Master::Unresolved(Unresolved::Stuck))));
    assert_eq!((tally.cleared, tally.stuck), (2, 1));
    let mut text = String::new();
    isolation_lines(&mut text, Quiesce::Resolved, &tally, 0, Profile::Plain, 0).unwrap();
    assert!(text.contains(" cleared=2 unresolved=2 "), "{text}");
    assert!(text.contains(" stuck=1 "), "{text}");
    assert!(
        text.contains("DMA ISOLATION DEGRADED masters-left=2 unresolved=2 "),
        "{text}"
    );
}

/// Nothing is cleared on recognition alone: a recognised device whose row
/// has no stop sequence (the emulated IDE function, a virtio device, a
/// function of a no-DMA row), a USB controller, a display and a function
/// no driver matches are never written, whatever the words; a bridge is
/// never written; a function a driver binds is the driver's; and `off`
/// writes nothing.
#[test]
fn no_unresolved_function_is_ever_written() {
    let mut functions = physical();
    // A management function no driver matches, and every physical function
    // a master as found.
    functions.push(function((0, 0x16, 0), 0x8086, 0x9d3a, 0x078000));
    functions.push(function((0, 0x1d, 0), 0x8086, 0x9d2e, 0x0c0320));
    let functions: Vec<PciFunction> = functions.into_iter().map(fw).collect();
    let run = |scope, request: Request<'_>, platform| {
        let mut registers = Registers::of(&functions);
        let (tally, seen) = quiesced(&functions, platform, request, scope, &mut registers);
        (tally, seen, registers)
    };
    let unresolved_or_left = |seen: &[(Function, Master)], place: (u8, u8, u8)| {
        seen.iter()
            .find(|(found, _)| same(*found, at(place.0, place.1, place.2)))
            .map(|(_, outcome)| *outcome)
            .unwrap()
    };
    for platform in [BARE, AMD, QEMU] {
        let (_, seen, registers) = run(Quiesce::Resolved, Request::NONE, platform);
        for (place, expected) in [
            ((0, 0x16, 0), Master::Unresolved(Unresolved::NoDriver)),
            ((0, 2, 0), Master::Unresolved(Unresolved::Display)),
            // Composed: the xHCI at 00:14.0 has a stop sequence now; the
            // EHCI keeps none.
            ((0, 0x1d, 0), Master::Unresolved(Unresolved::UsbHandoff)),
            ((0, 0x1c, 0), Master::Left(Left::Bridge)),
            ((6, 1, 0), Master::Unresolved(Unresolved::NoStopSequence)),
            (
                (8, 0, 0),
                Master::Unresolved(Unresolved::FirmwareOwned("raid-mode")),
            ),
        ] {
            assert_eq!(unresolved_or_left(&seen, place), expected, "{place:?}");
            assert!(
                !registers.touched(at(place.0, place.1, place.2)),
                "{place:?}"
            );
        }
        // Only functions with a stop sequence were ever touched, and each
        // was stopped before it was cleared.
        for op in &registers.ops {
            if let Op::Clear(place) = op {
                let stop = registers
                    .ops
                    .iter()
                    .position(|op| matches!(op, Op::Stop(at, _) if same(*at, *place)))
                    .unwrap();
                let clear = registers.ops.iter().position(|seen| seen == op).unwrap();
                assert!(stop < clear);
            }
        }
    }
    let (tally, seen, registers) = run(Quiesce::Off, Request::NONE, BARE);
    assert!(registers.ops.is_empty());
    assert_eq!(tally.off + tally.bridges, functions.len());
    assert!(seen.contains(&(at(4, 0, 0), Master::Left(Left::Off))));

    // The selected NVMe and the selected xHCI are the drivers' to arm.
    let chosen = [
        Selected {
            driver: "nvme",
            at: at(4, 0, 0),
        },
        Selected {
            driver: "xhci",
            at: at(0, 0x14, 0),
        },
    ];
    let request = Request {
        dev_vm: false,
        experimental: true,
        selected: &chosen,
        disk: crate::disk_select::Disk::Default,
    };
    let (tally, seen, registers) = run(Quiesce::Resolved, request, BARE);
    assert!(seen.contains(&(at(4, 0, 0), Master::Left(Left::DriverBinds))));
    assert!(seen.contains(&(at(0, 0x14, 0), Master::Left(Left::DriverBinds))));
    assert!(!registers.touched(at(4, 0, 0)));
    assert_eq!(tally.bound, 2);

    // Under the development profile the emulated devices are bound by the
    // profile or may be started by an unmigrated driver: none is touched.
    let emulated: Vec<PciFunction> = emulated().into_iter().map(fw).collect();
    let mut registers = Registers::of(&emulated);
    let (tally, _) = quiesced(
        &emulated,
        QEMU,
        Request::DEV_VM,
        Quiesce::Resolved,
        &mut registers,
    );
    assert_eq!(tally.cleared, 0, "{tally:?}");
    assert!(registers.ops.is_empty());
}

/// After the drivers: a function left to a driver that no driver took is
/// decided again as unclaimed; one a driver took is not touched.
#[test]
fn a_master_no_driver_took_is_decided_again() {
    let functions: Vec<PciFunction> = emulated().into_iter().map(fw).collect();
    let facts = Facts {
        platform: QEMU,
        functions: &functions,
        request: Request::DEV_VM,
    };
    let e1000 = at(0, 2, 0);
    let nvme = at(0, 3, 0);
    let mut registers = Registers::of(&functions);
    let mut seen = Vec::new();
    let tally = recheck(
        TABLE,
        &facts,
        Quiesce::Resolved,
        &mut registers,
        |place| same(place, nvme),
        |_, _| {},
        |function, outcome| seen.push((function.at, outcome)),
    );
    // The e1000 (`net` absent: nothing took it) is stopped, but its stop
    // reads back only our own writes, so Bus Master Enable stays (review
    // R2-S5); the NVMe controller the block probe took is not touched; the
    // emulated IDE function has no stop sequence and stays unresolved.
    assert!(seen.contains(&(
        e1000,
        Master::Unresolved(Unresolved::IdleUnconfirmed(Sequence::E1000RxTxOff))
    )));
    assert!(
        registers
            .ops
            .contains(&Op::Stop(e1000, Sequence::E1000RxTxOff))
    );
    assert!(registers.master(e1000));
    assert!(!registers.touched(nvme));
    assert!(seen.contains(&(at(0, 1, 1), Master::Unresolved(Unresolved::NoStopSequence))));
    assert!(!registers.touched(at(0, 1, 1)));
    let cleared: Vec<Function> = seen
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Master::Cleared(_)))
        .map(|(place, _)| *place)
        .collect();
    assert_eq!(tally.cleared, cleared.len());
    assert_eq!(cleared, registers.clears());
    // `off` leaves everything, after the drivers too.
    let mut registers = Registers::of(&functions);
    let tally = recheck(
        TABLE,
        &facts,
        Quiesce::Off,
        &mut registers,
        |_| false,
        |_, _| {},
        |_, _| {},
    );
    assert_eq!(tally, Quiesced::default());
    assert!(registers.ops.is_empty());
}

/// Review R2-S5: `idle=confirmed` only where the device reported idle; a
/// stop whose `Ok` is a read-back of our own writes never clears Bus
/// Master Enable, and its record says so.
#[test]
fn only_a_device_reported_idle_clears_bus_master() {
    use crate::device_stop::Idle;
    assert_eq!(Sequence::E1000RxTxOff.idle(), Idle::StoppedUnconfirmed);
    for sequence in [
        Sequence::NvmeDisable,
        Sequence::AhciPortStop,
        Sequence::I219Drain,
        Sequence::Rtl8125Stop,
    ] {
        assert_eq!(sequence.idle(), Idle::DeviceReported, "{sequence:?}");
    }
    let e1000 = fw(function((0, 2, 0), 0x8086, 0x100e, 0x020000));
    let functions = [e1000];
    let mut registers = Registers::of(&functions);
    let outcome = act(
        &e1000,
        Disposition::Stop(Sequence::E1000RxTxOff),
        &mut registers,
        &mut |_, _| {},
    );
    assert_eq!(
        outcome,
        Master::Unresolved(Unresolved::IdleUnconfirmed(Sequence::E1000RxTxOff))
    );
    assert!(registers.clears().is_empty());
    assert!(registers.master(e1000.at));
    let mut text = String::new();
    quiesce_record(&mut text, &e1000, outcome).unwrap();
    assert!(
        text.contains("reason=idle-unconfirmed seq=e1000-rxtx-off idle=stopped-unconfirmed bus_master=untouched"),
        "{text}"
    );
    assert!(!text.contains("idle=confirmed"));
    let mut cleared = String::new();
    quiesce_record(&mut cleared, &e1000, Master::Cleared(Sequence::NvmeDisable)).unwrap();
    assert!(cleared.contains("idle=confirmed bus_master=0"), "{cleared}");
}

/// Review R2 N-h: everything that can refuse before a device write is
/// asked first; a function it refuses is never announced as stopping.
#[test]
fn the_stopping_line_follows_the_refusal_checks() {
    let nvme = fw(function((4, 0, 0), 0x144d, 0xa808, 0x010802));
    let functions = [nvme];
    let mut registers = Registers::of(&functions);
    registers
        .unready
        .push((nvme.at, Failure::Unconfirmed("memory-decode-off")));
    let mut announced = Vec::new();
    let outcome = act(
        &nvme,
        Disposition::Stop(Sequence::NvmeDisable),
        &mut registers,
        &mut |function, _| announced.push(function.at),
    );
    assert_eq!(
        outcome,
        Master::Unresolved(Unresolved::StopFailed("memory-decode-off"))
    );
    assert!(announced.is_empty());
    assert!(registers.ops.is_empty());
}

/// The isolation line is true of what was left: degraded with any master
/// left, any selection or any unexamined function; an assumption under
/// the development profile; never a containment claim; and every line fits
/// 80 columns.
#[test]
fn the_isolation_line_is_truthful() {
    let line = |tally: &Quiesced, selected, profile, unplanned| {
        let mut text = String::new();
        isolation_lines(
            &mut text,
            Quiesce::Resolved,
            tally,
            selected,
            profile,
            unplanned,
        )
        .unwrap();
        String::from(text.lines().last().unwrap())
    };
    let clean = Quiesced {
        cleared: 3,
        bridges: 2,
        ..Quiesced::default()
    };
    assert_eq!(
        line(&clean, 0, Profile::Plain, 0),
        "DMA ISOLATION NO-FIRMWARE-MASTERS-LEFT masters-left=0 (not containment)"
    );
    assert_eq!(
        line(&clean, 0, Profile::DevVm, 0),
        "DMA ISOLATION ASSUMED-HOST masters-left=0 (dev-vm; not ABSD containment)"
    );
    assert!(
        line(&clean, 1, Profile::Plain, 0)
            .starts_with("DMA ISOLATION DEGRADED masters-left=0 unresolved=0 selected=1 ")
    );
    assert!(line(&clean, 0, Profile::Plain, 4).starts_with("DMA ISOLATION DEGRADED "));
    for left in [
        Quiesced {
            display: 1,
            ..clean
        },
        Quiesced { usb: 1, ..clean },
        Quiesced {
            no_driver: 1,
            ..clean
        },
        Quiesced { stuck: 1, ..clean },
        Quiesced {
            no_stop: 1,
            ..clean
        },
        Quiesced {
            firmware_owned: 1,
            ..clean
        },
        Quiesced {
            stop_failed: 1,
            ..clean
        },
        Quiesced {
            may_bind: 1,
            ..clean
        },
        Quiesced { bound: 1, ..clean },
        Quiesced { off: 1, ..clean },
    ] {
        for profile in [Profile::Plain, Profile::DevVm] {
            let text = line(&left, 0, profile, 0);
            assert!(
                text.starts_with("DMA ISOLATION DEGRADED masters-left=1 "),
                "{text}"
            );
        }
    }
    // No line says contained (only `not ... containment`), and each fits
    // 80 columns at two-digit counts per reason (three-digit sums).
    let full = Quiesced {
        cleared: 99,
        bridges: 99,
        off: 99,
        bound: 99,
        may_bind: 99,
        no_stop: 99,
        usb: 99,
        display: 99,
        no_driver: 99,
        firmware_owned: 99,
        stop_failed: 99,
        stuck: 99,
    };
    for (tally, selected, unplanned) in [(full, 8, 99), (clean, 0, 0)] {
        for profile in [Profile::Plain, Profile::DevVm] {
            let mut text = String::new();
            isolation_lines(
                &mut text,
                Quiesce::Resolved,
                &tally,
                selected,
                profile,
                unplanned,
            )
            .unwrap();
            for line in text.lines() {
                assert!(line.len() <= 80, "{} {line}", line.len());
                assert!(
                    !line.contains(" contained") && !line.contains("ISOLATED"),
                    "{line}"
                );
            }
        }
    }
    let mut record = String::new();
    quiesce_record(
        &mut record,
        &fw(function((4, 0, 0), 0x144d, 0xa808, 0x010802)),
        Master::Cleared(Sequence::NvmeDisable),
    )
    .unwrap();
    assert_eq!(
        record,
        "RECORD DMA QUIESCE pci=04:00.0 class=010802 cleared seq=nvme-disable idle=confirmed bus_master=0 read-back\n"
    );
    let mut announce = String::new();
    quiesce_announce(
        &mut announce,
        &fw(function((4, 0, 0), 0x144d, 0xa808, 0x010802)),
        Sequence::AhciPortStop,
        None,
    )
    .unwrap();
    assert_eq!(
        announce,
        "DMA QUIESCE stopping pci=04:00.0 seq=ahci-port-stop\n"
    );
    assert!(announce.len() <= 81);
}

/// The quiesce word: one scope, `off` or `resolved`; the blanket scopes
/// are gone; anything else refuses the boot.
#[test]
fn the_quiesce_words_parse_or_refuse() {
    assert_eq!(words("shell").unwrap().quiesce, Quiesce::Resolved);
    assert_eq!(words("dma-quiesce=off").unwrap().quiesce, Quiesce::Off);
    assert_eq!(
        words("dma-quiesce=resolved").unwrap().quiesce,
        Quiesce::Resolved
    );
    for (line, refusal) in [
        ("dma-quiesce=", WordRefusal::QuiesceValue),
        ("dma-quiesce=yes", WordRefusal::QuiesceValue),
        ("dma-quiesce=all", WordRefusal::QuiesceValue),
        ("dma-quiesce=refused", WordRefusal::QuiesceValue),
        ("dma-quiesce", WordRefusal::QuiesceMalformed),
        ("dma-quiesce-display", WordRefusal::QuiesceMalformed),
        (
            "dma-quiesce=off dma-quiesce=off",
            WordRefusal::QuiesceDuplicate,
        ),
        (
            "dma-quiesce=resolved dma-quiesce=off",
            WordRefusal::QuiesceDuplicate,
        ),
    ] {
        assert_eq!(words(line).err(), Some(refusal), "{line}");
    }
    // The contain boot refuses the words.
    assert!(crate::dma_contain::REFUSED_WORDS.contains(&QUIESCE_WORD.as_bytes()));
    assert!(crate::dma_contain::REFUSED_WORDS.contains(&DEV_VM_WORD.as_bytes()));
}

/// The ordinary boot's report and quiesce run in ordinary boots only: not
/// in a survey (read-only), a `dma-contain` boot, or the AMD-Vi experiment
/// boots, whose precondition is the as-found state until the unit is
/// enabled.
#[test]
fn the_quiesce_never_runs_in_survey_contain_or_amdvi_boots() {
    for survey in [false, true] {
        for contain in [false, true] {
            for amdvi in [false, true] {
                assert_eq!(
                    reports_and_quiesces(survey, contain, amdvi),
                    !survey && !contain && !amdvi,
                    "{survey} {contain} {amdvi}"
                );
            }
        }
    }
}

/// The plan boot states, per as-found master, what the ordinary boot would
/// do, from the same `disposition`.
#[test]
fn the_plan_states_the_quiesce_dispositions() {
    let functions = physical();
    let facts = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    let mut records = String::new();
    let counts = plan_quiesce(TABLE, &facts, Quiesce::Resolved, |function, disposition| {
        plan_record(&mut records, function, disposition).unwrap()
    });
    assert_eq!(
        counts,
        QuiescePlan {
            stop: 3,
            unresolved: 1,
            left: 1
        }
    );
    assert!(
        records.contains(
            "RECORD PLAN QUIESCE pci=04:00.0 class=010802 boot-would=stop:nvme-disable\n"
        )
    );
    assert!(records.contains("pci=00:14.0 class=0c0330 boot-would=stop:xhci-handoff-halt\n"));
    assert!(records.contains("pci=00:1c.0 class=060400 boot-would=left:bridge\n"));
    // The ordinary boot reaches the same dispositions.
    let mut registers = Registers::of(&functions);
    let (tally, _) = quiesced(
        &functions,
        BARE,
        Request::NONE,
        Quiesce::Resolved,
        &mut registers,
    );
    assert_eq!(tally.cleared, counts.stop);
    assert_eq!(tally.unresolved(), counts.unresolved);
}

// ---- Step 7: the RAID-mode refusal is the planner's -------------------

/// A SATA controller in RAID mode has a row that refuses it by name; no
/// word, profile or selection binds it, and firmware-left bus mastering on
/// it is left untouched: firmware owns it.
#[test]
fn a_raid_mode_controller_is_refused_by_the_plan() {
    let functions = [fw(function((8, 0, 0), 0x8086, 0x2822, 0x010400))];
    let raid = at(8, 0, 0);
    for (platform, request) in [(BARE, Request::NONE), (QEMU, Request::DEV_VM)] {
        let resolved = bind_plan::resolve(&functions[0], &platform, &request, TABLE);
        assert!(
            matches!(
                resolved.binding,
                Binding::Refuse {
                    reason: Reason::RaidMode,
                    ..
                }
            ),
            "{:?}",
            resolved.binding
        );
    }
    let named = [Selected {
        driver: "ahci-raid",
        at: raid,
    }];
    let selecting = Facts {
        platform: BARE,
        functions: &functions,
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &named,
            disk: crate::disk_select::Disk::Default,
        },
    };
    assert_eq!(
        check_selections(&selecting, TABLE).map_err(|(_, why)| why),
        Err(SelectionRefusal::Refused(Reason::RaidMode))
    );
    // The row arms nothing, so the words cannot even name it.
    assert_eq!(
        words("dma-experimental dma-uncontained=ahci-raid@08:00.0").err(),
        Some(WordRefusal::UnknownDriver)
    );
    let mut entries = [Entry::EMPTY; 4];
    let summary = plan(
        &Snapshot {
            functions: &functions,
            seen: 1,
            platform: BARE,
            request: Request::NONE,
        },
        TABLE,
        &mut entries,
    );
    assert_eq!(summary.planned, 1);
    assert_eq!(entries[0].decision, Decision::Refused(Reason::RaidMode));
    assert!(!entries[0].differs);
    let mut registers = Registers::of(&functions);
    let (tally, seen) = quiesced(
        &functions,
        BARE,
        Request::NONE,
        Quiesce::Resolved,
        &mut registers,
    );
    assert_eq!(
        seen,
        [(
            raid,
            Master::Unresolved(Unresolved::FirmwareOwned("raid-mode"))
        )]
    );
    assert!(registers.ops.is_empty());
    assert_eq!(tally.masters_left(), 1);
}

/// Review R2-S1: an Intel RST controller presenting as 01.06.01 (a firmware
/// setting can do that) is firmware RAID's, as the AHCI drivers treat it.
/// The quiesce writes nothing to it, not even the AHCI port stop.
#[test]
fn an_rst_raid_controller_presenting_as_ahci_is_never_stopped() {
    for (vendor, device) in crate::ahci_command::RST_RAID_IDS {
        let functions = [fw(function((0, 0x17, 0), vendor, device, 0x010601))];
        assert_eq!(
            crate::bind_plan::stop_sequence(&functions[0], TABLE),
            crate::bind_plan::Stop::FirmwareOwned("raid-mode")
        );
        let mut registers = Registers::of(&functions);
        let (_, seen) = quiesced(
            &functions,
            BARE,
            Request::NONE,
            Quiesce::Resolved,
            &mut registers,
        );
        assert_eq!(
            seen,
            [(
                at(0, 0x17, 0),
                Master::Unresolved(Unresolved::FirmwareOwned("raid-mode"))
            )]
        );
        assert!(registers.ops.is_empty(), "{:?}", registers.ops);
        assert!(registers.master(at(0, 0x17, 0)));
    }
}

// ---- The mode position -------------------------------------------------

/// The first word of a boot line is the mode. A request word there would
/// turn `survey bind-plan`, `net-probe` or `ahci-census` into an ordinary
/// boot, so it refuses the boot; the same words after the mode are read.
#[test]
fn a_request_word_cannot_be_the_boot_mode() {
    for first in [
        "dma-experimental",
        "dma-uncontained=nvme@04:00.0",
        "dma-uncontained",
        "dma-quiesce=off",
        "dma-quiesce",
        "ata-legacy",
    ] {
        assert_eq!(
            mode_position(Some(first.as_bytes())),
            Err(WordRefusal::ModePosition),
            "{first}"
        );
    }
    for first in [
        "survey",
        "net-probe",
        "ahci-census",
        "suite",
        "durable=1",
        "dma-contain=none",
    ] {
        assert_eq!(mode_position(Some(first.as_bytes())), Ok(()), "{first}");
    }
    assert_eq!(mode_position(None), Ok(()));
    assert_eq!(
        WordRefusal::ModePosition.word(),
        "request-word-in-mode-position"
    );
    // The kernel applies the rule to the whole line before it parses it,
    // and the lines this repository builds keep the mode first.
    let bind = source("src/bind.rs");
    let read = between(&bind, "pub fn read_words<", "\n}\n");
    assert!(
        read.find("bind_admit::mode_position(words.peek().copied())")
            .unwrap()
            < read
                .find("bind_admit::parse(words, bind_plan::TABLE)")
                .unwrap()
    );
    for file in ["scripts/i219-iso.sh", "Makefile"] {
        for line in source(file)
            .lines()
            .filter(|line| line.contains("multiboot2 "))
        {
            let mut words = line[line.find("multiboot2 ").unwrap()..].split(' ').skip(2);
            let first = words.next().unwrap_or("");
            assert!(!request_word(first.as_bytes()), "{file}: {line}");
        }
    }
}

// ---- The request words -----------------------------------------------

fn words(line: &str) -> Result<Words, WordRefusal> {
    parse(line.split(' ').map(str::as_bytes), TABLE)
}

#[test]
fn the_request_words_parse() {
    let none = words("shell net halt-on-exit").unwrap();
    assert!(!none.experimental && none.selected().is_empty());
    // The profile alone is accepted and selects nothing.
    let alone = words("shell dma-experimental").unwrap();
    assert!(alone.experimental && alone.selected().is_empty());
    let one = words("dma-experimental dma-uncontained=nvme@04:00.0 shell").unwrap();
    assert!(one.experimental);
    assert_eq!(one.selected().len(), 1);
    assert_eq!(one.selected()[0].driver, "nvme");
    assert_eq!(one.selected()[0].at, at(4, 0, 0));
    assert!(one.request().selects("nvme", at(4, 0, 0)));
    assert!(!one.request().selects("nvme", at(5, 0, 0)));
    assert!(!one.request().selects("xhci", at(4, 0, 0)));
    // Repeated words and a comma list are the same thing, in any order
    // relative to the profile word.
    let repeated =
        words("dma-uncontained=nvme@04:00.0 dma-uncontained=xhci@00:14.0 dma-experimental")
            .unwrap();
    let listed = words("dma-experimental dma-uncontained=nvme@04:00.0,xhci@00:14.0").unwrap();
    for parsed in [repeated, listed] {
        assert_eq!(parsed.selected().len(), 2);
        assert!(parsed.request().selects("nvme", at(4, 0, 0)));
        assert!(parsed.request().selects("xhci", at(0, 0x14, 0)));
    }
    // Every DMA driver without a contained path can be named, the census
    // included.
    for row in TABLE.iter().filter(|row| row.dma && row.contain.is_none()) {
        let line = std::format!("dma-experimental dma-uncontained={}@1f:1f.7", row.driver);
        assert_eq!(words(&line).unwrap().selected()[0].at, at(0x1f, 0x1f, 7));
    }
}

#[test]
fn hostile_request_words_refuse_the_boot_by_name() {
    let refused = |line: &str| words(line).unwrap_err();
    // A selection without the profile.
    assert_eq!(
        refused("shell dma-uncontained=nvme@04:00.0"),
        WordRefusal::NeedsProfile
    );
    // Duplicates: the same device twice, by repetition or in one list.
    assert_eq!(
        refused("dma-experimental dma-uncontained=nvme@04:00.0 dma-uncontained=nvme@04:00.0"),
        WordRefusal::Duplicate
    );
    assert_eq!(
        refused("dma-experimental dma-uncontained=nvme@04:00.0,nvme@04:00.0"),
        WordRefusal::Duplicate
    );
    assert_eq!(
        refused("dma-experimental dma-uncontained=nvme@04:00.0,xhci@04:00.0"),
        WordRefusal::SameFunction
    );
    // A driver that has a contained path and no bare route is never
    // selected uncontained; the AHCI kept its bare route (P2).
    assert!(words("dma-experimental dma-uncontained=ahci@01:00.0").is_ok());
    assert_eq!(
        refused("dma-experimental dma-uncontained=rtl8125@01:00.0"),
        WordRefusal::ContainedPath
    );
    // Not a DMA driver, not a driver, a class, a wildcard.
    for name in [
        "fbcon",
        "serial",
        "usb-keyboard",
        "storage",
        "*",
        "",
        "NVME",
    ] {
        assert_eq!(
            refused(&std::format!(
                "dma-experimental dma-uncontained={name}@01:00.0"
            )),
            WordRefusal::UnknownDriver,
            "{name}"
        );
    }
    assert_eq!(
        refused("dma-experimental dma-uncontained=nvme"),
        WordRefusal::UnknownDriver
    );
    for address in [
        "", "4:0.0", "04:00", "04:00.8", "04:20.0", "04:00.0 ", "0A:00.0", "04-00.0", "all",
    ] {
        assert_eq!(
            parse(
                [
                    b"dma-experimental".as_slice(),
                    std::format!("dma-uncontained=nvme@{address}").as_bytes()
                ]
                .into_iter(),
                TABLE
            )
            .unwrap_err(),
            WordRefusal::Address,
            "{address}"
        );
    }
    assert_eq!(
        refused("dma-experimental dma-uncontained="),
        WordRefusal::Empty
    );
    assert_eq!(
        refused("dma-experimental dma-uncontained=nvme@04:00.0,"),
        WordRefusal::UnknownDriver
    );
    // Words that begin like the request words and are not them.
    for word in [
        "dma-experimental=1",
        "dma-experimental-x",
        "dma-experimentalnvme",
    ] {
        assert_eq!(refused(word), WordRefusal::ProfileMalformed, "{word}");
    }
    for word in [
        "dma-uncontained",
        "dma-uncontained:nvme@04:00.0",
        "dma-uncontained-all",
    ] {
        assert_eq!(
            refused(&std::format!("dma-experimental {word}")),
            WordRefusal::SelectionMalformed,
            "{word}"
        );
    }
    let many: Vec<String> = (0..=MAX_SELECTED)
        .map(|index| std::format!("dma-uncontained=nvme@0{index}:00.0"))
        .collect();
    assert_eq!(
        parse(
            core::iter::once(b"dma-experimental".as_slice())
                .chain(many.iter().map(|word| word.as_bytes())),
            TABLE
        )
        .unwrap_err(),
        WordRefusal::TooMany
    );
    // Every refusal has its own word.
    let all = [
        WordRefusal::ProfileMalformed,
        WordRefusal::SelectionMalformed,
        WordRefusal::Empty,
        WordRefusal::UnknownDriver,
        WordRefusal::Address,
        WordRefusal::Duplicate,
        WordRefusal::SameFunction,
        WordRefusal::ContainedPath,
        WordRefusal::NeedsProfile,
        WordRefusal::TooMany,
    ];
    for (index, refusal) in all.iter().enumerate() {
        assert!(
            all[..index]
                .iter()
                .all(|other| other.word() != refusal.word())
        );
    }
}

/// A selection that does not describe the machine refuses the boot: absent,
/// another class, a bridge, a device that binds without it, a device the
/// planner refuses anyway.
#[test]
fn a_selection_must_describe_the_machine() {
    let table = switched(&["*"]);
    let check = |functions: &[PciFunction], platform, driver: &'static str, place: (u8, u8, u8)| {
        let selected = [Selected {
            driver,
            at: at(place.0, place.1, place.2),
        }];
        check_selections(
            &Facts {
                platform,
                functions,
                request: Request {
                    dev_vm: platform.hypervisor,
                    experimental: true,
                    selected: &selected,
                    disk: crate::disk_select::Disk::Default,
                },
            },
            table,
        )
        .map_err(|(selected, why)| {
            assert_eq!(selected.driver, driver);
            why
        })
    };
    let machine = physical();
    assert_eq!(check(&machine, BARE, "nvme", (4, 0, 0)), Ok(()));
    assert_eq!(check(&machine, BARE, "ahci-census", (0, 0x17, 0)), Ok(()));
    assert_eq!(
        check(&machine, BARE, "nvme", (9, 0, 0)),
        Err(SelectionRefusal::Absent)
    );
    // Another class, another driver's identity, a bridge.
    for place in [(2, 0, 0), (0, 0x14, 0), (0, 0x1c, 0), (0, 2, 0)] {
        assert_eq!(
            check(&machine, BARE, "nvme", place),
            Err(SelectionRefusal::DriverMismatch),
            "{place:?}"
        );
    }
    // An xHCI with neither MSI-X nor MSI is refused whatever is selected.
    let mut no_msix = physical();
    no_msix[2].caps = Caps::Read {
        msi: false,
        msix: false,
        msi_capable: 0,
    };
    assert_eq!(
        check(&no_msix, BARE, "xhci", (0, 0x14, 0)),
        Err(SelectionRefusal::Refused(Reason::NeedsMsi))
    );
    // An emulated-only driver on bare metal cannot be selected into being.
    assert_eq!(
        check(&machine, BARE, "ata-bmide", (7, 1, 1)),
        Err(SelectionRefusal::Refused(Reason::VmOnly))
    );
    // Under the development profile the emulated device binds without a
    // selection, so a selection naming it is refused, not ignored.
    let qemu = emulated();
    assert_eq!(
        check(&qemu, QEMU, "nvme", (0, 3, 0)),
        Err(SelectionRefusal::NotNeeded)
    );
    let real = [nec((0, 5, 0), 0x0194_1033)];
    assert_eq!(check(&real, QEMU, "xhci", (0, 5, 0)), Ok(()));
    for why in [
        SelectionRefusal::Absent,
        SelectionRefusal::DriverMismatch,
        SelectionRefusal::NotNeeded,
        SelectionRefusal::Refused(Reason::NeedsMsi),
    ] {
        assert!(!std::format!("{why}").is_empty());
    }
    assert_eq!(
        std::format!("{}", SelectionRefusal::Refused(Reason::NeedsMsi)),
        "refused:needs-msi"
    );
}

// ---- Discovery and the refusal line ------------------------------------

#[test]
fn discovery_takes_the_first_function_the_planner_binds() {
    let table = switched(&["*"]);
    let functions = physical();
    let chosen = |selected: &[Selected<'static>], owner| {
        let mut refused = Vec::new();
        let choice = choose(
            table,
            Some(&Facts {
                platform: BARE,
                functions: &functions,
                request: Request {
                    dev_vm: false,
                    experimental: true,
                    selected,
                    disk: crate::disk_select::Disk::Default,
                },
            }),
            owner,
            |function, why| refused.push((function, why)),
        );
        (choice, refused)
    };
    let not_selected = Why::Plan(Reason::NotSelected);
    // Two NVMe controllers, none selected: both refused, by name.
    assert_eq!(
        chosen(&[], "nvme"),
        (
            Choice::Refused,
            std::vec![(at(4, 0, 0), not_selected), (at(5, 0, 0), not_selected)]
        )
    );
    // The second selected: it is the one bound, though the first comes
    // first on the bus.
    let second = [Selected {
        driver: "nvme",
        at: at(5, 0, 0),
    }];
    assert_eq!(
        chosen(&second, "nvme"),
        (
            Choice::Bind(at(5, 0, 0)),
            std::vec![(at(4, 0, 0), not_selected)]
        )
    );
    // No device of the driver at all is absence, not refusal.
    let none: Vec<PciFunction> = Vec::new();
    assert_eq!(
        choose(
            table,
            Some(&Facts {
                platform: BARE,
                functions: &none,
                request: Request::NONE,
            }),
            "nvme",
            |_, _| panic!()
        ),
        Choice::Absent
    );
    // Before collection a migrated driver binds nothing.
    assert_eq!(
        choose(table, None, "nvme", |_, _| panic!()),
        Choice::Refused
    );
}

/// The refusal names the driver, the function and the reason, and for an
/// unselected device says exactly what to add to the boot line.
#[test]
fn the_refusal_line_says_what_to_add() {
    let line = |driver, why, experimental| {
        let mut text = String::new();
        refusal_line(&mut text, driver, at(4, 0, 0), why, experimental).unwrap();
        text
    };
    assert_eq!(
        line("nvme", Why::Plan(Reason::NotSelected), false),
        "DMA BIND REFUSED driver=nvme pci=04:00.0 reason=not-selected\n\
         DMA BIND HINT append dma-experimental dma-uncontained=nvme@04:00.0\n"
    );
    assert_eq!(
        line("i219", Why::Plan(Reason::NotSelected), true),
        "DMA BIND REFUSED driver=i219 pci=04:00.0 reason=not-selected\n\
         DMA BIND HINT append dma-uncontained=i219@04:00.0\n"
    );
    // The words it prints are words the parser accepts, that select the
    // device it named, and that are never the boot's first word.
    let text = line("xhci", Why::Plan(Reason::NotSelected), false);
    let add = text
        .lines()
        .nth(1)
        .and_then(|hint| hint.strip_prefix("DMA BIND HINT append "))
        .unwrap();
    let parsed = words(add).unwrap();
    assert!(parsed.request().selects("xhci", at(4, 0, 0)));
    assert!(text.contains(" append "));
    assert_eq!(
        line("ata-bmide", Why::Plan(Reason::VmOnly), false),
        "DMA BIND REFUSED driver=ata-bmide pci=04:00.0 reason=vm-only\n\
         DMA BIND HINT emulated device; binds only with dev-vm in a VM\n"
    );
    assert_eq!(
        line("ahci", Why::Plan(Reason::BackendAbsent), false),
        "DMA BIND REFUSED driver=ahci pci=04:00.0 reason=backend-absent\n\
         DMA BIND HINT binds contained only; never uncontained\n"
    );
    assert_eq!(
        line("nvme", Why::NotCollected, false),
        "DMA BIND REFUSED driver=nvme pci=04:00.0 reason=plan-not-ready\n"
    );
    // The selection names the table's driver name, which is not always the
    // owner the driver arms with.
    assert_eq!(driver_name(TABLE, "i219-spt"), "i219");
    assert_eq!(driver_name(TABLE, "nvme"), "nvme");
    assert_eq!(driver_name(TABLE, "udev"), "udev");
    for text in [
        line("nvme", Why::Plan(Reason::NotSelected), false),
        line("nvme", Why::FunctionNotPlanned, false),
        line("nvme", Why::NotThisDriver, false),
        line("nvme", Why::DomainNotLive, false),
    ] {
        assert!(text.starts_with(REFUSED) && text.ends_with('\n'));
        for line in text.lines() {
            assert!(line.len() <= 80, "{line}");
        }
    }
    assert!(source("src/bind.rs").contains("bind_admit::refusal_line("));
}

// ---- The plan and the boot agree --------------------------------------

struct Planned {
    summary: bind_plan::Summary,
    entries: Vec<Entry>,
}

fn planned(table: &'static [Row], facts: &Facts<'_>) -> Planned {
    let mut entries = std::vec![Entry::EMPTY; 128];
    let summary = plan(
        &Snapshot {
            functions: facts.functions,
            seen: facts.functions.len(),
            platform: facts.platform,
            request: facts.request,
        },
        table,
        &mut entries,
    );
    entries.truncate(summary.planned);
    Planned { summary, entries }
}

/// The read-only plan and the arming decision, over the same facts: for
/// every function whose row is migrated, the record the plan boot prints
/// says `binding=bind` exactly when the seam arms the row's driver there,
/// and the plan marks no such function `DIFFERS`. With every row migrated
/// the plan's summary reads `POLICY-VS-TODAY differs=0`.
#[test]
fn the_printed_plan_and_the_arming_decision_agree() {
    let mut compared = 0;
    for switches in [std::vec!["*"], migrated_today()] {
        let table = switched(&switches);
        for (name, functions, platform) in machines() {
            for selected in selections() {
                for experimental in [false, true] {
                    let facts = Facts {
                        platform,
                        functions: &functions,
                        request: Request {
                            dev_vm: false,
                            experimental,
                            selected: &selected,
                            disk: crate::disk_select::Disk::Default,
                        },
                    };
                    let plan = planned(table, &facts);
                    let mut records = String::new();
                    render_records(&plan.entries, &mut records).unwrap();
                    let mut screen = String::new();
                    render(&plan.summary, &plan.entries, None, &mut screen).unwrap();
                    let mut differing = 0;
                    for (entry, record) in plan.entries.iter().zip(records.lines()) {
                        let Some(row) = entry.row else { continue };
                        if !row.planner_decides {
                            differing += usize::from(entry.differs);
                            continue;
                        }
                        let owner = row.declaration.map(|declaration| declaration.owner);
                        let printed_bind = record.contains(" binding=bind ");
                        assert!(
                            printed_bind || record.contains(" binding=refuse "),
                            "{record}"
                        );
                        if let Some(owner) = owner {
                            // A live domain where the plan says contained:
                            // the plan boot cannot know one is live.
                            let arms = matches!(
                                consult(table, Some(&facts), owner, entry.function.at, true),
                                Gate::Arm(_)
                            );
                            assert_eq!(arms, printed_bind, "{name}: {record}");
                            compared += 1;
                        }
                        assert!(record.contains(" differs=no "), "{name}: {record}");
                        assert!(!entry.differs);
                    }
                    assert!(
                        screen.contains(&std::format!(
                            "PLAN POLICY-VS-TODAY differs={differing} (lines marked DIFFERS)\n"
                        )),
                        "{name}: {screen}"
                    );
                    if switches == ["*"] {
                        assert_eq!(differing, 0, "{name}");
                        assert!(!screen.contains("DIFFERS\n"), "{name}: {screen}");
                    }
                    // A bound uncontained device is never called contained.
                    for entry in &plan.entries {
                        if matches!(
                            entry.decision,
                            Decision::Development | Decision::ExperimentalSelected
                        ) {
                            assert!(matches!(
                                entry.containment,
                                bind_plan::Containment::HostMediated
                                    | bind_plan::Containment::Uncontained
                            ));
                        }
                    }
                    // Review S2: a plan has no live domain; what would
                    // bind contained is counted as containable only.
                    assert_eq!(plan.summary.contained, 0);
                    assert_eq!(
                        plan.summary.containable,
                        plan.entries
                            .iter()
                            .filter(|entry| matches!(
                                entry.binding,
                                Binding::Bind {
                                    under: Under::Contained(_),
                                    ..
                                }
                            ))
                            .count()
                    );
                }
            }
        }
    }
    assert!(compared > 300, "{compared}");
}

/// The drivers whose rows the kernel has switched to the planner.
fn migrated_today() -> Vec<&'static str> {
    TABLE
        .iter()
        .filter(|row| row.planner_decides)
        .map(|row| row.driver)
        .collect()
}

/// Each migration step names the rows it flips here.
#[test]
fn the_migrated_rows_are_the_ones_this_change_names() {
    assert_eq!(migrated_today(), MIGRATED);
}

const MIGRATED: &[&str] = &[
    "nvme",
    // Revision 3: AHCI, virtio-blk and RTL8125 (and its no-DMA bring-up
    // modes) ask the planner before the claim.
    "ahci",
    "ahci-raid",
    "ahci-census",
    "ata-bmide",
    // Review S5: the legacy-port and diagnostic paths are planner rows.
    "ata-pio",
    "virtio-blk",
    "e1000",
    "i219",
    "i219-init",
    "rtl8125",
    "rtl8125-diag",
    "xhci",
    "hda",
    "virtio-sound",
];

// ---- Automatic contained binding (revision 3) ---------------------------

/// Igner's layout: IVRS, an RTL8125 at 01:00.0 and another at 02:00.0, the
/// AHCI at 05:00.1, each accepted by the operator's read-only checks.
fn igner() -> Vec<PciFunction> {
    let mut functions = igner_one_port();
    functions.insert(
        2,
        PciFunction {
            at: at(2, 0, 0),
            ..functions[1]
        },
    );
    functions
}

/// Igner without its second Ethernet port, for rules about a sole NIC.
fn igner_one_port() -> Vec<PciFunction> {
    let mut nic = function((1, 0, 0), 0x10ec, 0x8125, 0x020000);
    nic.contain = ContainCheck::Containable;
    let mut ahci = fw(function((5, 0, 1), 0x1022, 0x7901, 0x010601));
    ahci.contain = ContainCheck::Containable;
    std::vec![
        function((0, 0, 0), 0x1022, 0x14d8, 0x060000),
        nic,
        fw(function((4, 0, 0), 0x1002, 0x15bf, 0x030000)),
        ahci,
    ]
}

fn bdf(bus: u8, device: u8, function: u8) -> dma_contain::Bdf {
    dma_contain::Bdf {
        bus,
        device,
        function,
    }
}

/// With one Ethernet port a default boot hands both functions to the operator; nothing
/// the operator refused, and nothing on a machine without a backend.
#[test]
fn a_default_boot_contains_what_the_operator_accepts() {
    let functions = igner_one_port();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(
        contain_targets(TABLE, &facts),
        dma_contain::Word {
            ahci: Some(bdf(5, 0, 1)),
            rtl8125: Some(bdf(1, 0, 0)),
            xhci: None,
            nvme: None,
            hda: None,
        }
    );
    // The operator refuses the AHCI controller: only the NIC.
    let mut refused = igner_one_port();
    refused[3].contain = ContainCheck::Refused("path");
    let facts = Facts {
        platform: AMD,
        functions: &refused,
        request: Request::NONE,
    };
    let word = contain_targets(TABLE, &facts);
    assert_eq!(word.ahci, None);
    assert_eq!(word.rtl8125, Some(bdf(1, 0, 0)));
    // Not asked (no operator check recorded): nothing.
    let unchecked: Vec<PciFunction> = igner_one_port()
        .into_iter()
        .map(|mut function| {
            function.contain = ContainCheck::Unchecked;
            function
        })
        .collect();
    let facts = Facts {
        platform: AMD,
        functions: &unchecked,
        request: Request::NONE,
    };
    assert_eq!(contain_targets(TABLE, &facts), dma_contain::Word::NONE);
    // No backend: nothing, whatever the checks said.
    let functions = igner_one_port();
    let facts = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(contain_targets(TABLE, &facts).ahci, None);
    assert_eq!(contain_targets(TABLE, &facts).rtl8125, None);
}

/// The ordinary automatic path still names no port of two. Only the
/// installed profile chooses one ([`storage_port`]).
#[test]
fn an_ordinary_boot_does_not_choose_between_two_ports() {
    let functions = igner();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let word = contain_targets(TABLE, &facts);
    assert_eq!((word.ahci, word.rtl8125), (Some(bdf(5, 0, 1)), None));
}

/// `dma-contain=` selects or narrows the planner's contained bindings and
/// never widens them: a function the planner would not contain, or a
/// driver that is not the one the planner binds there, refuses the word.
#[test]
fn the_contain_word_never_widens_the_plan() {
    let mut functions = igner_one_port();
    functions[3].contain = ContainCheck::Refused("identity");
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let word = |ahci, rtl8125| dma_contain::Word {
        ahci,
        rtl8125,
        xhci: None,
        nvme: None,
        hda: None,
    };
    // Narrowing: the NIC alone, or nothing beyond it.
    assert_eq!(
        check_contain_word(TABLE, &facts, &word(None, Some(bdf(1, 0, 0)))),
        Ok(())
    );
    // Widening to the AHCI controller the operator refused.
    assert_eq!(
        check_contain_word(TABLE, &facts, &word(Some(bdf(5, 0, 1)), None)),
        Err(BeyondPlan {
            driver: "ahci",
            at: bdf(5, 0, 1),
            why: PlanAnswer::Plan(
                Decision::Refused(bind_plan::Reason::NotContainable),
                ContainCheck::Refused("identity")
            ),
        })
    );
    // A function that is not there, or another driver's function.
    assert!(check_contain_word(TABLE, &facts, &word(None, Some(bdf(9, 0, 0)))).is_err());
    assert!(check_contain_word(TABLE, &facts, &word(Some(bdf(1, 0, 0)), None)).is_err());
    // With the checks passing, Igner's whole word is the plan's.
    let functions = igner_one_port();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(
        check_contain_word(TABLE, &facts, &word(Some(bdf(5, 0, 1)), Some(bdf(1, 0, 0)))),
        Ok(())
    );
}

/// Igner as the review asked for it: the RTL8125, the AHCI controller, a
/// firmware-left NVMe controller and the xHCI, with the operator's
/// read-only checks passing for the two it has targets for.
fn igner_with_nvme() -> Vec<PciFunction> {
    let mut functions = igner_one_port();
    functions.push(fw(function((2, 0, 0), 0x144d, 0xa80a, 0x010802)));
    functions.push(fw(function((4, 0, 3), 0x1022, 0x15b9, 0x0c0330)));
    functions
}

fn line<'a>(words: &'a [&'a str]) -> impl Fn(&[u8]) -> bool + Copy + 'a {
    move |name: &[u8]| words.iter().any(|w| w.as_bytes() == name)
}

/// R3-S1: the refused word says what the plan says instead, with the
/// operator's read-only refusal where that is the reason.
#[test]
fn a_word_beyond_the_plan_names_the_plans_reason() {
    let mut functions = igner_with_nvme();
    functions[3].contain = ContainCheck::Refused("path");
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let word = |ahci| dma_contain::Word {
        ahci,
        ..dma_contain::Word::NONE
    };
    let why = |at| {
        std::format!(
            "{}",
            check_contain_word(TABLE, &facts, &word(Some(at)))
                .unwrap_err()
                .why
        )
    };
    assert_eq!(why(bdf(5, 0, 1)), "not-containable:path");
    assert_eq!(why(bdf(0, 9, 0)), "absent");
    // The NVMe controller is not an AHCI function the plan contains (no
    // operator verdict here: under AMD-Vi it is not containable).
    assert_eq!(why(bdf(2, 0, 0)), "not-containable");
    // No IVRS: the plan cannot contain it; it offers only the explicit
    // experimental route (P2), which a contain word does not take, so the
    // word is told why containment cannot be had (D3; at cb0c6e15 this
    // said `experimental-uncontained`).
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: BARE,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(
        std::format!(
            "{}",
            check_contain_word(TABLE, &facts, &word(Some(bdf(5, 0, 1))))
                .unwrap_err()
                .why
        ),
        "needs-containment"
    );
}

/// R3-S2: two containable AHCI controllers and nothing before the probe
/// says which holds the selected disk: no automatic AHCI target, both
/// named as candidates. The NIC is unaffected.
#[test]
fn two_containable_controllers_are_named_not_guessed() {
    let mut functions = igner_with_nvme();
    let mut second = fw(function((6, 0, 1), 0x1022, 0x7901, 0x010601));
    second.contain = ContainCheck::Containable;
    functions.push(second);
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let word = contain_targets(TABLE, &facts);
    assert_eq!(word.ahci, None);
    assert_eq!(word.rtl8125, Some(bdf(1, 0, 0)));
    let mut out = [bdf(0, 0, 0); 4];
    assert_eq!(contain_candidates(TABLE, &facts, "ahci", &mut out), 2);
    assert_eq!(&out[..2], &[bdf(5, 0, 1), bdf(6, 0, 1)]);
    assert_eq!(contain_candidates(TABLE, &facts, "rtl8125", &mut out), 1);
    // One of them refused by the operator: the other is unambiguous.
    functions[3].contain = ContainCheck::Refused("sibling");
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(contain_targets(TABLE, &facts).ahci, Some(bdf(6, 0, 1)));
}

/// The src/main.rs wiring of the automatic path, on Igner with its NVMe:
/// only what the line starts, never the NVMe (no operator target), and a
/// skip names the word that caused it.
#[test]
fn the_automatic_path_contains_what_the_line_starts() {
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let both = ["ahci-disk=", "net", "net-rtl8125"];
    assert_eq!(
        automatic(TABLE, &facts, line(&both), line(&both)),
        Automatic::Contain(dma_contain::Word {
            ahci: Some(bdf(5, 0, 1)),
            rtl8125: Some(bdf(1, 0, 0)),
            xhci: None,
            nvme: None,
            hda: None,
        })
    );
    let disk = ["ahci-disk="];
    assert_eq!(
        automatic(TABLE, &facts, line(&disk), line(&disk)),
        Automatic::Contain(dma_contain::Word {
            ahci: Some(bdf(5, 0, 1)),
            rtl8125: None,
            xhci: None,
            nvme: None,
            hda: None,
        })
    );
    // A bare line starts neither driver: nothing to contain.
    assert_eq!(
        automatic(TABLE, &facts, line(&[]), line(&[])),
        Automatic::Nothing
    );
    let nic_only = ["net", "net-rtl8125"];
    assert_eq!(
        automatic(TABLE, &facts, line(&nic_only), line(&nic_only)),
        Automatic::Contain(dma_contain::Word {
            ahci: None,
            rtl8125: Some(bdf(1, 0, 0)),
            xhci: None,
            nvme: None,
            hda: None,
        })
    );
    // A word a contain boot refuses: skipped, and the word is named.
    let keyboard = ["ahci-disk=", "usb-keyboard"];
    assert_eq!(
        automatic(TABLE, &facts, line(&keyboard), line(&keyboard)),
        Automatic::Skipped {
            reason: "conflict",
            word: Some(b"usb-keyboard".as_slice()),
        }
    );
    // The experimental profile (P1, mixed profiles): not skipped. The
    // same word as without it; the selection is not an exception here
    // (the NVMe beside an operable backend is never bare).
    let plain = automatic(TABLE, &facts, line(&both), line(&both));
    assert!(matches!(plain, Automatic::Contain(_)));
    let selected = [crate::bind_plan::Selected {
        driver: "nvme",
        at: at(2, 0, 0),
    }];
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request {
            experimental: true,
            dev_vm: false,
            selected: &selected,
            disk: crate::disk_select::Disk::Default,
        },
    };
    assert_eq!(automatic(TABLE, &facts, line(&both), line(&both)), plain);
    assert_eq!(exceptions(TABLE, &facts).count(), 0);
}

/// Owner ruling 2026-12-04 (P1): a selection excludes only its own
/// function, the rest of the boot keeps automatic containment, and the
/// exceptions are named on the isolation line.
#[test]
fn a_selection_is_an_exception_beside_automatic_containment() {
    let functions = igner_with_nvme();
    let both = ["ahci-disk=", "net", "net-rtl8125"];
    let plain = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let expected = automatic(TABLE, &plain, line(&both), line(&both));
    assert!(matches!(expected, Automatic::Contain(_)));
    // The xHCI at 04:00.3 has no contained path: selected, it is an
    // exception, and the AHCI and RTL8125 are still contained.
    let selected = [crate::bind_plan::Selected {
        driver: "xhci",
        at: at(4, 0, 3),
    }];
    let mixed = Facts {
        request: Request {
            experimental: true,
            dev_vm: false,
            selected: &selected,
            disk: crate::disk_select::Disk::Default,
        },
        ..plain
    };
    assert_eq!(automatic(TABLE, &mixed, line(&both), line(&both)), expected);
    let named: Vec<_> = exceptions(TABLE, &mixed).collect();
    assert_eq!(named.len(), 1);
    assert_eq!((named[0].driver, named[0].at), ("xhci", at(4, 0, 3)));
    let mut out = String::new();
    exception_line(&mut out, exceptions(TABLE, &mixed), true).unwrap();
    assert_eq!(
        out,
        "DMA ISOLATION DEGRADED exceptions: xhci@04:00.3 state=blocked reason=no-pass-through-mapping\n"
    );
    let mut out = String::new();
    exception_line(&mut out, exceptions(TABLE, &mixed), false).unwrap();
    assert!(out.ends_with("xhci@04:00.3 state=uncontained selected=yes\n"));
    // No selection: no exception, no line.
    let mut out = String::new();
    exception_line(&mut out, exceptions(TABLE, &plain), true).unwrap();
    assert!(out.is_empty());
}

/// A contain boot whose unit failed is ordinary for the firmware masters
/// (the conditional quiesce runs), explicit word or automatic; one whose
/// unit is up is not.
#[test]
fn a_failed_unit_hands_the_masters_to_the_conditional_quiesce() {
    assert!(!contain_holds(false, false));
    assert!(contain_holds(true, true));
    assert!(!contain_holds(true, false));
    assert!(reports_and_quiesces(
        false,
        contain_holds(true, false),
        false
    ));
    assert!(!reports_and_quiesces(
        false,
        contain_holds(true, true),
        false
    ));
}

// ---- Lane nvme-contain-20261203: the NVMe as a contained target ---------

/// Igner with its NVMe (review fixture `igner_with_nvme`, address
/// assumed: no Igner record holds the NVMe's) accepted by the operator's
/// read-only checks, and a second NVMe the operator refused.
fn igner_with_two_nvme() -> Vec<PciFunction> {
    let mut functions = igner_with_nvme();
    for function in functions.iter_mut() {
        if function.at == at(2, 0, 0) {
            function.contain = ContainCheck::Containable;
        }
    }
    let mut second = function((3, 0, 0), 0x15b7, 0x5006, 0x010802);
    second.contain = ContainCheck::Refused("path");
    functions.push(second);
    functions
}

/// A boot with no storage word reads the NVMe again on an AMD-Vi machine:
/// the planner binds it contained (first in enumeration order the operator
/// accepted), the boot hands it to the operator, and the seam arms it only
/// inside its live domain.
#[test]
fn a_default_boot_binds_the_nvme_contained_under_amd_vi() {
    let functions = igner_with_two_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let word = contain_targets(TABLE, &facts);
    assert_eq!(word.nvme, Some(bdf(2, 0, 0)));
    assert_eq!(word.ahci, Some(bdf(5, 0, 1)));
    // Outside a contain boot (the automatic path skipped, or the unit
    // failed) no domain is live: the planner's discovery binds nothing and
    // says why for each, so the driver probes nothing.
    let mut refused = Vec::new();
    assert_eq!(
        choose(TABLE, Some(&facts), "nvme", |at, why| refused
            .push((at, why))),
        Choice::Refused
    );
    assert_eq!(
        refused,
        [
            (at(2, 0, 0), Why::DomainNotLive),
            (at(3, 0, 0), Why::Plan(Reason::NotContainable))
        ]
    );
    assert_eq!(
        consult(TABLE, Some(&facts), "nvme", at(2, 0, 0), false),
        Gate::Refuse(Why::DomainNotLive)
    );
    assert_eq!(
        consult(TABLE, Some(&facts), "nvme", at(2, 0, 0), true),
        Gate::Arm(Under::Contained("amd-vi"))
    );
    // The refused one never arms, live domain or not, selected or not.
    for live in [false, true] {
        assert_eq!(
            consult(TABLE, Some(&facts), "nvme", at(3, 0, 0), live),
            Gate::Refuse(Why::Plan(Reason::NotContainable))
        );
    }
    let chosen = [Selected {
        driver: "nvme",
        at: at(3, 0, 0),
    }];
    let selected = Facts {
        request: Request {
            dev_vm: false,
            experimental: true,
            selected: &chosen,
            disk: crate::disk_select::Disk::Default,
        },
        ..facts
    };
    for live in [false, true] {
        assert_eq!(
            consult(TABLE, Some(&selected), "nvme", at(3, 0, 0), live),
            Gate::Refuse(Why::Plan(Reason::NotContainable))
        );
    }
    // The explicit word may name it, and only it.
    let named = dma_contain::Word {
        nvme: Some(bdf(2, 0, 0)),
        ..dma_contain::Word::NONE
    };
    assert_eq!(check_contain_word(TABLE, &facts, &named), Ok(()));
    let beyond = dma_contain::Word {
        nvme: Some(bdf(3, 0, 0)),
        ..dma_contain::Word::NONE
    };
    assert_eq!(
        check_contain_word(TABLE, &facts, &beyond),
        Err(BeyondPlan {
            driver: "nvme",
            at: bdf(3, 0, 0),
            why: PlanAnswer::Plan(
                Decision::Refused(Reason::NotContainable),
                ContainCheck::Refused("path")
            ),
        })
    );
    // The automatic path: the NVMe is started whenever no other device is
    // the disk.
    let nvme_only = dma_contain::Word {
        nvme: Some(bdf(2, 0, 0)),
        ..dma_contain::Word::NONE
    };
    assert_eq!(
        automatic(TABLE, &facts, line(&[]), line(&[])),
        Automatic::Contain(nvme_only)
    );
    let net = ["net", "net-rtl8125"];
    assert_eq!(
        automatic(TABLE, &facts, line(&net), line(&net)),
        Automatic::Contain(dma_contain::Word {
            rtl8125: Some(bdf(1, 0, 0)),
            ..nvme_only
        })
    );
    for disk in [
        "ahci-disk=",
        "ahci-write=",
        "block-module",
        "virtio-blk=",
        "virtio-blk-write=",
    ] {
        let words = [disk];
        // The line's one resolved disk, as `parse` stores it.
        let request = Request {
            disk: crate::disk_select::select([disk.as_bytes()]),
            ..facts.request
        };
        let facts = Facts { request, ..facts };
        match automatic(TABLE, &facts, line(&words), line(&words)) {
            Automatic::Contain(word) => assert_eq!(word.nvme, None, "{disk}"),
            other => assert_eq!(other, Automatic::Nothing, "{disk}"),
        }
    }
    // Two NVMe controllers the operator accepts: named, not guessed.
    let mut two = igner_with_two_nvme();
    for function in two.iter_mut() {
        if function.at == at(3, 0, 0) {
            function.contain = ContainCheck::Containable;
        }
    }
    let ambiguous = Facts {
        functions: &two,
        ..facts
    };
    assert_eq!(contain_targets(TABLE, &ambiguous).nvme, None);
    let mut out = [bdf(0, 0, 0); 4];
    assert_eq!(contain_candidates(TABLE, &ambiguous, "nvme", &mut out), 2);
    // Revision 5's seams: a contain boot starts the NVMe's driver only
    // with an NVMe target. Composition (bind-migrate r6): the target is
    // stopped by the quiesce like any master, so once stopped it does not
    // block entry; only the xHCI left running does.
    assert!(contain_boot_admits(TABLE, dma_policy::NVME.owner, |d| d == "nvme"));
    assert!(!contain_boot_admits(TABLE, dma_policy::NVME.owner, |d| d == "ahci"));
    let nvme_target = |d: &'static str| (d == "nvme").then_some(at(2, 0, 0));
    assert!(contain_claim_admits(
        TABLE,
        dma_policy::NVME.owner,
        nvme_target,
        at(2, 0, 0)
    ));
    assert!(!contain_claim_admits(
        TABLE,
        dma_policy::NVME.owner,
        nvme_target,
        at(3, 0, 0)
    ));
    let xhci_running = |at: Function| at == self::at(4, 0, 3);
    assert!(matches!(
        entry_blocker(&facts, facts.functions.len(), None, xhci_running),
        Some(Blocker::Master(left)) if left.at == at(4, 0, 3)
    ));
    // Another driver's function under the NVMe's name.
    let wrong = dma_contain::Word {
        nvme: Some(bdf(5, 0, 1)),
        ..dma_contain::Word::NONE
    };
    assert!(check_contain_word(TABLE, &facts, &wrong).is_err());
}

/// Where no backend is operable the NVMe keeps exactly the route it had:
/// refused by default, bound bare only by an explicit experimental
/// selection; with no operator check recorded it is never contained.
#[test]
fn without_a_backend_the_nvme_keeps_its_explicit_experimental_route() {
    let functions = igner_with_two_nvme();
    for platform in [BARE, Platform { dmar: true, ..BARE }] {
        let facts = Facts {
            platform,
            functions: &functions,
            request: Request::NONE,
        };
        assert_eq!(contain_targets(TABLE, &facts).nvme, None);
        assert_eq!(
            consult(TABLE, Some(&facts), "nvme", at(2, 0, 0), true),
            Gate::Refuse(Why::Plan(Reason::NotSelected))
        );
        let chosen = [Selected {
            driver: "nvme",
            at: at(2, 0, 0),
        }];
        let selected = Facts {
            request: Request {
                dev_vm: false,
                experimental: true,
                selected: &chosen,
                disk: crate::disk_select::Disk::Default,
            },
            ..facts
        };
        assert_eq!(
            consult(TABLE, Some(&selected), "nvme", at(2, 0, 0), false),
            Gate::Arm(Under::ExperimentalSelected)
        );
    }
    // The selection word still parses for the NVMe and (P2) the AHCI, and
    // not for a driver whose only route is contained.
    assert!(words("dma-experimental dma-uncontained=nvme@02:00.0").is_ok());
    assert!(words("dma-experimental dma-uncontained=ahci@05:00.1").is_ok());
    assert_eq!(
        words("dma-experimental dma-uncontained=rtl8125@05:00.1").unwrap_err(),
        WordRefusal::ContainedPath
    );
    // Under AMD-Vi without an operator verdict: not contained, not bare.
    let unchecked: Vec<PciFunction> = igner_with_two_nvme()
        .into_iter()
        .map(|mut function| {
            function.contain = ContainCheck::Unchecked;
            function
        })
        .collect();
    let facts = Facts {
        platform: AMD,
        functions: &unchecked,
        request: Request::NONE,
    };
    assert_eq!(contain_targets(TABLE, &facts), dma_contain::Word::NONE);
    assert_eq!(
        consult(TABLE, Some(&facts), "nvme", at(2, 0, 0), true),
        Gate::Refuse(Why::Plan(Reason::NotContainable))
    );
}

/// Codex r4 blocking 1: `ahci-disk=... net` with the AHCI controller
/// contained automatically. The e1000 is not a contain target, so its
/// driver is refused before it claims or writes anything (the late arm
/// refusal came after its queue writes). Only the drivers the operator
/// holds a target for start.
#[test]
fn a_contain_boot_starts_only_the_drivers_it_contains() {
    let ahci_only = |driver: &'static str| driver == "ahci";
    for owner in [
        dma_policy::E1000.owner,
        dma_policy::NVME.owner,
        dma_policy::XHCI.owner,
        dma_policy::VIRTIO_BLK.owner,
        dma_policy::I219.owner,
        dma_policy::ATA_BMIDE.owner,
        dma_policy::VIRTIO_SOUND.owner,
        dma_policy::RTL8125.owner,
        "no-such-owner",
    ] {
        assert!(!contain_boot_admits(TABLE, owner, ahci_only), "{owner}");
    }
    assert!(contain_boot_admits(
        TABLE,
        dma_policy::AHCI_BLOCK.owner,
        ahci_only
    ));
    let both = |driver: &'static str| driver == "ahci" || driver == "rtl8125";
    assert!(contain_boot_admits(TABLE, dma_policy::RTL8125.owner, both));
    // No target at all (a census boot): nothing with DMA starts.
    assert!(!contain_boot_admits(
        TABLE,
        dma_policy::AHCI_BLOCK.owner,
        |_| false
    ));
    let mut line = String::new();
    contain_boot_refusal_line(&mut line, "e1000").unwrap();
    assert_eq!(
        line,
        "DMA BIND REFUSED driver=e1000 reason=not-a-contain-target (dma-contain boot)\n"
    );
}

/// Codex r4 high 3, r5 high 3: an Igner line with `ahci-disk=... net
/// net-rtl8125`. The quiesce shuts the firmware-left NVMe down, but the
/// xHCI (no stop sequence yet) is still mastering: the operator is not
/// entered, because its deny-by-default would cut that DMA off unowned.
/// A target whose stop firmware refused (BOHC.BOS) blocks too: the
/// target is no longer exempt. Facts that could not hold every function
/// block. With every master stopped it is entered; the display never
/// blocks.
#[test]
fn entry_waits_for_every_firmware_master() {
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let seen = functions.len();
    let master = |found: Option<Blocker<'_>>| match found {
        Some(Blocker::Master(function)) => Some(function.at),
        _ => None,
    };
    // The masters the quiesce reaches, every one stopped except `left`;
    // the others master as the snapshot found them.
    let found: std::vec::Vec<Function> = functions
        .iter()
        .filter(|f| f.bus_master_as_found)
        .map(|f| f.at)
        .collect();
    let running_except = |left: &[Function]| {
        let left = left.to_vec();
        let found = found.clone();
        move |function: Function| {
            let stopped = [at(2, 0, 0), at(4, 0, 3), at(5, 0, 1)];
            if stopped.contains(&function) {
                left.contains(&function)
            } else {
                found.contains(&function)
            }
        }
    };
    // After the quiesce: NVMe and AHCI stopped, the xHCI still set.
    assert_eq!(
        master(entry_blocker(
            &facts,
            seen,
            None,
            running_except(&[at(4, 0, 3)])
        )),
        Some(at(4, 0, 3))
    );
    // The NVMe stop could not be confirmed: it blocks too.
    assert_eq!(
        master(entry_blocker(
            &facts,
            seen,
            None,
            running_except(&[at(2, 0, 0)])
        )),
        Some(at(2, 0, 0))
    );
    // The AHCI target's stop refused (BIOS-owned): it blocks.
    assert_eq!(
        master(entry_blocker(
            &facts,
            seen,
            None,
            running_except(&[at(5, 0, 1)])
        )),
        Some(at(5, 0, 1))
    );
    // Everything stopped but the display: entered.
    assert_eq!(entry_blocker(&facts, seen, None, running_except(&[])), None);
    // Codex bind-migrate r3 #2: a function the snapshot found idle that
    // firmware has since set mastering blocks entry too (at 6cb1e9d0 it was
    // never read, and the assertion fails there).
    let late = functions
        .iter()
        .find(|f| {
            !f.bus_master_as_found
                && f.class >> 16 != 0x06
                && f.class >> 16 != 0x03
                && f.class >> 8 != 0x0806
        })
        .expect("an idle non-bridge function")
        .at;
    let base = running_except(&[]);
    assert_eq!(
        master(entry_blocker(&facts, seen, None, |f| f == late || base(f))),
        Some(late)
    );
    // And the unit's last snapshot before IommuEn vetoes an automatic
    // entry over such a master (src/amdvi_hw.rs).
    let unit = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/amdvi_hw.rs"),
    )
    .unwrap();
    let veto = unit
        .find("\"firmware-master\",")
        .expect("the pre-enable veto");
    assert!(
        unit[..veto]
            .rfind("crate::dma::snapshot_inherited();")
            .is_some()
    );
    assert!(
        veto < unit
            .find("mmio.write(CONTROL, control | CONTROL_IOMMU_EN);")
            .unwrap()
    );
    assert!(unit[..veto].contains("absd_kernel::bind_admit::inherited_entry_veto("));
    // A machine with more functions than the facts hold: refused.
    assert_eq!(
        entry_blocker(&facts, seen + 1, None, running_except(&[])),
        Some(Blocker::Incomplete { seen: seen + 1 })
    );
}

/// Codex r4 medium 6: an unselected firmware-left NVMe on Igner. The
/// binding refusal and its reason are on screen before the stop is
/// announced, not only later from the probe. (Composed with nvme-contain:
/// under AMD-Vi with no operator verdict the NVMe is not containable.)
#[test]
fn the_refusal_is_announced_before_the_stop() {
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let nvme = &functions[4];
    let refusal = stop_refusal(TABLE, &facts, nvme, None);
    assert_eq!(
        refusal,
        Some(("nvme", Why::Plan(bind_plan::Reason::NotContainable)))
    );
    let mut text = String::new();
    quiesce_announce(&mut text, nvme, Sequence::NvmeDisable, refusal).unwrap();
    assert_eq!(
        text,
        "DMA BIND REFUSED driver=nvme pci=02:00.0 reason=not-containable\n\
         DMA QUIESCE stopping pci=02:00.0 seq=nvme-disable\n"
    );
    // A contained target the plan binds is never refused.
    assert_eq!(stop_refusal(TABLE, &facts, &functions[3], None), None);
}

/// Composition (bind-migrate with xhci-contain, vtd-contain and P3): the
/// xHCI and the I219 reach the operator through the word's extended names,
/// not a planner row's contained path, so a `dma-contain` boot starts them
/// exactly when the operator holds them. A target the word names (the
/// NVMe) is stopped by the quiesce like any master (bind-migrate r6): once
/// stopped it does not keep the operator from being entered.
#[test]
fn a_contain_boot_starts_a_word_only_target_it_holds() {
    for (owner, name) in [
        (dma_policy::XHCI.owner, "xhci"),
        (dma_policy::I219.owner, "i219"),
        (dma_policy::NVME.owner, "nvme"),
    ] {
        assert!(contain_boot_admits(TABLE, owner, |d| d == name), "{owner}");
        assert!(
            !contain_boot_admits(TABLE, owner, |d| d == "ahci"),
            "{owner}"
        );
    }
    assert!(!contain_boot_admits(TABLE, dma_policy::E1000.owner, |_| {
        true
    }));
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let seen = functions.len();
    assert_eq!(entry_blocker(&facts, seen, None, |_| false), None);
    assert!(matches!(
        entry_blocker(&facts, seen, None, |at| at == self::at(2, 0, 0)),
        Some(Blocker::Master(left)) if left.at == at(2, 0, 0)
    ));
}

/// Observed PCI topology: root
/// ports 00:01.2 -> 01:00.0 RTL8125, 00:08.1 -> bus 04 (display, two xHCIs
/// 04:00.3 and 04:00.4), 00:08.2 -> bus 05 (05:00.0 dummy function 1022:145a,
/// 05:00.1 AHCI). Every root port implements Source Validation, P2P Request
/// and Completion Redirect and Upstream Forwarding; ACS is judged on the
/// scope facts (`amdvi::scope`), which these binding facts do not carry.
fn larry() -> Vec<PciFunction> {
    let mut nic = function((1, 0, 0), 0x10ec, 0x8125, 0x020000);
    nic.contain = ContainCheck::Containable;
    let mut ahci = fw(function((5, 0, 1), 0x1022, 0x7901, 0x010601));
    ahci.contain = ContainCheck::Containable;
    std::vec![
        function((0, 0, 0), 0x1022, 0x1630, 0x060000),
        fw(function((0, 1, 2), 0x1022, 0x1634, 0x060400)),
        fw(function((0, 8, 1), 0x1022, 0x1635, 0x060400)),
        fw(function((0, 8, 2), 0x1022, 0x1635, 0x060400)),
        nic,
        fw(function((4, 0, 0), 0x1002, 0x164c, 0x030000)),
        fw(function((4, 0, 3), 0x1022, 0x1639, 0x0c0330)),
        fw(function((4, 0, 4), 0x1022, 0x1639, 0x0c0330)),
        function((5, 0, 0), 0x1022, 0x145a, 0x130000),
        ahci,
    ]
}

/// Composition (bind-migrate H30 with xhci-contain): on an Igner-shaped
/// machine, and on a test host's real topology with its two xHCIs, every
/// firmware-left xHCI no driver binds is stopped by xhci-contain's
/// non-binding (`Sequence::XhciHandoffHalt`) and cleared, so containment
/// is entered, automatic or by an explicit word (bind-migrate r6 enters
/// both after the quiesce, through the same `entry_blocker`). Firmware
/// that keeps one controller leaves it mastering, and neither path enters
/// the operator.
#[test]
fn an_unbound_quiescible_xhci_lets_igner_contain_automatically() {
    for (functions, xhcis) in [
        (igner_with_nvme(), std::vec![at(4, 0, 3)]),
        (larry(), std::vec![at(4, 0, 3), at(4, 0, 4)]),
    ] {
        let facts = Facts {
            platform: AMD,
            functions: &functions,
            request: Request::NONE,
        };
        let words = ["ahci-disk="];
        let Automatic::Contain(word) = automatic(TABLE, &facts, line(&words), line(&words)) else {
            panic!("no automatic containment planned");
        };
        let mut registers = Registers::of(&functions);
        let (_, seen) = quiesced(
            &functions,
            AMD,
            Request::NONE,
            Quiesce::Resolved,
            &mut registers,
        );
        for &xhci in &xhcis {
            assert!(seen.contains(&(xhci, Master::Cleared(Sequence::XhciHandoffHalt))));
            assert!(
                registers
                    .ops
                    .contains(&Op::Stop(xhci, Sequence::XhciHandoffHalt))
            );
        }
        // The explicit word an operator would type for the same target.
        let explicit = dma_contain::parse(b"ahci@05:00.1").expect("explicit word");
        assert_eq!(explicit.ahci, word.ahci);
        assert_eq!(check_contain_word(TABLE, &facts, &explicit), Ok(()));
        let seen_all = functions.len();
        assert_eq!(
            entry_blocker(&facts, seen_all, None, |at| registers.master(at)),
            None
        );
        let kept_xhci = *xhcis.last().unwrap();
        let mut kept = Registers::of(&functions);
        kept.failing
            .push((kept_xhci, Failure::FirmwareOwned("xhci-firmware-retained")));
        let _ = quiesced(&functions, AMD, Request::NONE, Quiesce::Resolved, &mut kept);
        assert!(!kept.clears().iter().any(|at| same(*at, kept_xhci)));
        // One judgement for both paths: the automatic word and the
        // explicit one are refused alike over the firmware-kept xHCI.
        assert!(matches!(
            entry_blocker(&facts, seen_all, None, |at| kept.master(at)),
            Some(Blocker::Master(left)) if left.at == kept_xhci
        ));
    }
}

/// Codex r5 blocking 1: `dma-contain=rtl8125@01:00.0 net net-rtl8125
/// ahci-disk=SERIAL`. No AHCI is named, so the AHCI driver may claim no
/// function at all; with one named, only that exact function. Asked before
/// the claim (the AHCI probe now asks as the other drivers do).
#[test]
fn a_contain_boot_claims_only_the_named_function() {
    let rtl_only = |driver: &'static str| (driver == "rtl8125").then(|| at(1, 0, 0));
    let ahci = dma_policy::AHCI_BLOCK.owner;
    let rtl = dma_policy::RTL8125.owner;
    assert!(!contain_claim_admits(TABLE, ahci, rtl_only, at(5, 0, 1)));
    assert!(contain_claim_admits(TABLE, rtl, rtl_only, at(1, 0, 0)));
    assert!(!contain_claim_admits(TABLE, rtl, rtl_only, at(2, 0, 0)));
    let both = |driver: &'static str| match driver {
        "rtl8125" => Some(at(1, 0, 0)),
        "ahci" => Some(at(5, 0, 1)),
        _ => None,
    };
    assert!(contain_claim_admits(TABLE, ahci, both, at(5, 0, 1)));
    assert!(!contain_claim_admits(TABLE, ahci, both, at(5, 0, 0)));
    assert!(!contain_claim_admits(
        TABLE,
        dma_policy::E1000.owner,
        both,
        at(0, 3, 0)
    ));
}

/// Codex r5 high 3: a firmware-owned AHCI target with Bus Master Enable
/// set was left running into the unit's deny-by-default (targets were
/// exempt). The quiesce now stops the contain target through the AHCI
/// sequence, whose BOHC.BOS check refuses before any write; a refused
/// target then blocks entry ([`entry_blocker`]).
#[test]
fn the_quiesce_stops_a_contain_target_before_entry() {
    let functions = igner_with_nvme();
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    let ahci = &functions[3];
    assert_eq!(ahci.at, at(5, 0, 1));
    assert!(matches!(
        bind_plan::resolve(ahci, &facts.platform, &facts.request, TABLE).binding,
        Binding::Bind {
            under: Under::Contained(_),
            ..
        }
    ));
    assert_eq!(
        disposition(TABLE, &facts, ahci, Quiesce::Resolved),
        Disposition::Stop(Sequence::AhciPortStop)
    );
}

/// Composition (bind-migrate r6 with vtd-contain round 3; coordinator
/// 2026-12-04, one hardware policy with backend-specific mechanisms): an
/// explicit word's target is stopped by the conditional quiesce through
/// its own sequence on AMD-Vi and on VT-d alike, because a VT-d word is now
/// entered after the quiesce as an AMD-Vi word is. A target whose stop
/// cannot establish ownership and idle stays mastering, and each backend
/// refuses entry over it: AMD-Vi `entry_blocker` here, VT-d
/// `select::inherited` (InheritedMaster, vtd-contain's
/// `an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched`).
#[test]
fn a_named_target_is_stopped_by_the_quiesce_on_either_backend() {
    let functions = igner_with_nvme();
    let nvme = at(2, 0, 0);
    let function = functions.iter().find(|f| f.at == nvme).unwrap();
    for platform in [AMD, Platform { dmar: true, ..BARE }] {
        let facts = Facts {
            platform,
            functions: &functions,
            request: Request::NONE,
        };
        assert_eq!(
            disposition(TABLE, &facts, function, Quiesce::Resolved),
            Disposition::Stop(Sequence::NvmeDisable),
            "dmar={}",
            platform.dmar
        );
        let mut stopped = Registers::of(&functions);
        let (_, seen) = quiesced(
            &functions,
            platform,
            Request::NONE,
            Quiesce::Resolved,
            &mut stopped,
        );
        assert!(seen.contains(&(nvme, Master::Cleared(Sequence::NvmeDisable))));
        assert!(!stopped.master(nvme));
        let mut refused = Registers::of(&functions);
        refused
            .failing
            .push((nvme, Failure::FirmwareOwned("nvme-test")));
        let _ = quiesced(
            &functions,
            platform,
            Request::NONE,
            Quiesce::Resolved,
            &mut refused,
        );
        assert!(refused.master(nvme));
        assert!(matches!(
            entry_blocker(&facts, functions.len(), None, |at| same(at, nvme) && refused.master(at)),
            Some(Blocker::Master(left)) if left.at == nvme
        ));
    }
    // The boot enters a VT-d word after the quiesce, as an AMD-Vi one; only
    // a census word keeps the early entry.
    let main = source("src/main.rs");
    let quiesce = main
        .find("bind::collect_for_boot(multiboot_info, total_size as usize);")
        .unwrap();
    let vtd_late = main
        .find("Some(word) if contain::routes_to_vtd(multiboot_info, total_size as usize) => Some(word),")
        .unwrap();
    assert!(vtd_late > quiesce);
    let early = main.find("Some(word) if contain::routes_to_vtd(").unwrap();
    assert!(main[early..vtd_late].contains("if word.is_census()"));
}

/// Codex r6 finding 6: an explicit `dma-contain=` boot holds the screen
/// back until its unit is up, and now quiesces before that. Each stop's
/// announcement is put on the screen after it is printed and before the
/// stop's first write (`MasterControl::show`), in serial's order.
#[test]
fn the_screen_shows_each_stop_before_its_first_write() {
    let functions = physical();
    let mut registers = Registers::of(&functions);
    let (tally, _) = quiesced(
        &functions,
        BARE,
        Request::NONE,
        Quiesce::Resolved,
        &mut registers,
    );
    // Composition (H30): the 0C0330h xHCI is stopped too, a third stop.
    assert_eq!(tally.cleared, 3);
    assert_eq!(registers.shown.len(), 3);
    assert!(
        registers
            .shown
            .iter()
            .all(|&index| matches!(registers.ops[index - 1], Op::Announce(_)))
    );
}

/// The pre-enable veto reads each snapshot master live: one the quiesce
/// stopped and cleared does not veto an automatic entry, one still
/// mastering does; bridges, displays and the unit never veto. Cannot
/// compile on 6cb1e9d0 or 2e6ebada (no `vetoes_entry`); at bc7d8129 the
/// veto took the snapshot alone and refused the first case.
#[test]
fn only_a_live_master_vetoes_the_unit_enable() {
    let nvme = 0x01_08_02;
    let ahci = 0x01_06_01;
    assert!(!vetoes_entry(nvme, false, false));
    assert!(!vetoes_entry(ahci, false, false));
    assert!(vetoes_entry(nvme, true, false));
    assert!(vetoes_entry(ahci, true, false));
    for never in [0x06_04_00, 0x06_00_00, 0x03_00_00, 0x08_06_00] {
        assert!(!vetoes_entry(never, true, never == 0x080600));
    }
}

/// Lane generic-smoke-fixes-20261204, D1 (guest cases xhci-keyboard,
/// xhci-no-iommu, xhci-not-named, xhci-sibling at df262549): with
/// `dma-contain=xhci@00:08.0` the quiesce stopped the controller as an
/// unbound one (`DMA BIND REFUSED driver=xhci ... reason=not-selected`) and
/// its stop kept the `xhci-unbound` claim, so the operator's driver could
/// never claim it (`Claim(Owned("xhci-unbound"))`). The xHCI the word names
/// is still stopped before entry (Codex r5 high 3), with no binding refusal
/// announced, and its claim is handed over only after the stop confirmed it
/// idle and its Bus Master Enable read back clear. An xHCI the word does not
/// name stays unbound. Fails at cb0c6e15: no hand-over exists there (the
/// test does not compile).
#[test]
fn the_xhci_the_contain_word_names_is_handed_over_after_its_stop() {
    let xhci = fw(function((0, 8, 0), 0x1b36, 0x000d, 0x0c0330));
    let functions = std::vec![
        function((0, 0, 0), 0x8086, 0x29c0, 0x060000),
        fw(function((0, 1, 0), 0x1234, 0x1111, 0x030000)),
        function((0, 3, 0), 0x1022, 0x1419, 0x080600),
        xhci,
        fw(function((0, 0x1f, 2), 0x8086, 0x2922, 0x010601)),
    ];
    let platform = Platform {
        ivrs: Ivrs::Valid,
        ..QEMU
    };
    let facts = Facts {
        platform,
        functions: &functions,
        request: Request::NONE,
    };
    // The word selects it: no binding refusal stands behind its stop.
    assert_eq!(stop_refusal(TABLE, &facts, &xhci, Some(xhci.at)), None);
    assert_eq!(
        stop_refusal(TABLE, &facts, &xhci, Some(at(0, 9, 0))),
        Some(("xhci", Why::Plan(bind_plan::Reason::NotSelected)))
    );

    let mut named = Registers::of(&functions);
    named.contain_xhci = Some(xhci.at);
    let (_, seen) = quiesced(
        &functions,
        platform,
        Request::NONE,
        Quiesce::Resolved,
        &mut named,
    );
    assert!(seen.contains(&(xhci.at, Master::Cleared(Sequence::XhciHandoffHalt))));
    assert_eq!(named.handed, [xhci.at]);
    assert!(!named.master(xhci.at));

    // xhci-not-named: the word names another function; this one stays
    // unbound.
    let mut other = Registers::of(&functions);
    other.contain_xhci = Some(at(0, 9, 0));
    quiesced(
        &functions,
        platform,
        Request::NONE,
        Quiesce::Resolved,
        &mut other,
    );
    assert!(other.handed.is_empty());

    // A stop firmware refused (or that left the bit set) hands nothing over.
    for registers in [
        {
            let mut r = Registers::of(&functions);
            r.failing
                .push((xhci.at, Failure::FirmwareOwned("xhci-firmware-retained")));
            r
        },
        {
            let mut r = Registers::of(&functions);
            r.sticky.push(xhci.at);
            r
        },
    ] {
        let mut registers = registers;
        registers.contain_xhci = Some(xhci.at);
        quiesced(
            &functions,
            platform,
            Request::NONE,
            Quiesce::Resolved,
            &mut registers,
        );
        assert!(registers.handed.is_empty());
    }
    assert!(hands_over(
        Master::Cleared(Sequence::XhciHandoffHalt),
        xhci.at,
        Some(xhci.at)
    ));
    // A stop that claims nothing has nothing to hand over.
    assert!(!hands_over(
        Master::Cleared(Sequence::NvmeDisable),
        xhci.at,
        Some(xhci.at)
    ));
}

/// Lane generic-smoke-fixes-20261204, D2 (guest case unnamed-devices at
/// df262549, `dma-contain=ahci@00:07.0` beside an e1000 and an NVMe): the
/// e1000 was refused by a driver-name rule (`not-a-contain-target`) and the
/// seam's registry was never asked, so `owner=e1000
/// decision=refuse-not-registered` never appeared. A driver the operator
/// holds no target for is now put to the seam's contain gate for each of
/// its functions before its claim, and the gate's answer decides; a target
/// starts without asking. Fails at cb0c6e15 (no such function there; the
/// test does not compile).
#[test]
fn a_driver_without_a_target_is_refused_by_the_seams_gate_before_its_claim() {
    let mut ahci = function((0, 7, 0), 0x8086, 0x2922, 0x010601);
    ahci.contain = ContainCheck::Containable;
    let e1000 = function((0, 2, 0), 0x8086, 0x100e, 0x020000);
    let nvme = function((0, 5, 0), 0x1b36, 0x0010, 0x010802);
    let functions = [ahci, e1000, nvme];
    let target = |driver: &str| driver == "ahci";
    // The seam's registry: nothing registered, contain mode on.
    let registry = |_: Function| dma_policy::contain_gate(true, None, false);
    assert_eq!(registry(e1000.at), Err(dma_policy::Refusal::NotRegistered));

    let mut asked = Vec::new();
    assert!(!contain_boot_starts(
        TABLE,
        dma_policy::E1000.owner,
        &functions,
        target,
        |at| {
            asked.push(at);
            registry(at).is_ok()
        }
    ));
    assert_eq!(asked, [e1000.at]);

    let mut asked = Vec::new();
    assert!(!contain_boot_starts(
        TABLE,
        dma_policy::NVME.owner,
        &functions,
        target,
        |at| {
            asked.push(at);
            registry(at).is_ok()
        }
    ));
    assert_eq!(asked, [nvme.at]);

    // The seam's answer is the one that decides: were it to admit, the
    // driver would start.
    assert!(contain_boot_starts(
        TABLE,
        dma_policy::E1000.owner,
        &functions,
        target,
        |_| true
    ));

    // The operator's target starts without asking the seam (its domain is
    // registered only at its exposure, after the claim).
    let mut asked = Vec::new();
    assert!(contain_boot_starts(
        TABLE,
        dma_policy::AHCI_BLOCK.owner,
        &functions,
        target,
        |at| {
            asked.push(at);
            false
        }
    ));
    assert!(asked.is_empty());
}

/// Lane generic-smoke-fixes-20261204, D3 (guest case ahci-no-iommu at
/// df262549): `dma-contain=ahci@00:07.0` on q35 with no AMD-Vi unit said
/// `why=experimental-uncontained`, the plan's policy for the bare route,
/// which the word does not ask for. The word asks for containment, and the
/// answer is why it cannot be had: no remapping table, `needs-containment`;
/// a table with no backend, `backend-absent`. The plan's own refusals stay
/// as they are. Fails at cb0c6e15 (`experimental-uncontained`).
#[test]
fn a_contain_word_without_a_usable_table_says_it_needs_containment() {
    let ahci = function((0, 7, 0), 0x8086, 0x2922, 0x010601);
    let functions = [
        function((0, 0, 0), 0x8086, 0x29c0, 0x060000),
        fw(function((0, 1, 0), 0x1234, 0x1111, 0x030000)),
        ahci,
        fw(function((0, 0x1f, 2), 0x8086, 0x2922, 0x010601)),
    ];
    let word = dma_contain::Word {
        ahci: Some(bdf(0, 7, 0)),
        ..dma_contain::Word::NONE
    };
    let why = |platform| {
        let facts = Facts {
            platform,
            functions: &functions,
            request: Request::NONE,
        };
        let refused = check_contain_word(TABLE, &facts, &word).unwrap_err();
        assert_eq!((refused.driver, refused.at), ("ahci", bdf(0, 7, 0)));
        std::format!("{}", refused.why)
    };
    assert_eq!(why(QEMU), "needs-containment");
    // A DMAR, which this planner has no backend for.
    assert_eq!(why(Platform { dmar: true, ..QEMU }), "backend-absent");
    // An IVRS with no operator verdict: not containable.
    assert_eq!(
        why(Platform {
            ivrs: Ivrs::Valid,
            ..QEMU
        }),
        "not-containable"
    );
}

#[test]
fn an_unverified_iommu_class_does_not_hide_a_late_master() {
    let functions = [PciFunction {
        at: at(0, 0, 2),
        class: 0x080600,
        ..PciFunction::EMPTY
    }];
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(
        entry_blocker(&facts, functions.len(), None, |_| true),
        Some(Blocker::Master(&functions[0]))
    );
}

#[test]
fn verified_remapper_leaves_every_other_live_master_as_a_blocker() {
    let unit = at(0, 0, 2);
    let other = at(0, 1, 2);
    let sata = at(5, 0, 1);
    let functions = [
        PciFunction {
            at: unit,
            class: 0x080600,
            bus_master_as_found: true,
            ..PciFunction::EMPTY
        },
        PciFunction {
            at: other,
            class: 0x080600,
            ..PciFunction::EMPTY
        },
        PciFunction {
            at: sata,
            class: 0x010601,
            bus_master_as_found: true,
            ..PciFunction::EMPTY
        },
    ];
    let facts = Facts {
        platform: AMD,
        functions: &functions,
        request: Request::NONE,
    };
    assert_eq!(entry_blocker(&facts, 3, Some(unit), |at| at == unit), None);
    assert_eq!(
        entry_blocker(&facts, 3, Some(unit), |_| true),
        Some(Blocker::Master(&functions[1]))
    );
    assert_eq!(
        entry_blocker(&facts, 4, Some(unit), |_| false),
        Some(Blocker::Incomplete { seen: 4 })
    );
    assert!(
        entry_masters(&facts, Some(unit), |_| true)
            .map(|f| f.at)
            .eq([other, sata])
    );
    assert!(vetoes_entry(0x010601, true, true));
}

#[test]
fn hda_selection_requires_a_remapping_path_under_every_profile() {
    let hda = PciFunction {
        contain: ContainCheck::Containable,
        ..function((4, 0, 6), 0x1022, 0x15e3, 0x04_0300)
    };
    let target = dma_contain::parse(b"hda@04:00.6").unwrap();
    let uncontained = [Selected {
        driver: "hda",
        at: hda.at,
    }];
    for platform in [BARE, QEMU] {
        for request in [
            Request::NONE,
            Request {
                experimental: true,
                selected: &uncontained,
                ..Request::NONE
            },
            Request {
                dev_vm: true,
                ..Request::NONE
            },
        ] {
            let facts = Facts {
                functions: &[hda],
                platform,
                request,
            };
            assert!(check_contain_word(TABLE, &facts, &target).is_err());
            assert_eq!(contain_targets(TABLE, &facts).hda, None);
            assert!(!matches!(
                bind_plan::resolve(&hda, &platform, &request, TABLE).binding,
                Binding::Bind { .. }
            ));
        }
    }
    let facts = Facts {
        functions: &[hda],
        platform: AMD,
        request: Request::NONE,
    };
    assert_eq!(check_contain_word(TABLE, &facts, &target), Ok(()));
    let words = ["hda-enable"];
    assert_eq!(
        automatic(TABLE, &facts, line(&words), line(&words)),
        Automatic::Contain(target)
    );
    let refused = Facts {
        functions: &[PciFunction {
            contain: ContainCheck::Refused("sibling"),
            ..hda
        }],
        ..facts
    };
    assert!(check_contain_word(TABLE, &refused, &target).is_err());
    assert_eq!(
        automatic(TABLE, &refused, line(&words), line(&words)),
        Automatic::Nothing
    );
}

#[test]
fn refused_explicit_hda_does_not_require_contain_entry() {
    let device = PciFunction {
        subsystem: bind_plan::QEMU_SUBSYSTEM,
        ..function((0, 9, 0), 0x8086, 0x2668, 0x04_0300)
    };
    let facts = Facts {
        functions: &[device],
        platform: QEMU,
        request: Request {
            dev_vm: true,
            ..Request::NONE
        },
    };
    let target = dma_contain::parse_named(b"hda@00:09.0").unwrap();
    assert!(check_contain_word(TABLE, &facts, &target.word).is_err());
    let (remaining, refusal) = admit_optional_hda(TABLE, &facts, target);
    assert!(remaining.is_none());
    assert_eq!(refusal.unwrap().driver, "hda");
    assert!(matches!(
        bind_plan::resolve(&device, &facts.platform, &facts.request, TABLE).binding,
        Binding::Refuse { .. }
    ));

    let mixed = dma_contain::parse_named(b"nvme@00:07.0,hda@00:09.0").unwrap();
    let (remaining, refusal) = admit_optional_hda(TABLE, &facts, mixed);
    assert!(refusal.is_some());
    assert_eq!(
        remaining.unwrap(),
        dma_contain::parse_named(b"nvme@00:07.0").unwrap()
    );

    let eligible = Facts {
        functions: &[PciFunction {
            contain: ContainCheck::Containable,
            ..device
        }],
        platform: Platform {
            dmar: true,
            dmar_valid: true,
            ..QEMU
        },
        request: Request::NONE,
    };
    let (remaining, refusal) = admit_optional_hda(TABLE, &eligible, target);
    assert!(refusal.is_none());
    assert_eq!(remaining, Some(target));
    assert_eq!(
        automatic(
            TABLE,
            &eligible,
            line(&["hda-enable"]),
            line(&["hda-enable"])
        ),
        Automatic::Contain(target.word)
    );
}

#[test]
fn moved_storage_and_network_follow_admitted_functions_only() {
    use crate::nic_link::Backend;
    for (disk, nic) in [((3, 2, 1), (8, 0, 0)), ((12, 0, 0), (4, 1, 3))] {
        let mut ahci = function(disk, 0x8086, 0x9d03, 0x010601);
        let mut rtl = function(nic, 0x10ec, 0x8125, 0x020000);
        ahci.contain = ContainCheck::Containable;
        rtl.contain = ContainCheck::Containable;
        let other = function((2, 3, 0), 0x8086, 0x100e, 0x020000);
        let mut slots = [dma_contain::Bdf::default(); 4];
        let facts = Facts {
            platform: AMD,
            functions: &[other, rtl, ahci],
            request: Request::NONE,
        };
        let (named, n, _) = storage_targets(
            &facts,
            true,
            false,
            false,
            &mut slots,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert_eq!(n, 1);
        assert_eq!(slots[0], super::bdf(ahci.at));
        assert_eq!(named.word.ahci, Some(slots[0]));
        assert_eq!(named.word.rtl8125, Some(super::bdf(rtl.at)));
        assert_eq!(storage_nic(&rtl, &named), Some(Backend::Rtl8125));
        assert_eq!(storage_nic(&other, &named), None);
        assert_eq!(check_contain_word(TABLE, &facts, &named.word), Ok(()));
        let (install, _, _) = storage_targets(
            &facts,
            false,
            false,
            false,
            &mut slots,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert_eq!(install.word.rtl8125, None);
        assert_eq!(install.word.ahci, named.word.ahci);
        let intel = function(nic, 0x8086, 0x15b7, 0x020000);
        assert_eq!(storage_nic(&intel, &named), None);
        let changed = Facts {
            platform: Platform { dmar: true, ..BARE },
            functions: &[ahci, intel],
            request: Request::NONE,
        };
        assert!(check_contain_word(TABLE, &changed, &named.word).is_err());
        let (vtd, _, _) = storage_targets(
            &changed,
            true,
            true,
            false,
            &mut slots,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert_eq!(storage_nic(&intel, &vtd), Some(Backend::I219));
        assert_eq!(vtd.word.ahci, Some(super::bdf(ahci.at)));
        let multiple = Facts {
            functions: &[rtl, intel, ahci],
            ..changed
        };
        let (ambiguous, _, _) = storage_targets(
            &multiple,
            true,
            true,
            false,
            &mut slots,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert_eq!(ambiguous.word.ahci, vtd.word.ahci);
        assert_eq!(ambiguous.intel_eth, None);
        assert_eq!(ambiguous.word.rtl8125, None);
    }
}

#[test]
fn portable_storage_absence_is_distinct_from_failed_translation() {
    let sata = function((8, 7, 1), 0x8086, 0x9d03, 0x010601);
    let flash = function((11, 2, 0), 0x1234, 0x5678, 0x010802);
    let other = function((10, 2, 0), 0x10ec, 0x8125, 0x020000);
    for platform in [
        BARE,
        QEMU,
        AMD,
        Platform {
            ivrs: Ivrs::Invalid,
            ..BARE
        },
        Platform { dmar: true, ..BARE },
        Platform {
            acpi: Acpi::Refused,
            ..BARE
        },
    ] {
        let facts = Facts {
            platform,
            functions: &[other, sata, flash],
            request: Request::NONE,
        };
        let mut slots = [dma_contain::Bdf::default(); 4];
        let (named, _, _) = storage_targets(
            &facts,
            true,
            false,
            false,
            &mut slots,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert!(
            storage_targets(
                &facts,
                true,
                false,
                true,
                &mut slots,
                &mut [dma_contain::Bdf::default(); 4]
            )
            .0
            .is_census()
        );
        let absent = platform.acpi == Acpi::Read && platform.ivrs == Ivrs::Absent && !platform.dmar;
        assert_eq!(named.word.ahci, absent.then(|| super::bdf(sata.at)));
        assert_eq!(named.word.nvme, absent.then(|| super::bdf(flash.at)));
        assert_eq!(named.word.rtl8125, None);
    }
}

#[test]
fn installed_nvme_requires_a_unique_function_and_positive_iommu_absence() {
    let nvme = function((0xb1, 19, 3), 0x1234, 0x4321, 0x010802);
    let other = function((3, 1, 5), 1, 2, 0x010802);
    let iommu = function((0, 0, 2), 1, 3, 0x080601);
    let ahci = function((1, 4, 1), 1, 4, 0x010601);
    for (platform, devices, allow) in [
        (BARE, &[ahci, nvme][..], true),
        (BARE, &[other, nvme], false),
        (BARE, &[nvme, iommu], false),
        (
            Platform {
                acpi: Acpi::Refused,
                ..BARE
            },
            &[nvme],
            false,
        ),
        (
            Platform {
                acpi: Acpi::NoRsdp,
                ..BARE
            },
            &[nvme],
            false,
        ),
        (AMD, &[nvme], false),
        (
            Platform {
                ivrs: Ivrs::Invalid,
                ..BARE
            },
            &[nvme],
            false,
        ),
        (Platform { dmar: true, ..BARE }, &[nvme], false),
    ] {
        for strict in [true, false] {
            let mut words = parse([b"nvme-write=DISK".as_slice()].into_iter(), TABLE).unwrap();
            words.select_installed(platform, devices, strict, |_| false, |_| false);
            let expected = allow && !strict;
            assert_eq!(words.installed_uncontained, expected.then_some(nvme.at));
            let facts = Facts {
                functions: devices,
                platform,
                request: words.request(),
            };
            assert_eq!(
                binds(TABLE, &facts, dma_policy::NVME.owner, &nvme),
                expected
            );
        }
    }
}

#[test]
fn guided_installed_network_gets_one_exact_handoff_without_selecting_a_disk() {
    let nvme = function((17, 4, 1), 0x1234, 0x4321, 0x010802);
    let other = function((6, 8, 2), 1, 2, 0x010802);
    let legacy = fw(function((9, 3, 0), 0x8086, 0x100e, 0x020000));
    let intel = fw(function((3, 1, 4), 0x8086, 0x15b7, 0x020000));
    let rtl = function((2, 1, 5), 0x10ec, 0x8125, 0x020000);
    let iommu = function((5, 1, 0), 1, 3, 0x080600);
    let line = "durable=0 net fsd served dma-contain=storage halt-on-exit block-partition=abcdefff-1234-5678-1234-56789abcdef0";
    let words = || line.split_ascii_whitespace().map(str::as_bytes);
    let select = |platform, devices: &[PciFunction], strict, override_family| {
        let mut request = parse(words(), TABLE).unwrap();
        request.select_installed(
            platform,
            devices,
            strict,
            |key| words().any(|w| w == key) || (override_family && key == b"net-rtl8125"),
            |_| false,
        );
        assert_eq!(request.installed_uncontained, None);
        request
    };
    for (platform, nic, driver, owner) in [
        (QEMU, legacy, "e1000", dma_policy::E1000.owner),
        (BARE, intel, "i219", dma_policy::I219.owner),
    ] {
        for devices in [&[nvme, nic][..], &[nic, other, nvme]] {
            let request = select(platform, devices, false, false);
            assert_eq!(request.selected().len(), 1);
            let facts = Facts {
                platform,
                functions: devices,
                request: request.request(),
            };
            assert!(facts.request.selects(driver, nic.at));
            assert!(check_selections(&facts, TABLE).is_ok());
            assert_eq!(
                choose(TABLE, Some(&facts), owner, |_, _| {}),
                Choice::Bind(nic.at)
            );
            assert_eq!(
                disposition(TABLE, &facts, &nic, Quiesce::Resolved),
                Disposition::Left(Left::DriverBinds)
            );
            assert!(select(platform, devices, true, false).selected().is_empty());
            assert!(select(platform, devices, false, true).selected().is_empty());
        }
    }
    for devices in [
        &[nvme, rtl][..],
        &[legacy, iommu],
        &[
            nvme,
            PciFunction {
                class: 0x030000,
                ..legacy
            },
        ],
        &[
            nvme,
            PciFunction {
                header: 1,
                ..legacy
            },
        ],
    ] {
        assert!(select(BARE, devices, false, false).selected().is_empty());
    }
    for platform in [
        AMD,
        Platform {
            ivrs: Ivrs::Invalid,
            ..BARE
        },
        Platform {
            acpi: Acpi::Refused,
            ..BARE
        },
        Platform { dmar: true, ..BARE },
    ] {
        assert!(
            select(platform, &[nvme, legacy], false, false)
                .selected()
                .is_empty()
        );
    }
}

#[test]
fn ordinary_console_requires_known_direct_addresses_and_preserves_scanout() {
    let functions = physical();
    let mut facts = Facts {
        platform: BARE,
        functions: &functions,
        request: Words::NONE.request(),
    };
    let usb = functions[2].at;
    assert!(direct_usb(&facts, usb, false, false));
    assert!(!direct_usb(&facts, functions[3].at, false, false));
    assert!(!direct_usb(&facts, usb, true, true));
    assert_eq!(scanout_master(&facts), Some(functions[1].at));
    facts.platform.framebuffer = false;
    assert_eq!(scanout_master(&facts), None);
    facts.platform = AMD;
    assert!(!direct_usb(&facts, usb, false, false));
    assert!(direct_usb(&facts, usb, false, true));
    facts.platform.ivrs = Ivrs::Invalid;
    assert!(!direct_usb(&facts, usb, false, true));
    facts.platform = BARE;
    facts.platform.dmar = true;
    assert!(!direct_usb(&facts, usb, false, true));
    facts.platform = BARE;
    facts.platform.acpi = Acpi::NoRsdp;
    assert!(direct_usb(&facts, usb, false, false));
    facts.platform.acpi = Acpi::Refused;
    assert!(!direct_usb(&facts, usb, false, false));
}

#[test]
fn ordinary_console_never_redirects_an_explicit_exception() {
    let mut functions = physical();
    let usb = functions[2].at;
    let words = parse(
        [
            b"dma-experimental".as_slice(),
            b"dma-uncontained=xhci@00:15.0",
        ]
        .into_iter(),
        TABLE,
    )
    .unwrap();
    let inspect = |functions: &[PciFunction]| {
        let facts = Facts {
            platform: BARE,
            functions,
            request: words.request(),
        };
        assert!(!direct_usb(&facts, usb, false, false));
        check_selections(&facts, TABLE)
    };
    assert!(inspect(&functions).is_err());
    functions.push(function((0, 0x15, 0), 1, 2, 0x0c0330));
    assert!(inspect(&functions).is_ok());
    functions[2].caps = Caps::Unread;
    assert!(!direct_usb(
        &Facts {
            platform: BARE,
            functions: &functions,
            request: Words::NONE.request()
        },
        usb,
        false,
        false
    ));
}

#[test]
fn console_retirement_requires_fresh_arm_even_if_selected() {
    let grant = ConsoleArm::unmanaged();
    let arm = |at| {
        grant
            .gate(at, false)
            .unwrap_or(Gate::Arm(Under::ExperimentalSelected))
    };
    grant.issue(7);
    assert!(grant.probing(7));
    assert!(matches!(arm(8), Gate::Refuse(_)));
    assert_eq!(arm(7), Gate::Arm(Under::TrustedKeyboard));
    assert!(matches!(arm(7), Gate::Refuse(_)));
    grant.issue(7);
    grant.revoke();
    assert!(!grant.probing(7));
    assert!(matches!(arm(7), Gate::Refuse(_)));
    grant.issue(7);
    assert!(matches!(grant.gate(7, true), Some(Gate::Refuse(_))));
    assert!(matches!(arm(7), Gate::Refuse(_)));
    grant.issue(7);
    assert_eq!(arm(7), Gate::Arm(Under::TrustedKeyboard));
    grant.revoke();
    grant.issue(8);
    assert!(matches!(arm(7), Gate::Refuse(_)));
    assert_eq!(arm(8), Gate::Arm(Under::TrustedKeyboard));
}

#[test]
fn console_keeps_required_targets_with_live_display() {
    for word in [
        "ahci@05:00.1,rtl8125@01:00.0",
        "ahci@05:00.1",
        "nvme@00:07.0",
        "xhci@00:08.0",
        "ahci@05:00.1,hda@00:09.0",
    ] {
        let target = dma_contain::parse_named(word.as_bytes()).unwrap();
        assert!(!prefer_direct(Some(target), true, false), "{word}");
    }
    assert!(prefer_direct(None, true, false));
    let audio = dma_contain::parse_named(b"hda@00:09.0").unwrap();
    assert!(prefer_direct(Some(audio), true, false));
    assert!(!prefer_direct(Some(audio), true, true));
}

#[test]
fn installed_ahci_needs_positive_absence_or_containment() {
    let hba = function((0xab, 17, 6), 0x1234, 0x4321, 0x010601);
    let other = function((1, 1, 0), 1, 2, 0x010601);
    let iommu = function((0, 0, 2), 1, 3, 0x080600);
    for (platform, devices, allow) in [
        (BARE, &[hba][..], true),
        (BARE, &[other, hba], false),
        (BARE, &[hba, iommu], false),
        (
            Platform {
                acpi: Acpi::Refused,
                ..BARE
            },
            &[hba],
            false,
        ),
        (
            Platform {
                acpi: Acpi::NoRsdp,
                ..BARE
            },
            &[hba],
            false,
        ),
        (AMD, &[hba], false),
        (
            Platform {
                ivrs: Ivrs::Invalid,
                ..BARE
            },
            &[hba],
            false,
        ),
        (Platform { dmar: true, ..BARE }, &[hba], false),
    ] {
        for strict in [true, false] {
            let mut words = parse([b"ahci-write=DISK".as_slice()].into_iter(), TABLE).unwrap();
            words.select_installed(platform, devices, strict, |_| false, |_| false);
            assert_eq!(words.installed_uncontained.is_some(), allow && !strict);
            let facts = Facts {
                functions: devices,
                platform,
                request: words.request(),
            };
            assert_eq!(
                binds(TABLE, &facts, dma_policy::AHCI_BLOCK.owner, &hba),
                allow && !strict
            );
        }
    }
}

#[test]
fn contained_net_collects_before_discovery_even_without_ordinary_quiesce() {
    let nic = function((0x52, 9, 7), 0x8086, 0x15b7, 0x020000);
    let net = line(&["net"]);
    assert!(!reports_and_quiesces(false, true, false));
    assert_eq!(bind_plan::network_backend(&[], net), Err("Absent"));
    assert_eq!(
        bind_plan::network_backend(&[nic], net),
        Ok(crate::nic_link::Backend::I219)
    );
    let device = source("src/nic_device.rs");
    let discover = between(&device, "pub fn discover(", "\n}\n");
    let collect = discover
        .find("crate::bind::collect(")
        .expect("missing PCI census");
    assert!(collect < discover.find("crate::bind::seen()").unwrap());
    assert!(collect < discover.find("bind_plan::network_backend(").unwrap());
}

#[test]
fn explicit_82540_selects_only_the_requested_family() {
    use crate::nic_link::Backend::Legacy;
    let legacy = function((0x94, 12, 3), 0x8086, 0x100e, 0x020000);
    let intel = function((7, 2, 1), 0x8086, 0x156f, 0x020000);
    let realtek = function((1, 3, 7), 0x10ec, 0x8125, 0x020000);
    for devices in [[legacy, intel, realtek], [realtek, intel, legacy]] {
        assert!(bind_plan::network_backend(&devices, line(&["net"])).is_err());
        assert_eq!(
            bind_plan::network_backend(&devices, line(&["net", "net-82540"])),
            Ok(Legacy)
        );
        for other in ["net-i219", "net-rtl8125"] {
            let words = ["net-probe", "net-82540", other];
            assert!(bind_plan::network_backend(&devices, line(&words)).is_err());
        }
    }
}

#[test]
fn installed_plain_net_binds_one_direct_capable_nic_only_without_a_remapper() {
    let hba = function((4, 3, 2), 0x1234, 0x4321, 0x010601);
    let legacy = function((0x91, 23, 1), 0x8086, 0x100e, 0x020000);
    let intel = function((1, 6, 2), 0x8086, 0x15b7, 0x020000);
    let rtl = function((2, 7, 0), 0x10ec, 0x8125, 0x020000);
    let iommu = function((3, 2, 0), 1, 3, 0x080600);
    let plain = ["durable=0", "net", "fsd", "served", "ahci-write=DISK"];
    let check = |platform, devices: &[PciFunction], strict, options: &[&str], owner, expected| {
        let mut words = parse(options.iter().map(|w| w.as_bytes()), TABLE).unwrap();
        words.select_installed(platform, devices, strict, line(options), |_| false);
        let facts = Facts {
            platform,
            functions: devices,
            request: words.request(),
        };
        assert_eq!(choose(TABLE, Some(&facts), owner, |_, _| {}), expected);
        check_selections(&facts, TABLE).unwrap();
    };
    for option in ["net-i219", "net-82540", "net-rtl8125", "dma-experimental"] {
        let mut options = plain.to_vec();
        options.push(option);
        check(
            BARE,
            &[legacy, hba],
            false,
            &options,
            "e1000",
            Choice::Refused,
        );
    }
    for platform in [BARE, QEMU] {
        check(
            platform,
            &[legacy, hba],
            false,
            &plain,
            "e1000",
            Choice::Bind(legacy.at),
        );
        check(
            platform,
            &[hba, intel],
            false,
            &plain,
            dma_policy::I219.owner,
            Choice::Bind(intel.at),
        );
    }
    for platform in [
        AMD,
        Platform { dmar: true, ..BARE },
        Platform {
            acpi: Acpi::Refused,
            ..BARE
        },
    ] {
        check(
            platform,
            &[legacy, hba],
            false,
            &plain,
            "e1000",
            Choice::Refused,
        );
    }
    check(
        BARE,
        &[legacy, iommu, hba],
        false,
        &plain,
        "e1000",
        Choice::Refused,
    );
    // With no reported link the lower eligible PCI address wins,
    // including when the firmware enumerates the other family first.
    for devices in [[legacy, intel, hba], [hba, intel, legacy]] {
        check(BARE, &devices, false, &plain, "e1000", Choice::Refused);
        check(
            BARE,
            &devices,
            false,
            &plain,
            dma_policy::I219.owner,
            Choice::Bind(intel.at),
        );
    }
    check(
        BARE,
        &[rtl, hba],
        false,
        &plain,
        dma_policy::RTL8125.owner,
        Choice::Refused,
    );
    check(BARE, &[legacy, hba], true, &plain, "e1000", Choice::Refused);
    check(
        BARE,
        &[legacy, hba],
        false,
        &["durable=0", "net", "fsd", "ahci-write=DISK"],
        "e1000",
        Choice::Refused,
    );
    check(
        BARE,
        &[legacy, hba],
        false,
        &["ahci-write=DISK", "net"],
        "e1000",
        Choice::Refused,
    );
    check(
        BARE,
        &[legacy, hba],
        false,
        &["ahci-write=DISK", "fsd", "served"],
        "e1000",
        Choice::Refused,
    );
}

#[test]
fn network_backend_discovers_the_exact_rtl8125_containment_target() {
    let mut nic = function((0xad, 0x1a, 2), 0x10ec, 0x8125, 0x020000);
    nic.contain = ContainCheck::Containable;
    let plan = |functions: &[PciFunction], words: &[&str]| {
        let facts = Facts {
            platform: AMD,
            functions,
            request: Request::NONE,
        };
        automatic(TABLE, &facts, line(words), line(words))
    };
    let expected = Automatic::Contain(dma_contain::Word {
        rtl8125: Some(bdf(0xad, 0x1a, 2)),
        ..dma_contain::Word::NONE
    });
    assert_eq!(plan(&[nic], &["net"]), expected);
    assert_eq!(plan(&[nic], &["net-probe"]), expected);
    assert_eq!(plan(&[nic], &[]), Automatic::Nothing);
    assert_eq!(plan(&[nic], &["net", "net-i219"]), Automatic::Nothing);
    let other = function((4, 1, 0), 0x8086, 0x100e, 0x020000);
    assert_eq!(plan(&[other, nic], &["net"]), Automatic::Nothing);
    nic.contain = ContainCheck::Refused("sibling");
    assert_eq!(plan(&[nic], &["net"]), Automatic::Nothing);
}

#[test]
fn network_backend_follows_ethernet_family_and_rejects_ambiguity() {
    use crate::nic_link::Backend::*;
    let unknown = function((1, 0, 1), 0x8086, 0xffff, 0x020000);
    let net = line(&["net"]);
    for (vendor, id, backend) in [
        (0x8086, 0x15b7, I219),
        (0x10ec, 0x8125, Rtl8125),
        (0x8086, 0x100e, Legacy),
    ] {
        let wrong = function((2, 7, 5), vendor, id, 0x028000);
        let nic = function((0xb9, 11, 4), vendor, id, 0x020000);
        let moved = function((0x41, 25, 0), vendor, id, 0x020001);
        assert!(bind_plan::network_backend(&[unknown, wrong], net).is_err());
        assert_eq!(
            bind_plan::network_backend(&[unknown, wrong, nic], net),
            Ok(backend)
        );
        assert_eq!(bind_plan::network_backend(&[moved], net), Ok(backend));
        assert!(bind_plan::network_backend(&[nic, moved], net).is_err());
        assert!(bind_plan::supporting_row(TABLE, &wrong).is_none());
    }
    let intel = function((7, 2, 1), 0x8086, 0x156f, 0x020000);
    let realtek = function((1, 3, 7), 0x10ec, 0x8125, 0x020000);
    for devices in [[intel, realtek], [realtek, intel]] {
        assert!(bind_plan::network_backend(&devices, net).is_err());
        assert_eq!(
            bind_plan::network_backend(&devices, line(&["net", "net-i219"])),
            Ok(I219)
        );
        assert_eq!(
            bind_plan::network_backend(&devices, line(&["net", "net-rtl8125"])),
            Ok(Rtl8125)
        );
    }
    assert!(bind_plan::network_backend(&[], net).is_err());
}

/// The installed boot's NIC choice on `functions`, as src/storage_scan.rs
/// makes it: the census names disks and a sole NIC, then one of several.
fn installed_nic(
    platform: Platform,
    functions: &[PciFunction],
    strict: bool,
    ready: impl Fn(&PciFunction) -> bool,
    link: impl Fn(&PciFunction) -> bool,
) -> (dma_contain::Named, Option<Port>) {
    let facts = Facts {
        platform,
        functions,
        request: Request::NONE,
    };
    let vtd = platform.dmar;
    let mut slots = [dma_contain::Bdf::default(); 4];
    let (mut named, _, _) = storage_targets(
        &facts,
        true,
        vtd,
        strict,
        &mut slots,
        &mut [dma_contain::Bdf::default(); 4],
    );
    let port = storage_port(&facts, vtd, strict, &mut named, ready, link);
    (named, port)
}

fn nics(named: &dma_contain::Named, functions: &[PciFunction]) -> Vec<Function> {
    functions
        .iter()
        .filter(|f| storage_nic(f, named).is_some())
        .map(|f| f.at)
        .collect()
}

#[test]
fn an_installed_boot_uses_the_first_of_two_ports_without_link() {
    let functions = igner();
    for strict in [false, true] {
        let (named, port) = installed_nic(AMD, &functions, strict, |_| true, |_| false);
        assert_eq!(nics(&named, &functions), [at(1, 0, 0)]);
        assert_eq!(named.word.ahci, Some(bdf(5, 0, 1)));
        assert_eq!(named.targets().count(), 2);
        assert_eq!(
            port,
            Some(Port {
                at: at(1, 0, 0),
                number: 1,
                of: 2,
                link: false
            })
        );
    }
    // Both cabled: still the first.
    let (named, port) = installed_nic(AMD, &functions, false, |_| true, |_| true);
    assert_eq!(nics(&named, &functions), [at(1, 0, 0)]);
    assert!(port.unwrap().link);
}

#[test]
fn an_installed_boot_prefers_the_port_with_link() {
    let functions = igner();
    let (named, port) = installed_nic(AMD, &functions, false, |_| true, |f| f.at == at(2, 0, 0));
    assert_eq!(nics(&named, &functions), [at(2, 0, 0)]);
    assert_eq!(named.targets().count(), 2);
    assert_eq!(
        port,
        Some(Port {
            at: at(2, 0, 0),
            number: 2,
            of: 2,
            link: true
        })
    );
}

/// A port firmware still drives would refuse the whole entry, storage
/// included, so it is never chosen and its registers are not read.
#[test]
fn a_port_that_did_not_stop_is_not_chosen() {
    let functions = igner();
    let (named, port) = installed_nic(
        AMD,
        &functions,
        false,
        |f| f.at != at(1, 0, 0),
        |f| {
            assert_ne!(f.at, at(1, 0, 0));
            false
        },
    );
    assert_eq!(nics(&named, &functions), [at(2, 0, 0)]);
    assert_eq!(port.map(|p| (p.number, p.of)), Some((2, 2)));
    let (named, port) = installed_nic(AMD, &functions, false, |_| false, |_| true);
    assert_eq!(nics(&named, &functions), []);
    assert_eq!(port, None);
    assert_eq!(named.word.ahci, Some(bdf(5, 0, 1)));
}

/// The installed entry after the quiesce, with `running` still mastering:
/// what is named, and what refuses the unit.
fn installed_entry(
    functions: &[PciFunction],
    running: &[Function],
) -> (dma_contain::Named, Option<Function>) {
    let masters = |f: Function| running.contains(&f);
    let facts = Facts {
        functions,
        platform: AMD,
        request: Request::NONE,
    };
    let mut sata = [dma_contain::Bdf::default(); 4];
    let (mut named, _, _) = storage_targets(
        &facts,
        true,
        false,
        false,
        &mut sata,
        &mut [dma_contain::Bdf::default(); 4],
    );
    release_running_port(&mut named, masters);
    storage_port(
        &facts,
        false,
        false,
        &mut named,
        |f| !masters(f.at),
        |_| false,
    );
    let blocker = entry_blocker(&facts, functions.len(), None, |f| {
        masters(f) && names_target(&named, f)
    });
    let refused = match blocker {
        Some(Blocker::Master(f)) => Some(f.at),
        Some(Blocker::Incomplete { .. }) => panic!("all functions are held"),
        None => None,
    };
    (named, refused)
}

#[test]
fn a_running_port_costs_only_the_network() {
    let (first, second, disk) = (at(1, 0, 0), at(2, 0, 0), at(5, 0, 1));
    let two = igner();
    let one = igner_one_port();
    for (functions, running, used) in [
        (&two[..], &[first][..], &[second][..]),
        (&two, &[second], &[first]),
        (&two, &[first, second], &[]),
        (&one, &[first], &[]),
    ] {
        let (named, refused) = installed_entry(functions, running);
        assert_eq!(nics(&named, functions), used, "{running:?}");
        assert_eq!(named.word.ahci, Some(bdf(5, 0, 1)));
        assert_eq!(refused, None, "{running:?}");
        // A running disk still refuses, whatever the ports do.
        let (named, refused) = installed_entry(functions, &[running, &[disk]].concat());
        assert_eq!(named.word.ahci, Some(bdf(5, 0, 1)));
        assert_eq!(refused, Some(disk));
    }
    let (named, refused) = installed_entry(&two, &[disk]);
    assert_eq!(nics(&named, &two), [first]);
    assert_eq!(refused, Some(disk));
}

#[test]
fn only_a_network_port_loses_its_name() {
    let mut named = dma_contain::Named {
        word: dma_contain::Word::NONE,
        intel_eth: Some(bdf(0, 0x1f, 6)),
    };
    named.word.ahci = Some(bdf(0, 0x17, 0));
    named.word.nvme = Some(bdf(3, 0, 0));
    named.word.xhci = Some(bdf(0, 0x14, 0));
    let before = named;
    assert!(!release_running_port(&mut named, |f| f != at(0, 0x1f, 6)));
    assert_eq!(named, before);
    assert!(release_running_port(&mut named, |_| true));
    assert_eq!(named.intel_eth, None);
    assert_eq!(named.word, before.word);
}

#[test]
fn the_running_port_notice_is_plain() {
    let text = |running, used| {
        let mut out = String::new();
        running_port_notice(&mut out, running, used).unwrap();
        out
    };
    assert_eq!(text(0, true), "");
    assert_eq!(text(0, false), "");
    assert_eq!(
        text(1, true),
        "The firmware left another network port running. ABSD will not use that port.\n"
    );
    for running in [1, 2] {
        assert_eq!(
            text(running, false),
            "The firmware left the network running, so ABSD starts without it. \
             Your disk is not affected. To use the network, turn off network boot \
             (PXE) in the firmware settings and restart.\n"
        );
    }
}

#[test]
fn a_sole_eligible_port_is_used_as_before_and_never_read() {
    let untouched = |_: &PciFunction| -> bool { panic!("a sole port is not inspected") };
    let sole = igner_one_port();
    let (named, port) = installed_nic(AMD, &sole, false, untouched, untouched);
    assert_eq!(nics(&named, &sole), [at(1, 0, 0)]);
    assert_eq!(port, None);
    // The operator's checks refuse one port of two, whichever it is.
    for (refused, used) in [(1, at(2, 0, 0)), (2, at(1, 0, 0))] {
        let mut functions = igner();
        functions[refused].contain = ContainCheck::Refused("path");
        let (named, port) = installed_nic(AMD, &functions, false, untouched, untouched);
        assert_eq!(nics(&named, &functions), [used]);
        assert_eq!(port, None);
    }
}

/// Unsupported and refused ports are no choice: not counted, not read and
/// never named, whatever their link.
#[test]
fn an_ineligible_port_is_not_a_choice() {
    let mut refused = function((6, 0, 0), 0x10ec, 0x8125, 0x020000);
    refused.contain = ContainCheck::Refused("path");
    let others = [
        function((0, 3, 0), 0x8086, 0x100e, 0x020000),
        function((0, 0x1f, 6), 0x8086, 0x15b7, 0x020000),
        function((0, 4, 0), 0x1af4, 0x1000, 0x020000),
        refused,
    ];
    let functions = [&others[..], &igner()].concat();
    let (named, port) = installed_nic(
        AMD,
        &functions,
        false,
        |_| true,
        |f| {
            assert!(!others.iter().any(|other| other.at == f.at));
            f.at == at(2, 0, 0)
        },
    );
    assert_eq!(nics(&named, &functions), [at(2, 0, 0)]);
    assert_eq!(named.intel_eth, None);
    assert_eq!(port.map(|p| (p.number, p.of)), Some((2, 2)));
}

#[test]
fn vtd_names_one_port_across_both_families() {
    let sata = function((0, 0x17, 0), 0x8086, 0x9d03, 0x010601);
    let intel = function((0, 0x1f, 6), 0x8086, 0x15b7, 0x020000);
    let rtl = function((1, 0, 0), 0x10ec, 0x8125, 0x020000);
    let platform = Platform {
        dmar: true,
        dmar_valid: true,
        ..BARE
    };
    let functions = [sata, intel, rtl];
    for (linked, used) in [(None, intel), (Some(intel), intel), (Some(rtl), rtl)] {
        let (named, port) = installed_nic(
            platform,
            &functions,
            false,
            |_| true,
            |f| Some(f.at) == linked.map(|l| l.at),
        );
        assert_eq!(nics(&named, &functions), [used.at]);
        // One of the two NIC slots, beside the one SATA slot.
        assert_eq!(named.targets().count(), 2);
        assert_eq!(named.word.ahci, Some(super::bdf(sata.at)));
        assert_eq!(port.map(|p| (p.at, p.of)), Some((used.at, 2)));
    }
}

#[test]
fn no_port_is_chosen_without_a_domain_or_a_disk() {
    let untouched = |_: &PciFunction| -> bool { panic!("nothing to choose") };
    // No remapper: the RTL8125 has no path outside a domain.
    let (named, port) = installed_nic(BARE, &igner(), false, untouched, untouched);
    assert_eq!((named.word.rtl8125, port), (None, None));
    // No usable disk: the census stays empty and the operator is not entered.
    let ports: Vec<_> = igner()
        .into_iter()
        .filter(|f| f.class == 0x020000)
        .collect();
    let (named, port) = installed_nic(AMD, &ports, false, untouched, untouched);
    assert!(named.is_census());
    assert_eq!(port, None);
}

#[test]
fn a_boot_without_a_remapper_grants_one_of_several_direct_ports() {
    let words = || {
        "durable=0 net fsd served dma-contain=storage"
            .split(' ')
            .map(str::as_bytes)
    };
    let nvme = function((17, 4, 1), 0x1234, 0x4321, 0x010802);
    let legacy = fw(function((2, 0, 0), 0x8086, 0x100e, 0x020000));
    let intel = fw(function((3, 1, 4), 0x8086, 0x15b7, 0x020000));
    let twin = PciFunction {
        at: at(4, 0, 0),
        ..legacy
    };
    let rtl = function((1, 0, 0), 0x10ec, 0x8125, 0x020000);
    // The RTL8125 has no direct path, so it is not one of the choices.
    for (devices, linked, used, number, of) in [
        (&[nvme, legacy, intel][..], None, legacy, 1, 2),
        (&[nvme, legacy, intel], Some(intel), intel, 2, 2),
        (&[legacy, twin, nvme], Some(twin), twin, 2, 2),
        (&[rtl, nvme, legacy], Some(rtl), legacy, 1, 1),
    ] {
        let link = |f: &PciFunction| {
            assert!(of > 1, "a sole port is not read");
            linked.is_some_and(|l: PciFunction| l.at == f.at)
        };
        let select = |strict| {
            let mut request = parse(words(), TABLE).unwrap();
            let chosen = request.select_installed(
                BARE,
                devices,
                strict,
                |key| words().any(|w| w == key),
                link,
            );
            (request, chosen)
        };
        let (request, chosen) = select(false);
        let port = chosen.expect("one direct port").1;
        assert_eq!((port.at, port.number, port.of), (used.at, number, of));
        let facts = Facts {
            platform: BARE,
            functions: devices,
            request: request.request(),
        };
        // Exactly one Ethernet function may arm.
        let armed: Vec<_> = devices
            .iter()
            .filter(|f| {
                f.class == 0x020000
                    && [
                        dma_policy::E1000.owner,
                        dma_policy::I219.owner,
                        dma_policy::RTL8125.owner,
                    ]
                    .iter()
                    .any(|owner| binds(TABLE, &facts, owner, f))
            })
            .map(|f| f.at)
            .collect();
        assert_eq!(armed, [used.at]);
        let (request, chosen) = select(true);
        assert!(request.selected().is_empty() && chosen.is_none());
    }
}

#[test]
fn the_port_notice_is_plain_and_only_for_a_choice() {
    let text = |number, of, link| {
        let mut out = String::new();
        let port = Port {
            at: at(2, 0, 0),
            number,
            of,
            link,
        };
        port_notice(&mut out, &port, [2, 0x12, 0x51, 0x25, 0, 1]).unwrap();
        out
    };
    assert_eq!(text(1, 1, false), "");
    assert_eq!(
        text(2, 2, true),
        "ABSD can use 2 network ports on this computer, one at a time. It is using the second (MAC 02:12:51:25:00:01), which has a cable connected.\n"
    );
    assert_eq!(
        text(1, 2, false),
        "ABSD can use 2 network ports on this computer, one at a time. It is using the first (MAC 02:12:51:25:00:01). If your network cable is in another port, move it to this one.\n"
    );
    assert!(text(5, 6, false).contains("using number 5 (MAC"));
}

#[test]
fn port_choice_survives_inventory_permutations() {
    let mut ports: Vec<_> = igner()
        .into_iter()
        .filter(|f| bind_plan::ethernet_backend(f).is_some())
        .collect();
    let mut peer = ports[0];
    peer.at = at(2, 0, 1);
    ports.push(peer);
    let low = at(1, 0, 0);
    let middle = at(2, 0, 0);
    let high = at(2, 0, 1);
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let inventory = order.map(|i| ports[i]);
        for (blocked, up, expected, number) in [
            (None, vec![], low, 1),
            (None, vec![middle, high], middle, 2),
            (None, vec![low, middle, high], low, 1),
            (Some(low), vec![low, high], high, 3),
            (Some(low), vec![low], middle, 2),
        ] {
            let (f, port) = choose_port(
                inventory.iter(),
                |f| blocked != Some(f.at),
                |f| {
                    assert_ne!(Some(f.at), blocked);
                    up.contains(&f.at)
                },
            )
            .unwrap();
            assert_eq!(f.at, expected);
            assert_eq!(
                port,
                Port {
                    at: expected,
                    number,
                    of: 3,
                    link: up.contains(&expected)
                }
            );
        }
    }
}

#[test]
fn linked_preference_survives_addition_but_never_overrides_readiness() {
    let ports: Vec<_> = igner()
        .into_iter()
        .filter(|f| bind_plan::ethernet_backend(f).is_some())
        .collect();
    let [other, preferred] = [ports[0], ports[1]];
    let mut added = other;
    added.at = at(0, 1, 0);
    for inventory in [
        [added, preferred, other],
        [preferred, other, added],
        [other, added, preferred],
    ] {
        for (ready, up, duplicate, expected) in [
            (true, true, false, preferred.at),
            (false, true, false, added.at),
            (true, false, false, added.at),
            (true, true, true, added.at),
        ] {
            let (_, port) = choose_port(
                inventory.iter(),
                |f| ready || f.at != preferred.at,
                |f| {
                    assert!(ready || f.at != preferred.at);
                    if f.at == preferred.at && !up {
                        PortLink::Down
                    } else if f.at == preferred.at || (duplicate && f.at == other.at) {
                        PortLink::Preferred
                    } else {
                        PortLink::Up
                    }
                },
            )
            .unwrap();
            assert_eq!(port.at, expected);
        }
    }
}

#[test]
fn vtd_requests_sata_inventory_independently_of_controller_count() {
    let mut controllers = Vec::new();
    let mut banks = [dma_contain::Bdf::default(); crate::amdvi::STORAGE_BANKS];
    for n in 0..=banks.len() + 1 {
        let facts = Facts {
            platform: Platform { dmar: true, ..BARE },
            functions: &controllers,
            request: Request::NONE,
        };
        let (named, seen, _) = storage_targets(
            &facts,
            false,
            true,
            true,
            &mut banks,
            &mut [dma_contain::Bdf::default(); 4],
        );
        assert_eq!(seen, n);
        assert_eq!(named.word.ahci.is_some(), n > 0);
        for (f, slot) in controllers.iter().zip(banks) {
            assert_eq!(slot, super::bdf(f.at));
        }
        controllers.insert(0, function((0, n as u8 + 1, 0), 0x8086, 0x2922, 0x010601));
    }
}

#[test]
fn vtd_requests_flash_inventory_even_with_multiple_controllers() {
    let mut controllers = Vec::new();
    for n in 0..=crate::amdvi::STORAGE_BANKS + 1 {
        let facts = Facts {
            platform: Platform { dmar: true, ..BARE },
            functions: &controllers,
            request: Request::NONE,
        };
        for installed in [false, true] {
            let (named, _, _) = storage_targets(
                &facts,
                installed,
                true,
                true,
                &mut [],
                &mut [dma_contain::Bdf::default(); 4],
            );
            assert_eq!(
                named.word.nvme,
                controllers.first().map(|f| super::bdf(f.at))
            );
        }
        controllers.insert(0, function((0, n as u8 + 1, 0), 0x1234, 0x4321, 0x010802));
    }
}

#[test]
fn amd_flash_inventory_keeps_eligible_functions_after_a_refusal() {
    let mut unavailable = function((1, 0, 0), 0x1b36, 0x0010, 0x010802);
    unavailable.contain = ContainCheck::Refused("unit-unavailable");
    let mut controllers = vec![unavailable];
    let mut slots = [dma_contain::Bdf::default(); crate::amdvi::STORAGE_BANKS];
    for n in 0..=slots.len() + 1 {
        let facts = Facts {
            platform: AMD,
            functions: &controllers,
            request: Request::NONE,
        };
        let (named, _, total) = storage_targets(&facts, true, false, true, &mut [], &mut slots);
        assert_eq!(total, n);
        assert_eq!(
            named.word.nvme,
            (n > 0).then(|| super::bdf(controllers[1].at))
        );
        for (expected, slot) in controllers[1..].iter().zip(slots) {
            assert_eq!(slot, super::bdf(expected.at));
        }
        let mut next = function((2 + n as u8, 0, 0), 0x1b36, 0x0010, 0x010802);
        next.contain = ContainCheck::Containable;
        controllers.insert(1, next);
    }
}

#[test]
fn amd_sata_inventory_keeps_eligible_functions_after_a_refusal() {
    let mut unavailable = function((1, 0, 0), 0x8086, 0x2922, 0x010601);
    unavailable.contain = ContainCheck::Refused("unit-unavailable");
    let mut controllers = vec![unavailable];
    let mut slots = [dma_contain::Bdf::default(); crate::amdvi::STORAGE_BANKS];
    for n in 0..=slots.len() + 1 {
        let facts = Facts {
            platform: AMD,
            functions: &controllers,
            request: Request::NONE,
        };
        let (named, total, _) = storage_targets(&facts, true, false, true, &mut slots, &mut []);
        assert_eq!(total, n);
        assert_eq!(
            named.word.ahci,
            (n > 0).then(|| super::bdf(controllers[1].at))
        );
        for (expected, slot) in controllers[1..].iter().zip(slots) {
            assert_eq!(slot, super::bdf(expected.at));
        }
        let mut next = function((2 + n as u8, 0, 0), 0x8086, 0x2922, 0x010601);
        next.contain = ContainCheck::Containable;
        controllers.insert(1, next);
    }
}

#[test]
fn direct_storage_inventory_bounds_each_family_separately() {
    let mut sata = [dma_contain::Bdf::default(); crate::amdvi::STORAGE_BANKS];
    let mut flash = sata;
    let mut functions = Vec::new();
    for n in 0..=sata.len() + 1 {
        let facts = Facts {
            platform: BARE,
            functions: &functions,
            request: Request::NONE,
        };
        for installed in [false, true] {
            let (named, disks, drives) =
                storage_targets(&facts, installed, false, false, &mut sata, &mut flash);
            assert_eq!((disks, drives), (n, n));
            assert_eq!(named.word.ahci.is_some(), n > 0);
            assert_eq!(named.word.nvme.is_some(), n > 0);
            for (pair, (a, b)) in functions
                .as_chunks::<2>()
                .0
                .iter()
                .zip(sata.iter().zip(flash.iter()))
            {
                assert_eq!((*a, *b), (super::bdf(pair[0].at), super::bdf(pair[1].at)));
            }
            let (_, disks, drives) =
                storage_targets(&facts, installed, false, true, &mut sata, &mut flash);
            assert_eq!((disks, drives), (0, 0));
        }
        functions.push(function((n as u8, 1, 0), 0x8086, 0x2922, 0x010601));
        functions.push(function((n as u8, 2, 0), 0x1b36, 0x0010, 0x010802));
    }
}

#[test]
fn storage_location_priority_survives_an_earlier_peer_without_bypassing_admission() {
    const N: usize = crate::amdvi::STORAGE_BANKS;
    for (id, class) in [(0x2922, 0x010601), (0x0010, 0x010802)] {
        let vendor = if class == 0x010601 { 0x8086 } else { 0x1b36 };
        let mut devices: Vec<_> = (0..=N)
            .map(|n| {
                let mut f = function((n as u8 + 1, 0, 0), vendor, id, class);
                f.contain = ContainCheck::Containable;
                f
            })
            .collect();
        let prior = devices[N].at;
        for (platform, strict) in [
            (BARE, false),
            (Platform { dmar: true, ..BARE }, true),
            (AMD, true),
        ] {
            let select = |functions: &[PciFunction]| {
                let facts = Facts {
                    platform,
                    functions,
                    request: Request::NONE,
                };
                let mut sata = [dma_contain::Bdf::default(); N];
                let mut flash = sata;
                let (_, a, b) = super::storage_targets_with_hint(
                    &facts,
                    true,
                    platform.dmar,
                    strict,
                    &mut sata,
                    &mut flash,
                    Some(prior),
                );
                if class == 0x010601 {
                    assert_eq!(b, 0);
                    (a, sata)
                } else {
                    assert_eq!(a, 0);
                    (b, flash)
                }
            };
            let (count, before) = select(&devices[1..]);
            assert_eq!(count, N);
            assert!(before.contains(&super::bdf(prior)));
            for _ in 0..=N {
                let (count, after) = select(&devices);
                assert_eq!(count, N + 1);
                assert_eq!(after[0], super::bdf(prior));
                devices.rotate_left(1);
            }
            if strict && !platform.dmar {
                devices[N].contain = ContainCheck::Refused("unit-unavailable");
                let (count, after) = select(&devices);
                assert_eq!(count, N);
                assert!(!after.contains(&super::bdf(prior)));
            }
        }
    }
}

#[test]
fn mixed_ports_at_the_binding_plan_boundary() {
    // One entry goes to the installed disk. This exercises naming, not
    // simultaneous DMA grants. Never select from an incomplete inventory.
    const LIMIT: usize = 128;
    assert!(source("src/bind.rs").contains(&std::format!("pub const CAPACITY: usize = {LIMIT};")));
    let platform = Platform {
        dmar: true,
        dmar_valid: true,
        ..BARE
    };
    let sata = function((0, 0x17, 0), 0x8086, 0x9d03, 0x010601);
    for count in [0, 1, 2, 3, 4, 126, 127, 128] {
        let mut devices = std::vec![sata];
        for bus in 1..=count {
            let (vendor, device) = if bus % 2 == 0 {
                (0x8086, 0x15b7)
            } else {
                (0x10ec, 0x8125)
            };
            devices.push(function((bus, 0, 0), vendor, device, 0x020000));
        }
        for _ in 0..2 {
            devices.reverse();
            let facts = Facts {
                platform,
                functions: &devices,
                request: Request::NONE,
            };
            let mut entries = [Entry::EMPTY; LIMIT];
            let summary = plan(
                &Snapshot {
                    functions: &devices[..devices.len().min(LIMIT)],
                    seen: devices.len(),
                    platform,
                    request: Request::NONE,
                },
                TABLE,
                &mut entries,
            );
            assert_eq!(summary.seen, devices.len());
            assert_eq!(summary.planned, devices.len().min(LIMIT));
            assert_eq!(summary.dropped, devices.len().saturating_sub(LIMIT));
            if summary.dropped != 0 {
                continue;
            }
            for blocked in [None, Some(at(count, 0, 0))] {
                let mut sata_slots = [dma_contain::Bdf::default(); crate::amdvi::STORAGE_BANKS];
                let mut flash_slots = sata_slots;
                let (mut named, _, _) =
                    storage_targets(&facts, true, true, false, &mut sata_slots, &mut flash_slots);
                release_running_port(&mut named, |addr| blocked == Some(addr));
                storage_port(
                    &facts,
                    true,
                    false,
                    &mut named,
                    |f| blocked != Some(f.at),
                    |f| {
                        assert_ne!(blocked, Some(f.at));
                        f.at.bus == count
                    },
                );
                assert_eq!(named.word.ahci, Some(super::bdf(sata.at)));
                let expected = match count {
                    0 => Vec::new(),
                    1 if blocked.is_some() => Vec::new(),
                    _ if blocked.is_some() => std::vec![at(1, 0, 0)],
                    _ => std::vec![at(count, 0, 0)],
                };
                assert_eq!(nics(&named, &devices), expected);
            }
        }
    }
}
