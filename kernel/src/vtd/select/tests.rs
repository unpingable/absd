//! Host tests of unit selection and the graphics and region policy, over
//! synthetic tables. `client_facts()` is the machine `dmar::tests::client()`
//! describes: a display at 00:02.0, a root port 00:1c.4 to bus 4, and both
//! regions reserved in the memory map. Register values in the capability
//! tests are an Intel client unit's as Linux prints them at boot (public
//! capability words, no identifier) and the q35 model's.

extern crate std;
use super::*;
use crate::dmar::{self, Deviation, Field, Table};
use std::boxed::Box;
use std::vec;
use std::vec::Vec;

struct Machine {
    bridges: Vec<(Bdf, (u8, u8))>,
    displays: Vec<Bdf>,
    reserved: Vec<(u64, u64)>,
    devices: Vec<(u64, u64)>,
    /// PCI Express types where not an endpoint's (0), `None` for a
    /// conventional function.
    express: Vec<(Bdf, Option<u8>)>,
    physical_bits: u8,
    /// Functions that answer.
    present: Vec<Bdf>,
    /// Phantom function bits enabled, where not 0.
    phantom: Vec<(Bdf, u8)>,
    /// Header layouts where not a bridge's (1) or an endpoint's (0).
    headers: Vec<(Bdf, u8)>,
    /// Hot-plug capable bridges.
    hotplug: Vec<Bdf>,
    other_segment: Option<u16>,
}

impl Buses for Machine {
    fn bridge(&self, at: Bdf) -> Option<(u8, u8)> {
        self.bridges.iter().find(|(f, _)| *f == at).map(|&(_, b)| b)
    }

    fn upstream(&self, bus: u8) -> Option<Bdf> {
        let mut claims = self.bridges.iter().filter(|(_, (first, _))| *first == bus);
        let (bridge, _) = claims.next()?;
        claims.next().is_none().then_some(*bridge)
    }
}

impl Facts for Machine {
    fn display(&self, at: Bdf) -> bool {
        self.displays.contains(&at)
    }

    fn reserved(&self, base: u64, limit: u64) -> bool {
        self.reserved
            .iter()
            .any(|&(first, last)| first <= base && limit <= last)
    }

    fn device_memory(&self, base: u64, limit: u64) -> bool {
        self.devices
            .iter()
            .any(|&(first, last)| first <= limit && base <= last)
    }

    fn physical_bits(&self) -> u8 {
        self.physical_bits
    }

    fn each_function(&self, visit: &mut dyn FnMut(Bdf)) {
        self.present.iter().for_each(|&function| visit(function));
    }

    fn phantom_bits(&self, at: Bdf) -> u8 {
        self.phantom
            .iter()
            .find(|(f, _)| *f == at)
            .map_or(0, |&(_, bits)| bits)
    }

    fn header_type(&self, at: Bdf) -> u8 {
        self.headers
            .iter()
            .find(|(f, _)| *f == at)
            .map_or(u8::from(self.bridge(at).is_some()), |&(_, kind)| kind)
    }

    fn hotplug_capable(&self, at: Bdf) -> bool {
        self.hotplug.contains(&at)
    }

    fn other_segment(&self) -> Option<u16> {
        self.other_segment
    }

    fn express_type(&self, at: Bdf) -> Option<u8> {
        self.express
            .iter()
            .find(|(f, _)| *f == at)
            .map_or(Some(0), |&(_, kind)| kind)
    }
}

const fn bdf(bus: u8, device: u8, function: u8) -> Bdf {
    Bdf {
        bus,
        device,
        function,
    }
}

const GPU: Bdf = bdf(0, 2, 0);
const XHCI: Bdf = bdf(0, 20, 0);
const PORT: Bdf = bdf(0, 28, 4);
const NVME: Bdf = bdf(4, 0, 0);
const NIC: Bdf = bdf(0, 31, 6);

fn client_facts() -> Machine {
    Machine {
        bridges: vec![(PORT, (4, 4))],
        displays: vec![GPU],
        reserved: vec![(0x7a00_0000, 0x7fff_ffff)],
        devices: vec![],
        express: vec![],
        physical_bits: 39,
        present: vec![GPU, XHCI, PORT, NVME, NIC],
        phantom: vec![],
        headers: vec![],
        hotplug: vec![],
        other_segment: None,
    }
}

/// `client_facts()` and a second root port, 00:1d.0 to buses 6..=8, with a
/// PCI Express to PCI bridge 06:00.0 to buses 7..=8; on bus 7 a
/// conventional device 07:01.0 and a conventional PCI-to-PCI bridge 07:02.0
/// to bus 8, with a conventional device 08:00.0 below it.
const LEGACY_PORT: Bdf = bdf(0, 29, 0);
const PCIE_TO_PCI: Bdf = bdf(6, 0, 0);
const LEGACY: Bdf = bdf(7, 1, 0);
const PCI_TO_PCI: Bdf = bdf(7, 2, 0);
const BEHIND_TWO: Bdf = bdf(8, 0, 0);
/// What every request from bus 7 or 8 carries: the PCI Express to PCI
/// bridge's secondary bus, device 0, function 0 (busdma_iommu.c:210-227).
const ALIAS: Bdf = bdf(7, 0, 0);

fn alias_facts() -> Machine {
    let mut facts = client_facts();
    facts.bridges.extend([
        (LEGACY_PORT, (6, 8)),
        (PCIE_TO_PCI, (7, 8)),
        (PCI_TO_PCI, (8, 8)),
    ]);
    facts.express.extend([
        (LEGACY_PORT, Some(4)),
        (PCIE_TO_PCI, Some(EXPRESS_PCI_BRIDGE)),
        (LEGACY, None),
        (PCI_TO_PCI, None),
        (BEHIND_TWO, None),
    ]);
    // Behind the PCI Express to PCI bridge only 07:01.0 answers here.
    facts.present.extend([LEGACY_PORT, PCIE_TO_PCI, LEGACY]);
    facts
}

/// `alias_facts()` with more answering behind the PCI Express to PCI
/// bridge: 07:03.0, the PCI-to-PCI bridge 07:02.0 and 08:00.0 below it,
/// all reaching the units as 07:00.0.
const OTHER: Bdf = bdf(7, 3, 0);

fn crowded_facts() -> Machine {
    let mut facts = alias_facts();
    facts.express.push((OTHER, None));
    facts.present.extend([OTHER, PCI_TO_PCI, BEHIND_TWO]);
    facts
}

fn scope(kind: u8, enumeration: u8, bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    let mut bytes = vec![kind, (6 + path.len() * 2) as u8, 0, 0, enumeration, bus];
    for &(device, function) in path {
        bytes.extend_from_slice(&[device, function]);
    }
    bytes
}

fn drhd(flags: u8, base: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let length = 16 + scopes.iter().map(Vec::len).sum::<usize>();
    let mut bytes = vec![0, 0, length as u8, 0, flags, 0, 0, 0];
    bytes.extend_from_slice(&base.to_le_bytes());
    bytes.extend(scopes.iter().flatten());
    bytes
}

fn rmrr(base: u64, limit: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let length = 24 + scopes.iter().map(Vec::len).sum::<usize>();
    let mut bytes = vec![1, 0, length as u8, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(&base.to_le_bytes());
    bytes.extend_from_slice(&limit.to_le_bytes());
    bytes.extend(scopes.iter().flatten());
    bytes
}

fn table(structures: &[Vec<u8>]) -> Box<Table> {
    let mut bytes = vec![0; dmar::HEADER_BYTES];
    bytes[..4].copy_from_slice(b"DMAR");
    bytes[8] = 1;
    bytes[36] = 38;
    bytes.extend(structures.iter().flatten());
    let length = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[9] = 0u8.wrapping_sub(sum);
    parse(&bytes)
}

fn parse(bytes: &[u8]) -> Box<Table> {
    let mut table = Box::new(Table::EMPTY);
    dmar::parse(bytes, &mut table).unwrap();
    table
}

fn client() -> Box<Table> {
    parse(&dmar::tests::client())
}

const A: u64 = 0xfed9_0000;
const B: u64 = 0xfed9_1000;
const C: u64 = 0xfed9_2000;

#[test]
fn on_the_client_shape_the_include_all_unit_governs_everything_but_graphics() {
    let (table, facts) = (client(), client_facts());
    for function in [NVME, NIC, XHCI, PORT, bdf(0, 31, 0), bdf(9, 0, 0)] {
        assert_eq!(
            governing(&table, &facts, function),
            Ok(Governing {
                unit: 1,
                via: Via::IncludeAll
            })
        );
    }
    assert_eq!(
        governing(&table, &facts, GPU),
        Ok(Governing {
            unit: 0,
            via: Via::Explicit
        })
    );
}

#[test]
fn the_client_plan_leaves_graphics_alone_and_keeps_the_usb_region() {
    let (table, facts) = (client(), client_facts());
    for targets in [&[NVME, NIC][..], &[NIC], &[]] {
        let plan = plan(&table, &facts, targets).unwrap();
        assert_eq!(
            plan.units(),
            &[UnitAction::UntouchedGraphics, UnitAction::Enable]
        );
        assert_eq!(
            plan.regions(),
            &[
                (
                    0,
                    RegionAction::Identity {
                        unit: 1,
                        function: XHCI,
                        requester: XHCI
                    }
                ),
                (1, RegionAction::Outside { function: GPU }),
            ]
        );
        assert_eq!(plan.targets().len(), targets.len());
        for (target, governing) in plan.targets() {
            assert!(targets.contains(target));
            assert_eq!(
                *governing,
                Governing {
                    unit: 1,
                    via: Via::IncludeAll
                }
            );
        }
        // One domain per target and one for the function keeping a region.
        assert_eq!(plan.domains(1), targets.len() as u16 + 1);
        assert_eq!(plan.domains(0), 0);
    }
}

#[test]
fn a_target_with_a_region_or_behind_the_graphics_unit_is_refused() {
    let (table, facts) = (client(), client_facts());
    assert_eq!(
        plan(&table, &facts, &[XHCI]),
        Err(Refusal::RmrrTarget { region: 0 })
    );
    assert_eq!(
        plan(&table, &facts, &[NIC, XHCI]),
        Err(Refusal::RmrrTarget { region: 0 })
    );
    assert_eq!(plan(&table, &facts, &[GPU]), Err(Refusal::GraphicsUnit));
    // A region over a bridge names everything below it.
    let table = self::table(&[
        drhd(1, B, &[]),
        rmrr(0x7a50_0000, 0x7a51_ffff, &[scope(2, 0, 0, &[(28, 4)])]),
    ]);
    assert_eq!(
        plan(&table, &facts, &[NVME]),
        Err(Refusal::RmrrTarget { region: 0 })
    );
    assert_eq!(
        plan(&table, &facts, &[NIC]),
        Err(Refusal::RmrrSubHierarchy { region: 0 })
    );
}

#[test]
fn an_explicit_scope_wins_over_include_all() {
    let facts = client_facts();
    let table = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(31, 6)])]),
        drhd(0, C, &[scope(2, 0, 0, &[(28, 4)])]),
        drhd(1, B, &[]),
    ]);
    assert_eq!(
        governing(&table, &facts, NIC),
        Ok(Governing {
            unit: 0,
            via: Via::Explicit
        })
    );
    // The bridge and the bus below it, by the sub-hierarchy scope.
    for function in [PORT, NVME, bdf(4, 31, 7)] {
        assert_eq!(
            governing(&table, &facts, function),
            Ok(Governing {
                unit: 1,
                via: Via::SubHierarchy
            })
        );
    }
    for function in [XHCI, bdf(0, 31, 5), bdf(5, 0, 0), bdf(0, 28, 5)] {
        assert_eq!(
            governing(&table, &facts, function),
            Ok(Governing {
                unit: 2,
                via: Via::IncludeAll
            })
        );
    }
    // Units that are not for graphics all come up, governing a target or not.
    let plan = plan(&table, &facts, &[NIC]).unwrap();
    assert_eq!(plan.units(), &[UnitAction::Enable; 3]);
    assert_eq!(
        (plan.domains(0), plan.domains(1), plan.domains(2)),
        (1, 0, 0)
    );
}

#[test]
fn two_claims_no_claim_and_unwalkable_scopes_refuse() {
    let facts = client_facts();
    // 04:00.0 by endpoint path in one unit and under a bridge scope in another.
    let table = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(28, 4), (0, 0)])]),
        drhd(0, C, &[scope(2, 0, 0, &[(28, 4)])]),
        drhd(1, B, &[]),
    ]);
    assert_eq!(governing(&table, &facts, NVME), Err(Refusal::Ambiguous));
    assert_eq!(plan(&table, &facts, &[NVME]), Err(Refusal::Ambiguous));
    assert!(governing(&table, &facts, NIC).is_ok());
    // No INCLUDE_PCI_ALL unit: an unnamed function has no unit.
    let table = self::table(&[drhd(0, A, &[scope(1, 0, 0, &[(31, 6)])])]);
    assert_eq!(governing(&table, &facts, NVME), Err(Refusal::NotCovered));
    assert_eq!(
        plan(&table, &facts, &[NVME]),
        Err(Refusal::UncoveredFunction {
            function: GPU,
            cause: Uncovered::Unit
        })
    );
    // A scope through a function that is not a bridge: what it covers is
    // unknown, so even an unrelated function is not placed.
    let table = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(29, 0), (0, 0)])]),
        drhd(1, B, &[]),
    ]);
    let refusal = Refusal::ScopePath {
        unit: 0,
        error: PathError::NotBridge { hop: 0 },
    };
    assert_eq!(governing(&table, &facts, NIC), Err(refusal));
    assert_eq!(plan(&table, &facts, &[NIC]), Err(refusal));
    assert_eq!(
        plan(&client(), &facts, &[NIC, NIC]),
        Err(Refusal::DuplicateTarget)
    );
    let excess: Vec<_> = (0..=MAX_TARGETS)
        .map(|device| bdf(0, device as u8, 0))
        .collect();
    assert_eq!(
        plan(&client(), &facts, &excess),
        Err(Refusal::TooManyTargets)
    );
}

#[test]
fn explicit_scopes_leaving_a_function_uncovered_refuse_it_by_name() {
    let facts = client_facts();
    // Every unit lists explicit scopes only. 00:1f.6 is named; 00:14.0, the
    // bus below 00:1c.4 and every bus nothing enumerates are translated by
    // no unit at all, and nothing the kernel enables can block them.
    let explicit = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(31, 6)])]),
        drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]),
    ]);
    assert_eq!(governing(&explicit, &facts, NIC).map(|g| g.unit), Ok(0));
    assert_eq!(governing(&explicit, &facts, XHCI), Err(Refusal::NotCovered));
    // The census plan, a plan whose one target is covered, and a plan for an
    // uncovered target are all refused, naming the first function no
    // enabled unit translates. 00:02.0 is the display of the untouched
    // graphics unit, so 00:14.0 is that function: the graphics exception
    // covers the display, not what no unit names (mutant
    // `vtd_graphics_covers_any`).
    let refused = Refusal::UncoveredFunction {
        function: XHCI,
        cause: Uncovered::Unit,
    };
    for targets in [&[][..], &[NIC][..], &[XHCI][..]] {
        assert_eq!(
            plan(&explicit, &facts, targets),
            Err(refused),
            "{targets:?}"
        );
    }
    assert_eq!(refused.word(), "uncovered-function");
    assert_eq!(
        std::format!("{}", Line(refused)),
        "uncovered-function pci=00:14.0 cause=no-unit"
    );
    // The same units with an INCLUDE_PCI_ALL unit after them: every
    // function has a unit, and the only one left untouched is the graphics
    // unit, which the plan names.
    let covered = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(31, 6)])]),
        drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
    ]);
    let plan = plan(&covered, &facts, &[NIC]).unwrap();
    assert_eq!(
        plan.units(),
        &[
            UnitAction::Enable,
            UnitAction::UntouchedGraphics,
            UnitAction::Enable
        ]
    );
    for function in [XHCI, NVME, bdf(9, 3, 1), bdf(255, 31, 7)] {
        let governing = governing(&covered, &facts, function).unwrap();
        assert_eq!(
            plan.units()[usize::from(governing.unit)],
            UnitAction::Enable
        );
    }
}

/// Explicit scopes naming every present function of `client_facts()`: the
/// display in a graphics unit, 00:14.0 and 00:1f.6 by endpoint, the root
/// port 00:1c.4 and bus 4 below it by sub-hierarchy. QEMU's q35 DMAR has
/// this shape (`include-all=0`, one scope per device on bus 0).
fn explicit_complete() -> Box<Table> {
    self::table(&[
        drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(
            0,
            A,
            &[
                scope(1, 0, 0, &[(20, 0)]),
                scope(1, 0, 0, &[(31, 6)]),
                scope(2, 0, 0, &[(28, 4)]),
            ],
        ),
    ])
}

#[test]
fn explicit_scopes_covering_every_present_function_plan() {
    // Steward ruling 2026-12-04: no INCLUDE_PCI_ALL unit is needed when
    // every present function is translated by an enabled unit. Refused as
    // `no-include-all-unit` before this rule.
    let facts = client_facts();
    let table = explicit_complete();
    let plan = plan(&table, &facts, &[NVME]).unwrap();
    assert_eq!(
        plan.units(),
        &[UnitAction::UntouchedGraphics, UnitAction::Enable]
    );
    assert_eq!(
        plan.targets(),
        &[(
            NVME,
            Governing {
                unit: 1,
                via: Via::SubHierarchy
            }
        )]
    );
    assert_eq!(plan.untouched(), &[(0, GPU)]);
    // A hot-plug capable root port whose whole range a sub-hierarchy scope
    // of an enabled unit holds: a device added below it is translated.
    let hotplug = Machine {
        hotplug: vec![PORT],
        ..client_facts()
    };
    assert!(super::plan(&table, &hotplug, &[NVME]).is_ok());
    // One function more that nothing names, after the rest: refused by
    // name (mutant `vtd_uncovered_ignored`).
    let mut more = client_facts();
    more.present.push(bdf(0, 31, 3));
    let refused = Refusal::UncoveredFunction {
        function: bdf(0, 31, 3),
        cause: Uncovered::Unit,
    };
    assert_eq!(super::plan(&table, &more, &[NVME]), Err(refused));
    assert_eq!(super::plan(&table, &more, &[]), Err(refused));
    // A non-display function under the graphics unit's name is not the
    // graphics exception: that unit is then not graphics-only, is enabled,
    // and covers it.
    let mut display_gone = client_facts();
    display_gone.displays.clear();
    let plan = super::plan(&table, &display_gone, &[NVME]).unwrap();
    assert_eq!(plan.units(), &[UnitAction::Enable, UnitAction::Enable]);
}

#[test]
fn explicit_slot_without_subhierarchy_names_range_and_keeps_endpoint_assessment() {
    let mut facts = client_facts();
    facts.present.retain(|at| *at != NVME);
    facts.bridges = vec![(PORT, (4, 7))];
    facts.hotplug.push(PORT);
    let table = table(&[
        drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(
            0,
            A,
            &[scope(1, 0, 0, &[(20, 0)]), scope(1, 0, 0, &[(31, 6)])],
        ),
    ]);
    let refusal = plan(&table, &facts, &[NIC]).unwrap_err();
    let line = std::format!("{}", Line(refusal));
    assert!(line.contains("00:1c.4") && line.contains("04-07"), "{line}");
    assert_eq!(governing(&table, &facts, NIC).unwrap().unit, 1);
    assert!(plan(&explicit_complete(), &facts, &[NIC]).is_ok());
}

#[test]
fn explicit_coverage_fails_closed_on_what_it_cannot_enumerate() {
    let table = explicit_complete();
    let uncovered = |function, cause| Err(Refusal::UncoveredFunction { function, cause });
    // A segment other than 0: nothing there is enumerated.
    let segment = Machine {
        other_segment: Some(1),
        ..client_facts()
    };
    assert_eq!(
        plan(&table, &segment, &[NVME]),
        Err(Refusal::UncoveredSegment { segment: 1 })
    );
    assert_eq!(
        std::format!("{}", Line(Refusal::UncoveredSegment { segment: 1 })),
        "uncovered-function segment=0001"
    );
    // A function on a bus no bridge claims: its walk to bus 0, and so the
    // unit its requests reach, is unknown.
    let mut orphan = client_facts();
    orphan.present.push(bdf(9, 0, 0));
    assert_eq!(
        plan(&table, &orphan, &[NVME]),
        uncovered(bdf(9, 0, 0), Uncovered::Enumeration)
    );
    // A header this census does not read (a CardBus bridge's): what is
    // below it is not walked.
    let cardbus = Machine {
        headers: vec![(XHCI, 2)],
        ..client_facts()
    };
    assert_eq!(
        plan(&table, &cardbus, &[NVME]),
        uncovered(XHCI, Uncovered::Enumeration)
    );
    // A function the walk reaches under its bridge's identity, which no
    // unit names: 07:01.0 is named, and its requests carry 07:00.0. The
    // bridges above it are hidden here, so nothing else needs a scope.
    let mut alias = alias_facts();
    alias.present = vec![GPU, XHCI, PORT, NVME, NIC, LEGACY];
    let named = self::table(&[
        drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(
            0,
            A,
            &[
                scope(1, 0, 0, &[(20, 0)]),
                scope(1, 0, 0, &[(31, 6)]),
                scope(2, 0, 0, &[(28, 4)]),
                scope(1, 0, 0, &[(29, 0), (0, 0), (1, 0)]),
            ],
        ),
    ]);
    assert_eq!(
        plan(&named, &alias, &[NVME]),
        uncovered(LEGACY, Uncovered::Alias)
    );
    // Phantom functions on 00:1f.6 put requests under 00:1f.2, which no
    // unit names.
    let phantom = Machine {
        phantom: vec![(NIC, 1)],
        ..client_facts()
    };
    assert_eq!(
        plan(&table, &phantom, &[NVME]),
        uncovered(NIC, Uncovered::Phantom)
    );
    // A function that says it is hot-plug capable but has no bus range to
    // hold: where an added device lands is unknown (mutant
    // `vtd_hotplug_unchecked`).
    let hotplug = Machine {
        hotplug: vec![XHCI],
        ..client_facts()
    };
    assert_eq!(
        plan(&table, &hotplug, &[NVME]),
        uncovered(XHCI, Uncovered::Hotplug(None))
    );
    // With an INCLUDE_PCI_ALL unit none of this is asked: that unit takes
    // every identity no scope names. (The orphan still refuses there, as
    // before, under the graphics unit's independence check.)
    let all = self::table(&[drhd(0, C, &[scope(1, 0, 0, &[(2, 0)])]), drhd(1, B, &[])]);
    assert_eq!(
        plan(&all, &orphan, &[NVME]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    for facts in [cardbus, phantom, hotplug] {
        assert!(plan(&all, &facts, &[NVME]).is_ok());
    }
}

#[test]
fn the_client_table_with_namespace_scopes_plans_like_the_plain_one() {
    let facts = client_facts();
    let table = parse(&dmar::tests::client_namespace());
    let plan = plan(&table, &facts, &[NIC]).unwrap();
    assert_eq!(
        plan.units(),
        &[UnitAction::UntouchedGraphics, UnitAction::Enable]
    );
    // A namespace device is governed by the unit that lists it; here that
    // is the INCLUDE_PCI_ALL unit either way.
    for function in [bdf(0, 21, 0), bdf(0, 21, 1), bdf(0, 21, 2)] {
        assert_eq!(governing(&table, &facts, function).map(|g| g.unit), Ok(1));
    }
    assert_eq!(plan.regions().len(), 2);
}

#[test]
fn a_table_with_deviations_is_not_used() {
    let mut bytes = dmar::tests::client();
    bytes[40] = 1;
    bytes[9] = bytes[9].wrapping_sub(1);
    let table = parse(&bytes);
    assert_eq!(
        table.deviations(),
        &[Deviation {
            offset: 38,
            field: Field::HeaderReserved
        }]
    );
    assert_eq!(
        plan(&table, &client_facts(), &[NIC]),
        Err(Refusal::Deviations)
    );
    assert_eq!(plan(&table, &client_facts(), &[]), Err(Refusal::Deviations));
}

#[test]
fn only_a_unit_whose_every_requester_is_a_present_display_is_left_alone() {
    let mut facts = client_facts();
    // The display function absent (or not display class): an ordinary unit.
    facts.displays.clear();
    let plan_of = |table: &Table, facts: &Machine| plan(table, facts, &[NIC]).unwrap();
    assert_eq!(plan_of(&client(), &facts).units(), &[UnitAction::Enable; 2]);
    // Then its region is under an enabled unit and is kept for it.
    assert_eq!(
        plan_of(&client(), &facts).regions()[1],
        (
            1,
            RegionAction::Identity {
                unit: 0,
                function: GPU,
                requester: GPU
            }
        )
    );
    let facts = client_facts();
    // A unit naming the display and something else is not graphics-only.
    let mixed = self::table(&[
        drhd(
            0,
            A,
            &[scope(1, 0, 0, &[(2, 0)]), scope(1, 0, 0, &[(3, 0)])],
        ),
        drhd(1, B, &[]),
    ]);
    assert_eq!(plan_of(&mixed, &facts).units(), &[UnitAction::Enable; 2]);
    // Interrupt-source scopes beside the display do not change the answer.
    let with_hpet = self::table(&[
        drhd(
            0,
            A,
            &[scope(1, 0, 0, &[(2, 0)]), scope(4, 0, 0, &[(31, 0)])],
        ),
        drhd(1, B, &[]),
    ]);
    assert_eq!(
        plan_of(&with_hpet, &facts).units(),
        &[UnitAction::UntouchedGraphics, UnitAction::Enable]
    );
    // A unit with no requester scope, and the INCLUDE_PCI_ALL unit of a
    // machine whose display it governs, are never graphics-only.
    let single = self::table(&[
        drhd(0, A, &[scope(3, 2, 0xf0, &[(31, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7d00_0000, 0x7f7f_ffff, &[scope(1, 0, 0, &[(2, 0)])]),
    ]);
    let plan = plan_of(&single, &facts);
    assert_eq!(plan.units(), &[UnitAction::Enable; 2]);
    // The display is then blocked like any requester, but for its region.
    assert_eq!(
        plan.regions(),
        &[(
            0,
            RegionAction::Identity {
                unit: 1,
                function: GPU,
                requester: GPU
            }
        )]
    );
    assert_eq!(plan.domains(1), 2);
}

#[test]
fn a_kept_region_must_be_reserved_memory_and_name_endpoints() {
    let mut facts = client_facts();
    facts.reserved = vec![(0x7d00_0000, 0x7f7f_ffff)];
    assert_eq!(
        plan(&client(), &facts, &[NIC]),
        Err(Refusal::RmrrNotReserved { region: 0 })
    );
    // Partly reserved is not reserved.
    facts.reserved = vec![(0x7a50_0000, 0x7a50_ffff), (0x7a51_1000, 0x7a51_ffff)];
    assert_eq!(
        plan(&client(), &facts, &[]),
        Err(Refusal::RmrrNotReserved { region: 0 })
    );
    // A region outside every enabled unit is not mapped, so not checked.
    facts.reserved = vec![(0x7a50_0000, 0x7a51_ffff)];
    assert!(plan(&client(), &facts, &[NIC]).is_ok());
    let facts = client_facts();
    let unwalkable = self::table(&[
        drhd(1, B, &[]),
        rmrr(
            0x7a50_0000,
            0x7a51_ffff,
            &[scope(1, 0, 0, &[(20, 0), (0, 0)])],
        ),
    ]);
    assert_eq!(
        plan(&unwalkable, &facts, &[NIC]),
        Err(Refusal::RmrrPath {
            region: 0,
            error: PathError::NotBridge { hop: 0 }
        })
    );
    // Two regions for one function need one domain; two scopes, two.
    let shared = self::table(&[
        drhd(1, B, &[]),
        rmrr(0x7a50_0000, 0x7a50_ffff, &[scope(1, 0, 0, &[(20, 0)])]),
        rmrr(
            0x7a51_0000,
            0x7a51_ffff,
            &[scope(1, 0, 0, &[(20, 0)]), scope(1, 0, 0, &[(26, 0)])],
        ),
    ]);
    let plan = plan(&shared, &facts, &[NIC]).unwrap();
    assert_eq!(plan.regions().len(), 3);
    assert_eq!(plan.domains(0), 3);
}

#[test]
fn a_kept_region_over_device_memory_refuses_the_plan() {
    // All of it typed reserved, as firmware types its MMIO holes.
    let everything = || Machine {
        reserved: vec![(0, u64::MAX)],
        ..client_facts()
    };
    let with = |base: u64, limit: u64| {
        self::table(&[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(1, B, &[]),
            rmrr(base, limit, &[scope(1, 0, 0, &[(20, 0)])]),
        ])
    };
    let refused = Err(Refusal::RmrrDeviceMemory { region: 0 });
    // The register window of either unit, enabled or left alone: one page
    // of it, all of it, or a region that merely ends inside it.
    for (base, limit) in [
        (B, B + 0xfff),
        (A, A + 0xfff),
        (A - 0x1000, A + 0xfff),
        (B, B + 0x1fff),
        (0xfed0_0000, 0xfedf_ffff),
    ] {
        assert_eq!(
            plan(&with(base, limit), &everything(), &[NIC]).map(|_| ()),
            refused,
            "{base:#x}"
        );
    }
    // IOAPIC, HPET, local APIC and the interrupt message range.
    for base in [0xfec0_0000u64, 0xfed0_0000, 0xfee0_0000, 0xfeef_f000] {
        assert_eq!(
            plan(&with(base, base + 0xfff), &everything(), &[NIC]).map(|_| ()),
            refused,
            "{base:#x}"
        );
    }
    // Just outside the platform window on both sides is not it.
    for base in [0xfebf_f000u64, 0xfef0_0000] {
        assert!(plan(&with(base, base + 0xfff), &everything(), &[NIC]).is_ok());
    }
    // What the machine reports: ECAM, the framebuffer, a BAR.
    let mut facts = everything();
    facts.devices = vec![(0xe000_0000, 0xefff_ffff), (0xd000_0000, 0xd07f_ffff)];
    for (base, limit) in [
        (0xe010_0000, 0xe010_0fff),
        (0xdfff_f000, 0xe000_0fff),
        (0xd07f_f000, 0xd080_0fff),
        (0x7000_0000, 0xf000_0fff),
    ] {
        assert_eq!(
            plan(&with(base, limit), &facts, &[NIC]).map(|_| ()),
            refused,
            "{base:#x}"
        );
    }
    assert!(plan(&with(0xd080_0000, 0xd080_0fff), &facts, &[NIC]).is_ok());
    assert_eq!(
        Refusal::RmrrDeviceMemory { region: 0 }.word(),
        "rmrr-over-device-memory"
    );
    // A region outside every enabled unit is not mapped, so not refused:
    // the graphics unit is left alone and its region with it.
    let outside = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(B, B + 0xfff, &[scope(1, 0, 0, &[(2, 0)])]),
    ]);
    assert!(plan(&outside, &everything(), &[NIC]).is_ok());
}

/// Every scope of every region in `table`, in table order: (region index,
/// the function the scope resolves to).
fn region_scopes(table: &Table, facts: &Machine) -> Vec<(u8, Bdf)> {
    let mut all = Vec::new();
    for (index, rmrr) in table.rmrrs().iter().enumerate() {
        for scope in rmrr.scopes.as_slice() {
            all.push((index as u8, scope.resolve(facts).unwrap().function));
        }
    }
    all
}

#[test]
fn no_reserved_region_is_ever_dropped_from_a_plan() {
    // Owner, 2026-12-03: a successful firmware handoff does not establish
    // that a region can be discarded. A plan either accounts for every
    // scope of every region, as Identity for the device it lists or as
    // Outside (behind no unit this boot enables), or it is refused.
    let usb = |device: u8| scope(1, 0, 0, &[(device, 0)]);
    let tables = [
        client(),
        parse(&dmar::tests::client_namespace()),
        // Several regions and several scopes per region, behind the
        // enabled unit, the graphics unit and a bridge-scoped unit.
        self::table(&[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(0, C, &[scope(2, 0, 0, &[(28, 4)])]),
            drhd(1, B, &[]),
            rmrr(0x7a50_0000, 0x7a50_ffff, &[usb(20)]),
            rmrr(0x7a51_0000, 0x7a51_ffff, &[usb(20), usb(26), usb(29)]),
            rmrr(0x7d00_0000, 0x7f7f_ffff, &[scope(1, 0, 0, &[(2, 0)])]),
            rmrr(
                0x7a60_0000,
                0x7a60_0fff,
                &[scope(1, 0, 0, &[(28, 4), (0, 0)])],
            ),
        ]),
        // A region over the unit's own window, one not reserved, one for a
        // sub-hierarchy: each must refuse, none may vanish.
        self::table(&[
            drhd(1, B, &[]),
            rmrr(0x7a50_0000, 0x7a50_ffff, &[usb(20)]),
            rmrr(B, B + 0xfff, &[usb(26)]),
        ]),
        self::table(&[drhd(1, B, &[]), rmrr(0x1000_0000, 0x1000_ffff, &[usb(20)])]),
        self::table(&[
            drhd(1, B, &[]),
            rmrr(0x7a50_0000, 0x7a50_ffff, &[scope(2, 0, 0, &[(28, 4)])]),
        ]),
        // Conventional devices behind a PCI Express to PCI bridge: their
        // requests reach the unit as the bridge's alias (Codex vtd-contain
        // round 2, item 1), and so would a target's at the alias.
        self::table(&[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(1, B, &[]),
            rmrr(0x7a52_0000, 0x7a52_ffff, &[scope(1, 0, 7, &[(1, 0)])]),
            rmrr(
                0x7a53_0000,
                0x7a53_ffff,
                &[scope(1, 0, 8, &[(0, 0)]), usb(20)],
            ),
        ]),
    ];
    let target_sets: [&[Bdf]; 6] = [&[], &[NIC], &[NVME], &[XHCI], &[NIC, NVME], &[ALIAS]];
    // The identity each listed device's requests carry, written out for
    // this machine rather than computed by the planner's walk.
    let seen_as = |function: Bdf| match function {
        LEGACY | BEHIND_TWO => ALIAS,
        other => other,
    };
    let (mut kept, mut outside, mut refused) = (0, 0, 0);
    for table in &tables {
        for policy in [GraphicsPolicy::Untouched, GraphicsPolicy::DenyByDefault] {
            let policy = Policy {
                graphics: policy,
                regions: RegionPolicy::KeepForNonTargets,
            };
            for targets in target_sets {
                let facts = alias_facts();
                let plan = match plan_under(&policy, table, &facts, targets) {
                    Ok(plan) => plan,
                    Err(_) => {
                        refused += 1;
                        continue;
                    }
                };
                let listed = region_scopes(table, &facts);
                // One row per scope, in order, for the device the scope
                // lists: nothing omitted, nothing merged, nothing added.
                let rows: Vec<(u8, Bdf)> = plan
                    .regions()
                    .iter()
                    .map(|&(region, action)| match action {
                        RegionAction::Identity { function, .. }
                        | RegionAction::Outside { function } => (region, function),
                    })
                    .collect();
                assert_eq!(rows, listed, "{targets:?}");
                for &(_, action) in plan.regions() {
                    match action {
                        // Kept exactly when the unit governing the device
                        // is one this boot enables, through that unit.
                        // And for the identity the unit sees the device as,
                        // which no target shares.
                        RegionAction::Identity {
                            unit,
                            function,
                            requester,
                        } => {
                            let governing = governing(table, &facts, function).unwrap();
                            assert_eq!(governing.unit, unit);
                            assert_eq!(plan.units()[usize::from(unit)], UnitAction::Enable);
                            assert!(!targets.contains(&function));
                            assert_eq!(requester, seen_as(function));
                            assert!(!targets.iter().any(|&t| seen_as(t) == requester));
                            kept += 1;
                        }
                        RegionAction::Outside { function } => {
                            let governing = governing(table, &facts, function).unwrap();
                            assert_ne!(
                                plan.units()[usize::from(governing.unit)],
                                UnitAction::Enable
                            );
                            outside += 1;
                        }
                    }
                }
            }
        }
    }
    // The cases above reach all three outcomes.
    assert!(kept > 0 && outside > 0 && refused > 0);
    // The other policy never keeps or drops either: any region refuses.
    let refuse_any = Policy {
        graphics: GraphicsPolicy::Untouched,
        regions: RegionPolicy::RefuseAny,
    };
    assert_eq!(
        plan_under(&refuse_any, &client(), &client_facts(), &[NIC]),
        Err(Refusal::RegionsPresent)
    );
}

#[test]
fn bar_extents_bound_what_a_bar_can_decode_without_sizing_it() {
    let extents = |words: &[u32]| bar_extents(words).collect::<Vec<_>>();
    // 32-bit memory BAR at f7f0_0000h: at most 1 MiB.
    assert_eq!(extents(&[0xf7f0_0000]), [(0xf7f0_0000, 0xf7ff_ffff)]);
    // Prefetchable 64-bit BAR at 40_0000_0000h, then an I/O BAR, an
    // unassigned one and a 16 KiB one.
    assert_eq!(
        extents(&[0x0000_000c, 0x40, 0xe001, 0, 0xdf20_4000, 0]),
        [(0x40_0000_0000, 0x7f_ffff_ffff), (0xdf20_4000, 0xdf20_7fff)]
    );
    // A 64-bit BAR whose base is only in the upper half; one cut off.
    assert_eq!(extents(&[0x4, 0x1]), [(1 << 32, (2 << 32) - 1)]);
    assert_eq!(
        extents(&[0xf000_0000, 0xe000_0004]),
        [(0xf000_0000, 0xffff_ffff)]
    );
    assert!(extents(&[]).is_empty());
}

/// CAP and ECAP of the INCLUDE_PCI_ALL unit of a Kaby Lake-U client.
const CLIENT_CAP: u64 = 0x00d2_008c_4066_0462;
const CLIENT_ECAP: u64 = 0x00f0_50da;
/// The q35 model: ND=6, CM, 39-bit SAGAW, MGAW 39, FRO 0x220, DRD and DWD.
const Q35_CAP: u64 = 6 | (1 << 7) | (2 << 8) | (38 << 16) | (0x22 << 24) | (3 << 54);
const Q35_ECAP: u64 = 0xf << 8;

fn live(cap: u64, ecap: u64) -> Live {
    Live {
        version: 0x10,
        cap,
        ecap,
        status: 0,
        protected: 0,
    }
}

#[test]
fn the_client_unit_needs_four_levels_and_the_q35_unit_three() {
    let caps = admit_unit(&live(CLIENT_CAP, CLIENT_ECAP), 39, 4096, 3).unwrap();
    assert_eq!(
        caps,
        UnitCaps {
            haw: 39,
            levels: 4,
            qi: true,
            mgaw: 39,
            domain_bits: 8,
            iotlb_offset: 0x508,
            fault_offset: 0x400,
            fault_records: 1,
            cm: false,
            drd: true,
            dwd: true,
            coherent: false,
        }
    );
    // Four levels reach 48 bits; the unit's guest width still bounds an IOVA.
    assert_eq!(caps.iova_limit(), 1 << 39);
    let caps = admit_unit(&live(Q35_CAP, Q35_ECAP), 39, 4096, 1).unwrap();
    assert_eq!((caps.levels, caps.domain_bits, caps.cm), (3, 16, true));
    assert_eq!((caps.iotlb_offset, caps.fault_offset), (0xf8, 0x220));
    // Both widths offered (q35 `aw-bits=48`): four levels, the client path.
    let both = admit_unit(&live(CLIENT_CAP | CAP_SAGAW_39, CLIENT_ECAP), 39, 4096, 1).unwrap();
    assert_eq!(both.levels, 4);
    // Queued invalidation is used exactly where the unit offers it.
    assert!(both.qi);
    assert!(
        !admit_unit(&live(Q35_CAP, Q35_ECAP), 39, 4096, 1)
            .unwrap()
            .qi
    );
}

#[test]
fn a_unit_that_needs_its_write_buffer_flushed_is_refused() {
    // Review F1: the completion polarity of the flush is unverified, so no
    // unit that needs one is brought up, whatever else it offers.
    for (cap, ecap) in [(CLIENT_CAP, CLIENT_ECAP), (Q35_CAP, Q35_ECAP)] {
        assert!(admit_unit(&live(cap, ecap), 39, 4096, 1).is_ok());
        assert_eq!(
            admit_unit(&live(cap | CAP_RWBF, ecap), 39, 4096, 1),
            Err(UnitRefusal::WriteBuffer)
        );
    }
    assert_eq!(
        UnitRefusal::WriteBuffer.word(),
        "write-buffer-flush-unverified"
    );
}

#[test]
fn unit_states_and_capabilities_that_refuse() {
    let admit = |live: Live| admit_unit(&live, 39, 4096, 3);
    let good = live(CLIENT_CAP, CLIENT_ECAP);
    assert!(admit(good).is_ok());
    for version in [0, u32::MAX] {
        assert_eq!(admit(Live { version, ..good }), Err(UnitRefusal::Absent));
    }
    assert_eq!(
        admit(Live {
            cap: u64::MAX,
            ..good
        }),
        Err(UnitRefusal::Absent)
    );
    for (status, refusal) in [
        (STATUS_TES, UnitRefusal::TranslationActive),
        (STATUS_TES | STATUS_RTPS, UnitRefusal::TranslationActive),
        (STATUS_QIES, UnitRefusal::QueuedInvalidationActive),
        (STATUS_IRES, UnitRefusal::InterruptRemappingActive),
        (
            STATUS_IRES | STATUS_QIES,
            UnitRefusal::QueuedInvalidationActive,
        ),
    ] {
        assert_eq!(admit(Live { status, ..good }), Err(refusal));
    }
    // A root pointer firmware set, with translation off, is replaced.
    assert!(
        admit(Live {
            status: STATUS_RTPS,
            ..good
        })
        .is_ok()
    );
    // Protected regions in effect (PRS), requested and not yet in effect
    // (EPM alone), or both.
    for protected in [PROTECTED_PRS, PROTECTED_EPM, PROTECTED_PRS | PROTECTED_EPM] {
        assert_eq!(
            admit(Live { protected, ..good }),
            Err(UnitRefusal::ProtectedMemoryActive),
            "{protected:#x}"
        );
    }
    // Without the capability the register is not one: its value is not read.
    assert!(
        admit(Live {
            cap: CLIENT_CAP & !(CAP_PLMR | CAP_PHMR),
            protected: PROTECTED_PRS,
            ..good
        })
        .is_ok()
    );
    // 30-bit, 57-bit and no table widths only.
    for sagaw in [0u64, 1 << 8, 1 << 11, (1 << 8) | (1 << 11) | (1 << 12)] {
        let cap = (CLIENT_CAP & !(0x1f << 8)) | sagaw;
        assert_eq!(admit(Live { cap, ..good }), Err(UnitRefusal::AddressWidth));
    }
    assert_eq!(
        admit(Live {
            cap: CLIENT_CAP | 7,
            ..good
        }),
        Err(UnitRefusal::DomainWidth)
    );
    // ND=0 is four bits: DomainIDs 1..=15.
    let narrow = Live {
        cap: CLIENT_CAP & !7,
        ..good
    };
    assert!(admit_unit(&narrow, 39, 4096, 15).is_ok());
    assert_eq!(
        admit_unit(&narrow, 39, 4096, 16),
        Err(UnitRefusal::DomainWidth)
    );
    // Fault records at 0x400 need the first page; sixteen more leave it.
    assert_eq!(
        admit_unit(&good, 39, 0x400, 3),
        Err(UnitRefusal::RegisterRange)
    );
    assert_eq!(
        admit(Live {
            cap: CLIENT_CAP | (0xff << 40),
            ..good
        }),
        Err(UnitRefusal::RegisterRange)
    );
    // In a window that holds them, 256 records run over the IOTLB registers.
    assert_eq!(
        admit_unit(
            &Live {
                cap: CLIENT_CAP | (0xff << 40),
                ..good
            },
            39,
            8192,
            3
        ),
        Err(UnitRefusal::RegisterOverlap)
    );
    // Variable blocks over the fixed registers, or over each other.
    assert_eq!(
        admit(Live {
            ecap: 0xe << 8,
            ..good
        }),
        Err(UnitRefusal::RegisterRange)
    );
    assert_eq!(
        admit(Live {
            cap: CLIENT_CAP & !(0x3ff << 24),
            ..good
        }),
        Err(UnitRefusal::RegisterRange)
    );
    assert_eq!(
        admit(Live {
            ecap: 0x40 << 8,
            ..good
        }),
        Err(UnitRefusal::RegisterOverlap)
    );
}

#[test]
fn refusal_words_are_distinct() {
    let error = PathError::NotBridge { hop: 0 };
    let all = [
        Refusal::Deviations,
        Refusal::ScopePath { unit: 0, error },
        Refusal::Ambiguous,
        Refusal::NotCovered,
        Refusal::GraphicsUnit,
        Refusal::RmrrTarget { region: 0 },
        Refusal::RmrrPath { region: 0, error },
        Refusal::RmrrSubHierarchy { region: 0 },
        Refusal::RmrrNotReserved { region: 0 },
        Refusal::RegionLimit,
        Refusal::TooManyTargets,
        Refusal::DuplicateTarget,
    ];
    for (index, refusal) in all.iter().enumerate() {
        assert!(all[..index].iter().all(|o| o.word() != refusal.word()));
    }
    let units = [
        UnitRefusal::Absent,
        UnitRefusal::TranslationActive,
        UnitRefusal::QueuedInvalidationActive,
        UnitRefusal::InterruptRemappingActive,
        UnitRefusal::ProtectedMemoryActive,
        UnitRefusal::AddressWidth,
        UnitRefusal::DomainWidth,
        UnitRefusal::RegisterRange,
        UnitRefusal::RegisterOverlap,
    ];
    for (index, refusal) in units.iter().enumerate() {
        assert!(units[..index].iter().all(|o| o.word() != refusal.word()));
    }
}

#[test]
fn the_backend_follows_the_one_table_present() {
    assert_eq!(backend(true, false), Ok(Backend::AmdVi));
    assert_eq!(backend(false, true), Ok(Backend::Vtd));
    assert_eq!(backend(false, false), Err(BackendRefusal::Neither));
    assert_eq!(backend(true, true), Err(BackendRefusal::Both));
    assert_ne!(BackendRefusal::Neither.word(), BackendRefusal::Both.word());
}

#[test]
fn the_route_sends_both_tables_to_the_vtd_refusal_and_the_rest_to_amd_vi() {
    // src/contain.rs enters what this returns. A root listing both tables
    // goes to the VT-d operator, which refuses before any register write;
    // falling through to AMD-Vi would contain against half the machine.
    assert_eq!(route(Some(Ok(Backend::Vtd))), Route::Vtd { both: false });
    assert_eq!(
        route(Some(Err(BackendRefusal::Both))),
        Route::Vtd { both: true }
    );
    // An IVRS alone, neither table and an unreadable root reach the AMD-Vi
    // operator exactly as before, which refuses the last two itself.
    for tables in [
        Some(Ok(Backend::AmdVi)),
        Some(Err(BackendRefusal::Neither)),
        None,
    ] {
        assert_eq!(route(tables), Route::AmdVi, "{tables:?}");
    }
}

#[test]
fn a_region_is_reserved_only_when_reserved_rows_cover_all_of_it() {
    let rows = [
        (0x0u64, 0x9_f000u64, false),
        (0x7a51_0000, 0x1_0000, true),
        (0x7a50_0000, 0x1_0000, true),
        (0x7a52_0000, 0x1000, false),
        (0x7d00_0000, 0x280_0000, true),
        (0xffff_ffff_ffff_f000, 0x1000, true),
        (0x9000_0000, 0, true),
    ];
    let reserved = |base, limit| reserved_in(|| rows.iter().copied(), base, limit);
    // Two adjacent reserved rows, in either order in the map.
    assert!(reserved(0x7a50_0000, 0x7a51_ffff));
    assert!(reserved(0x7a50_1000, 0x7a50_1fff));
    assert!(reserved(0x7d00_0000, 0x7f7f_ffff));
    assert!(reserved(0xffff_ffff_ffff_f000, u64::MAX));
    // One byte into usable RAM, into a gap, or before the first row.
    assert!(!reserved(0x7a50_0000, 0x7a52_0fff));
    assert!(!reserved(0x7a50_0000, 0x7a52_0000));
    assert!(!reserved(0x7d00_0000, 0x7f80_0000));
    assert!(!reserved(0x7a4f_f000, 0x7a50_0fff));
    assert!(!reserved(0x1000, 0x1fff));
    assert!(!reserved(0x8000_0000, 0x8000_0fff));
    // An empty row covers nothing; an inverted range is not a range.
    assert!(!reserved(0x9000_0000, 0x9000_0fff));
    assert!(!reserved(0x7a51_0000, 0x7a50_ffff));
    assert!(!reserved_in(core::iter::empty, 0x1000, 0x1fff));
}

#[test]
fn a_census_plan_refuses_unknown_structures_unwalkable_and_overlapping_scopes() {
    // Codex vtd-117 finding 2: these used to reach census-plan=ok when no
    // target or region asked about the functions involved.
    let facts = client_facts();
    let unknown = self::table(&[drhd(1, B, &[]), vec![40, 0, 8, 0, 0, 0, 0, 0]]);
    assert_eq!(unknown.skipped.unknown, 1);
    assert_eq!(plan(&unknown, &facts, &[]), Err(Refusal::UnknownStructure));
    assert_eq!(Refusal::UnknownStructure.word(), "unknown-structure");
    // A scope through 00:1d.0, which is not a bridge.
    let unwalkable = self::table(&[
        drhd(0, A, &[scope(2, 0, 0, &[(29, 0), (0, 0)])]),
        drhd(1, B, &[]),
    ]);
    assert!(matches!(
        plan(&unwalkable, &facts, &[]),
        Err(Refusal::ScopePath { unit: 0, .. })
    ));
    // Unit 0 claims everything below 00:1c.4, unit 1 names 04:00.0 there.
    let overlapping = self::table(&[
        drhd(0, A, &[scope(2, 0, 0, &[(28, 4)])]),
        drhd(0, C, &[scope(1, 0, 4, &[(0, 0)])]),
        drhd(1, B, &[]),
    ]);
    assert_eq!(plan(&overlapping, &facts, &[]), Err(Refusal::Ambiguous));
    // The same function reached by two different literal paths (an
    // endpoint on bus 4 and one through the root port): the parser compares
    // literal paths only, so the plan must catch it.
    let twice = self::table(&[
        drhd(0, A, &[scope(1, 0, 4, &[(0, 0)])]),
        drhd(0, C, &[scope(1, 0, 0, &[(28, 4), (0, 0)])]),
        drhd(1, B, &[]),
    ]);
    assert_eq!(plan(&twice, &facts, &[]), Err(Refusal::Ambiguous));
    // Disjoint scopes still plan.
    let disjoint = self::table(&[
        drhd(0, A, &[scope(2, 0, 0, &[(28, 4)])]),
        drhd(0, C, &[scope(1, 0, 0, &[(31, 6)])]),
        drhd(1, B, &[]),
    ]);
    assert!(plan(&disjoint, &facts, &[]).is_ok());
}

#[test]
fn an_endpoint_region_behind_a_pci_bridge_is_kept_for_the_identity_the_unit_sees() {
    // Codex vtd-contain round 2, item 1: a context for 07:01.0 alone keeps
    // nothing, because its requests arrive as 07:00.0.
    let facts = alias_facts();
    assert_eq!(requester_of(&facts, LEGACY), Some(ALIAS));
    assert_eq!(requester_of(&facts, BEHIND_TWO), Some(ALIAS));
    assert_eq!(requester_of(&facts, NVME), Some(NVME));
    assert_eq!(requester_of(&facts, XHCI), Some(XHCI));
    // A conventional bridge alone stands in as itself.
    let mut conventional = alias_facts();
    conventional.express.retain(|(f, _)| *f != PCIE_TO_PCI);
    conventional.express.push((PCIE_TO_PCI, None));
    conventional.express.retain(|(f, _)| *f != LEGACY_PORT);
    conventional.express.push((LEGACY_PORT, None));
    assert_eq!(requester_of(&conventional, BEHIND_TWO), Some(LEGACY_PORT));
    // A bridge hiding its capability below a PCI Express port is taken as
    // a PCI Express to PCI bridge (the reference's rule).
    let mut hidden = alias_facts();
    hidden.express.retain(|(f, _)| *f != PCIE_TO_PCI);
    hidden.express.push((PCIE_TO_PCI, None));
    assert_eq!(requester_of(&hidden, LEGACY), Some(ALIAS));
    let region = |scopes: &[Vec<u8>]| {
        self::table(&[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(1, B, &[]),
            rmrr(0x7a52_0000, 0x7a52_ffff, scopes),
        ])
    };
    let legacy = region(&[scope(1, 0, 7, &[(1, 0)])]);
    assert_eq!(
        plan(&legacy, &facts, &[]).unwrap().regions(),
        &[(
            0,
            RegionAction::Identity {
                unit: 1,
                function: LEGACY,
                requester: ALIAS
            }
        )]
    );
    // Two devices behind the bridge share one domain.
    let both = region(&[scope(1, 0, 7, &[(1, 0)]), scope(1, 0, 8, &[(0, 0)])]);
    assert_eq!(plan(&both, &facts, &[]).unwrap().domains(1), 1);
    // The alias is a target's identity: refused.
    assert_eq!(
        plan(&legacy, &facts, &[ALIAS]),
        Err(Refusal::RmrrTarget { region: 0 })
    );
    // No single bridge claims the bus: the identity is unknown, and so is
    // the scope's own start bus (round 3, item 5).
    let mut unclaimed = alias_facts();
    unclaimed.bridges.push((bdf(0, 30, 0), (7, 7)));
    assert_eq!(requester_of(&unclaimed, LEGACY), None);
    // (Under the default the graphics unit already refuses: a function of
    // unknown identity may share the display's.)
    assert_eq!(
        plan(&legacy, &unclaimed, &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    let enabled = Policy {
        graphics: GraphicsPolicy::DenyByDefault,
        ..POLICY
    };
    assert_eq!(
        plan_under(&enabled, &legacy, &unclaimed, &[]),
        Err(Refusal::RmrrPath {
            region: 0,
            error: PathError::StartBus { bus: 7 }
        })
    );
    // Another unit names the device than the one that sees its alias.
    let split = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(0, C, &[scope(1, 0, 7, &[(1, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7a52_0000, 0x7a52_ffff, &[scope(1, 0, 7, &[(1, 0)])]),
    ]);
    assert_eq!(
        plan(&split, &facts, &[]),
        Err(Refusal::RmrrAlias { region: 0 })
    );
    assert_eq!(
        Refusal::RmrrAlias { region: 0 }.word(),
        "rmrr-requester-alias"
    );
}

#[test]
fn a_unit_window_above_the_cpu_address_width_is_refused_before_it_is_mapped() {
    // Codex vtd-contain round 2, item 5: the DMAR declares 39 bits and puts
    // a unit at 64 GiB; a 36-bit processor cannot map it.
    let high = 1u64 << 36;
    let table = self::table(&[drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]), drhd(1, high, &[])]);
    assert_eq!(table.haw, 39);
    let narrow = Machine {
        physical_bits: 36,
        ..client_facts()
    };
    assert_eq!(
        plan(&table, &narrow, &[]),
        Err(Refusal::UnitAddress { unit: 1 })
    );
    assert!(plan(&table, &client_facts(), &[]).is_ok());
    // The last byte decides, and arithmetic past the top is refused.
    assert!(reachable(high - 4096, 4096, 36));
    assert!(!reachable(high - 4096, 4097, 36));
    assert!(!reachable(u64::MAX - 4095, 8192, 52));
    assert!(!reachable(0, 0, 36));
    assert_eq!(
        Refusal::UnitAddress { unit: 1 }.word(),
        "unit-beyond-cpu-address-width"
    );
}

#[test]
fn an_inherited_master_behind_an_enabled_unit_is_refused_unless_kept_or_untouched() {
    // Codex vtd-contain round 2, item 3, under the owner's conditional
    // quiesce rule: clear bus mastering only where ownership is
    // established; refuse, naming the function, where it is not.
    let facts = client_facts();
    let plan = plan(&client(), &facts, &[NVME]).unwrap();
    let judge = |function| inherited(&plan, &client(), &facts, function);
    // Round 3, item 4: naming is not custody. A named target found
    // bus-mastering is refused like any other; nothing clears it.
    assert_eq!(
        judge(NVME),
        Err(Refusal::InheritedMaster { function: NVME })
    );
    // Codex vtd-contain r4 #2: keeping a region no longer admits a master
    // behind an enabled unit (at 6cb1e9d0: `Ok(KeptRegion)`).
    assert_eq!(
        judge(XHCI),
        Err(Refusal::InheritedMaster { function: XHCI })
    );
    assert_eq!(judge(GPU), Ok(Inherited::Untouched));
    assert_eq!(judge(NIC), Ok(Inherited::Blocked));
    assert_eq!(judge(PORT), Ok(Inherited::Blocked));
    // With the graphics unit enabled the display is behind an enabled unit,
    // and keeps its region.
    let enabled = Policy {
        graphics: GraphicsPolicy::DenyByDefault,
        ..POLICY
    };
    let plan = plan_under(&enabled, &client(), &facts, &[]).unwrap();
    assert_eq!(
        inherited(&plan, &client(), &facts, GPU),
        Err(Refusal::InheritedMaster { function: GPU })
    );
    // A device behind the bridge that a kept device's requests come
    // through shares that identity and the region's domain.
    let facts = alias_facts();
    let table = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7a52_0000, 0x7a52_ffff, &[scope(1, 0, 7, &[(1, 0)])]),
    ]);
    let plan = self::plan(&table, &facts, &[]).unwrap();
    assert_eq!(
        inherited(&plan, &table, &facts, BEHIND_TWO),
        Err(Refusal::InheritedMaster {
            function: BEHIND_TWO
        })
    );
    assert_eq!(
        Refusal::InheritedMaster { function: NIC }.word(),
        "inherited-bus-master"
    );
}

#[test]
fn a_display_master_behind_an_enabled_unit_is_blocked_not_refused() {
    // q35's shape: one unit, explicit scopes naming every function, the
    // display among them, so the display is behind the enabled unit. At
    // 1ea32f13 it refused the boot (`inherited-bus-master pci=00:01.0` on
    // q35); now the unit blocks it, as AMD-Vi does (mutant
    // `vtd_display_refused`).
    let facts = client_facts();
    let table = self::table(&[drhd(
        0,
        A,
        &[
            scope(1, 0, 0, &[(2, 0)]),
            scope(1, 0, 0, &[(20, 0)]),
            scope(1, 0, 0, &[(31, 6)]),
            scope(2, 0, 0, &[(28, 4)]),
        ],
    )]);
    let plan = plan(&table, &facts, &[NVME]).unwrap();
    assert_eq!(plan.units(), &[UnitAction::Enable]);
    assert_eq!(
        inherited(&plan, &table, &facts, GPU),
        Ok(Inherited::DisplayBlocked)
    );
    // Independent endpoints likewise get no mapping.
    assert_eq!(
        inherited(&plan, &table, &facts, NIC),
        Ok(Inherited::Blocked)
    );
    // A display that is a target refuses as before (mutant
    // `vtd_display_with_target`).
    let named = super::plan(&table, &facts, &[GPU]).unwrap();
    assert_eq!(
        inherited(&named, &table, &facts, GPU),
        Err(Refusal::InheritedMaster { function: GPU })
    );
    // A display sharing its requester identity with a target: 07:01.0 and
    // 07:03.0 both reach the units as 07:00.0.
    let mut crowded = crowded_facts();
    crowded.displays.push(LEGACY);
    let shared = super::plan(&client(), &crowded, &[OTHER]).unwrap();
    assert_eq!(
        inherited(&shared, &client(), &crowded, LEGACY),
        Err(Refusal::InheritedMaster { function: LEGACY })
    );
    let apart = super::plan(&client(), &crowded, &[NVME]).unwrap();
    assert_eq!(
        inherited(&apart, &client(), &crowded, LEGACY),
        Ok(Inherited::DisplayBlocked)
    );
    // A display whose phantom identity is a target's: the plan refuses
    // before any master is judged.
    let mut phantom = client_facts();
    phantom.displays.push(NIC);
    phantom.phantom.push((NIC, 1));
    assert_eq!(
        super::plan(&client(), &phantom, &[bdf(0, 31, 2)]),
        Err(Refusal::Phantom { function: NIC })
    );
}

#[test]
fn a_graphics_unit_is_left_untouched_only_when_independent_of_the_enabled_units() {
    // Owner ruling 2026-12-04 (OQ-2): no shared requester, no shared
    // reserved region, no device in the scope of both; otherwise refuse.
    let facts = client_facts();
    assert_eq!(
        plan(&client(), &facts, &[]).unwrap().units(),
        &[UnitAction::UntouchedGraphics, UnitAction::Enable]
    );
    // One region for the display and the xHCI controller behind the
    // enabled unit.
    let shared_region = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(
            0x7a50_0000,
            0x7a50_ffff,
            &[scope(1, 0, 0, &[(2, 0)]), scope(1, 0, 0, &[(20, 0)])],
        ),
    ]);
    assert_eq!(
        plan(&shared_region, &facts, &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    // A display behind a PCI Express to PCI bridge reaches the units as the
    // bridge's alias, which the enabled unit governs.
    let mut aliased = alias_facts();
    aliased.displays.push(LEGACY);
    let shared_requester =
        self::table(&[drhd(0, A, &[scope(1, 0, 7, &[(1, 0)])]), drhd(1, B, &[])]);
    assert_eq!(
        plan(&shared_requester, &aliased, &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    // The report names every display an untouched unit leaves, by address.
    let two = self::table(&[
        drhd(
            0,
            A,
            &[scope(1, 0, 0, &[(2, 0)]), scope(1, 0, 0, &[(2, 1)])],
        ),
        drhd(1, B, &[]),
    ]);
    let mut displays = client_facts();
    displays.displays.push(bdf(0, 2, 1));
    displays.present.push(bdf(0, 2, 1));
    assert_eq!(
        plan(&two, &displays, &[]).unwrap().untouched(),
        &[(0, GPU), (0, bdf(0, 2, 1))]
    );
    // Round 3, item 2: a conventional display at 07:00.0, the bridge's
    // alias bus device 0 function 0, reaches the units as itself, but so
    // does 07:01.0 behind the same bridge.
    let mut first = alias_facts();
    first.displays.push(ALIAS);
    first.express.push((ALIAS, None));
    first.present.push(ALIAS);
    let at_alias = self::table(&[drhd(0, A, &[scope(1, 0, 7, &[(0, 0)])]), drhd(1, B, &[])]);
    assert_eq!(requester_of(&first, ALIAS), Some(ALIAS));
    assert_eq!(
        plan(&at_alias, &first, &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    // Alone behind the bridge it is independent.
    first.present.retain(|f| *f != LEGACY);
    assert_eq!(
        plan(&at_alias, &first, &[]).unwrap().untouched(),
        &[(0, ALIAS)]
    );
    // Neither applies when the unit is enabled like the others.
    let enabled = Policy {
        graphics: GraphicsPolicy::DenyByDefault,
        ..POLICY
    };
    assert!(plan_under(&enabled, &shared_region, &facts, &[]).is_ok());
    assert!(plan_under(&enabled, &shared_requester, &aliased, &[]).is_ok());
    assert_eq!(
        Refusal::GraphicsDependent { unit: 0 }.word(),
        "graphics-unit-not-independent"
    );
}

#[test]
fn a_reserved_region_or_unit_outside_segment_zero_refuses() {
    // Owner ruling 2026-12-04 (OQ-1) names PCI segments: a structure for
    // another segment refuses the table, so no plan exists to drop it from.
    let mut unit = drhd(1, B, &[]);
    unit[6] = 1;
    let mut bytes = vec![0; dmar::HEADER_BYTES];
    bytes[..4].copy_from_slice(b"DMAR");
    bytes[8] = 1;
    bytes[36] = 38;
    bytes.extend(&unit);
    let length = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[9] = 0u8.wrapping_sub(sum);
    let mut table = Box::new(Table::EMPTY);
    assert!(matches!(
        dmar::parse(&bytes, &mut table),
        Err(dmar::Error::Segment { .. })
    ));
}

#[test]
fn a_requester_shared_by_functions_with_different_regions_is_refused() {
    // Codex vtd-contain round 3, item 1 (owner ruling: exactly the required
    // mappings). Everything behind 06:00.0 arrives as 07:00.0, so one domain
    // serves all of it; it may hold a region only if every one of them
    // needs exactly that.
    let region = |scopes: &[Vec<u8>]| {
        self::table(&[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(1, B, &[]),
            rmrr(0x7a52_0000, 0x7a52_ffff, scopes),
        ])
    };
    let legacy = scope(1, 0, 7, &[(1, 0)]);
    let other = scope(1, 0, 7, &[(3, 0)]);
    let mut two = crowded_facts();
    two.present.retain(|f| *f != PCI_TO_PCI && *f != BEHIND_TWO);
    // 07:03.0 has no region and would reach 07:01.0's.
    assert_eq!(
        plan(&region(core::slice::from_ref(&legacy)), &two, &[]),
        Err(Refusal::RmrrSharedRequester { region: 0 })
    );
    // Two regions, one each: each would reach the other's.
    let apart = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7a52_0000, 0x7a52_ffff, core::slice::from_ref(&legacy)),
        rmrr(0x7a53_0000, 0x7a53_ffff, core::slice::from_ref(&other)),
    ]);
    assert_eq!(
        plan(&apart, &two, &[]),
        Err(Refusal::RmrrSharedRequester { region: 0 })
    );
    // One region for both: exact for each.
    let both = region(&[legacy.clone(), other.clone()]);
    assert_eq!(plan(&both, &two, &[]).unwrap().domains(1), 1);
    // The bridge and the device below it answer too, needing nothing.
    assert_eq!(
        plan(&both, &crowded_facts(), &[]),
        Err(Refusal::RmrrSharedRequester { region: 0 })
    );
    // Alone behind its bridge, a device keeps its region (alias_facts).
    assert!(plan(&region(&[legacy]), &alias_facts(), &[]).is_ok());
    assert_eq!(
        Refusal::RmrrSharedRequester { region: 0 }.word(),
        "rmrr-shared-requester"
    );
}

#[test]
fn a_bridge_region_is_refused_whatever_unit_governs_the_bridge() {
    // Codex vtd-117 finding 3: a region for the sub-hierarchy below
    // 00:1c.4 is refused while any unit is enabled, whatever governs the
    // bridge itself.
    let facts = client_facts();
    let table = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7a50_0000, 0x7a50_ffff, &[scope(2, 0, 0, &[(28, 4)])]),
    ]);
    for targets in [&[][..], &[NIC][..]] {
        assert_eq!(
            plan(&table, &facts, targets),
            Err(Refusal::RmrrSubHierarchy { region: 0 }),
            "{targets:?}"
        );
    }
    // The bridge can no longer be governed by a unit left untouched (the
    // round-1 fixture named it by an endpoint scope of the graphics unit):
    // an endpoint scope ending at a bridge does not resolve (Codex
    // vtd-contain round 2, item 4), in a unit's scopes or a region's.
    let mut display = client_facts();
    display.displays.push(PORT);
    let named = self::table(&[
        drhd(
            0,
            A,
            &[scope(1, 0, 0, &[(2, 0)]), scope(1, 0, 0, &[(28, 4)])],
        ),
        drhd(1, B, &[]),
        rmrr(0x7a50_0000, 0x7a50_ffff, &[scope(2, 0, 0, &[(28, 4)])]),
    ]);
    assert_eq!(
        plan(&named, &display, &[]),
        Err(Refusal::ScopePath {
            unit: 0,
            error: PathError::EndpointBridge { hop: 0 }
        })
    );
    let endpoint = self::table(&[
        drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
        drhd(1, B, &[]),
        rmrr(0x7a50_0000, 0x7a50_ffff, &[scope(1, 0, 0, &[(28, 4)])]),
    ]);
    assert_eq!(
        plan(&endpoint, &facts, &[]),
        Err(Refusal::RmrrPath {
            region: 0,
            error: PathError::EndpointBridge { hop: 0 }
        })
    );
    // A nested bridge wider than the root port above it: what it covers is
    // not known, so the census refuses.
    let mut wide = client_facts();
    wide.bridges.push((bdf(4, 0, 0), (5, 9)));
    let nested = self::table(&[
        drhd(0, A, &[scope(2, 0, 0, &[(28, 4), (0, 0)])]),
        drhd(1, B, &[]),
    ]);
    assert_eq!(
        plan(&nested, &wide, &[]),
        Err(Refusal::ScopePath {
            unit: 0,
            error: PathError::Nesting { hop: 1 }
        })
    );
}

#[test]
fn a_unit_with_advanced_fault_logging_on_is_refused() {
    // Codex vtd-117 finding 5: faults would go to a log nobody reads.
    let good = live(CLIENT_CAP, CLIENT_ECAP);
    assert_eq!(
        admit_unit(
            &Live {
                status: STATUS_AFLS,
                ..good
            },
            39,
            4096,
            3
        ),
        Err(UnitRefusal::AdvancedFaultLogActive)
    );
    assert_eq!(
        UnitRefusal::AdvancedFaultLogActive.word(),
        "advanced-fault-log-enabled"
    );
    assert!(admit_unit(&good, 39, 4096, 3).is_ok());
}

#[test]
fn phantom_functions_widen_a_requester_scope_or_the_plan_refuses() {
    // Codex vtd-contain round 4, item 1: a PCI Express function with
    // phantom functions enabled issues requests under further identities.
    let with = |phantom: &[(Bdf, u8)]| {
        let mut facts = client_facts();
        facts.phantom = phantom.to_vec();
        facts
    };
    let ids = |facts: &Machine, function| phantoms(facts, function).collect::<Vec<_>>();
    assert_eq!(ids(&with(&[(XHCI, 1)]), XHCI), [bdf(0, 20, 4)]);
    assert_eq!(
        ids(&with(&[(NIC, 2)]), NIC),
        [bdf(0, 31, 0), bdf(0, 31, 2), bdf(0, 31, 4)]
    );
    assert_eq!(ids(&with(&[(XHCI, 3)]), XHCI).len(), 7);
    assert!(ids(&client_facts(), XHCI).is_empty());
    // A conventional function's requests carry its bridge's identity.
    let mut legacy = alias_facts();
    legacy.phantom = vec![(LEGACY, 3)];
    assert!(ids(&legacy, LEGACY).is_empty());

    let table = client();
    assert!(plan(&table, &client_facts(), &[NVME, NIC]).is_ok());
    // The xHCI keeps a region under the catch-all unit: only its own BDF
    // would get the region's context.
    assert_eq!(
        plan(&table, &with(&[(XHCI, 1)]), &[]),
        Err(Refusal::RmrrPhantom { region: 0 })
    );
    // A sibling whose phantom identity is the xHCI's would reach its region.
    let mut sibling = with(&[(bdf(0, 20, 2), 2)]);
    sibling.present.push(bdf(0, 20, 2));
    assert_eq!(
        plan(&table, &sibling, &[]),
        Err(Refusal::RmrrSharedRequester { region: 0 })
    );
    // A display whose phantom identities the catch-all unit governs is not
    // independent of it, nor is the graphics unit when another function's
    // phantom identity is the display's.
    assert_eq!(
        plan(&table, &with(&[(GPU, 1)]), &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    let mut neighbour = with(&[(bdf(0, 2, 1), 3)]);
    neighbour.present.push(bdf(0, 2, 1));
    assert_eq!(
        plan(&table, &neighbour, &[]),
        Err(Refusal::GraphicsDependent { unit: 0 })
    );
    // A function whose phantom identity is a target's would reach its grant.
    let mut alias = with(&[(bdf(0, 31, 2), 2)]);
    alias.present.push(bdf(0, 31, 2));
    assert_eq!(
        plan(&table, &alias, &[NIC]),
        Err(Refusal::Phantom {
            function: bdf(0, 31, 2)
        })
    );
    assert!(plan(&table, &alias, &[NVME]).is_ok());
    assert_ne!(
        Refusal::RmrrPhantom { region: 0 }.word(),
        Refusal::Phantom { function: NIC }.word()
    );
}

#[test]
fn r4_unrelated_inherited_master_has_no_grant() {
    let facts = client_facts();
    let table = client();
    let plan = plan(&table, &facts, &[NVME]).unwrap();
    assert_eq!(
        inherited(&plan, &table, &facts, NIC),
        Ok(Inherited::Blocked)
    );
    assert!(inherited(&plan, &table, &facts, NVME).is_err());
    assert!(inherited(&plan, &table, &facts, XHCI).is_err());
}

#[test]
fn retirement_capacity_includes_reserved_requesters_before_optional_admission() {
    let facts = client_facts();
    let scopes: Vec<_> = (3..15).map(|dev| scope(1, 0, 0, &[(dev, 0)])).collect();
    let t = table(&[drhd(1, B, &[]), rmrr(0x7a50_0000, 0x7a50_ffff, &scopes)]);
    let mut targets = [NIC, bdf(0, 23, 0), bdf(0, 25, 0), XHCI];
    for _ in 0..targets.len() {
        targets.rotate_left(1);
        let full = plan(&t, &facts, &targets).unwrap();
        assert_eq!(full.domains(0), 16);
        assert!(!full.fits_domains(|_| Some(0)));
        assert!(!full.fits_domains(|_| None));
        assert!(full.fits_domains(|_| Some(1)));
        let reduced = plan(&t, &facts, &targets[..3]).unwrap();
        assert_eq!(reduced.domains(0), 15);
        assert!(reduced.fits_domains(|_| panic!("unexpected CAP read")));
    }
}

#[test]
fn usb_target_membership_is_per_function_and_disjoint_from_named_roles() {
    use crate::amdvi::{FAMILY_BANKS, USB_BANKS};
    use crate::dma_contain::Name;
    let at = |device| crate::pci_selection::Function {
        bus: 1,
        device,
        function: 0,
    };
    for count in 0..=USB_BANKS {
        let mut members = [None; FAMILY_BANKS];
        for (i, member) in members.iter_mut().take(count).enumerate() {
            *member = Some(at(i as u8));
        }
        for _ in 0..=count {
            let mut used = [false; MAX_TARGETS];
            for name in Name::ALL {
                if name != Name::Xhci {
                    let mut ordinary = [None; FAMILY_BANKS];
                    ordinary[0] = Some(at(23));
                    let index = target_slot(name, at(23), &ordinary).unwrap();
                    assert!(!used[index]);
                    used[index] = true;
                }
            }
            for function in members.into_iter().flatten() {
                let index = target_slot(Name::Xhci, function, &members).unwrap();
                assert!(!used[index]);
                used[index] = true;
            }
            assert_eq!(target_slot(Name::Xhci, at(count as u8), &members), None);
            if count > 0 {
                members[..count].rotate_left(1);
            }
        }
    }
}

#[test]
fn storage_and_usb_retention_never_share_an_end_bit() {
    use crate::amdvi::{FAMILY_BANKS, STORAGE_BANKS, USB_BANKS};
    use crate::dma_contain::Name;
    let mut mask = 0u16;
    for name in Name::ALL {
        let count = match name {
            Name::Ahci | Name::Nvme => STORAGE_BANKS,
            Name::Xhci => USB_BANKS,
            _ => 1,
        };
        let mut members = [None; FAMILY_BANKS];
        for (i, slot) in members.iter_mut().enumerate().take(count) {
            *slot = Some(crate::pci_selection::Function {
                bus: 3,
                device: (count - i) as u8,
                function: 0,
            });
        }
        for at in members.into_iter().flatten() {
            let bit = 1u16 << target_slot(name, at, &members).unwrap();
            assert_eq!(mask & bit, 0);
            mask |= bit;
        }
    }
    assert_eq!(mask.count_ones() as usize, MAX_TARGETS);
}
