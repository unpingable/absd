//! Host tests over synthetic DMAR tables.
//!
//! `client()` is shaped like the table of an Intel client laptop of the
//! Kaby Lake-U generation as Linux reports it at boot: host address width
//! 39; a DRHD with flags 0 whose one scope is the integrated graphics
//! function; a second DRHD with INCLUDE_PCI_ALL carrying the IOAPIC and HPET
//! scopes; one low RMRR for the USB controller and one of about 40 MiB for
//! graphics; no ATSR or SATC. Every value (OEM fields, bases other than the
//! conventional register addresses, RMRR ranges, IDs) is invented for this
//! file; no firmware table is committed.
//!
//! `q35()` is the single INCLUDE_PCI_ALL unit QEMU describes for
//! `-device intel-iommu` on q35 (public emulator shape).

extern crate std;
use super::*;
use std::boxed::Box;
use std::vec;
use std::vec::Vec;

pub(crate) fn scope(kind: u8, enumeration: u8, bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    let mut bytes = vec![kind, (6 + path.len() * 2) as u8, 0, 0, enumeration, bus];
    for &(device, function) in path {
        bytes.extend_from_slice(&[device, function]);
    }
    bytes
}

pub(crate) fn endpoint(bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    scope(1, 0, bus, path)
}

fn structure(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = kind.to_le_bytes().to_vec();
    bytes.extend_from_slice(&((4 + body.len()) as u16).to_le_bytes());
    bytes.extend_from_slice(body);
    bytes
}

pub(crate) fn drhd(flags: u8, base: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![flags, 0, 0, 0];
    body.extend_from_slice(&base.to_le_bytes());
    body.extend(scopes.iter().flatten());
    structure(0, &body)
}

pub(crate) fn rmrr(base: u64, limit: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0];
    body.extend_from_slice(&base.to_le_bytes());
    body.extend_from_slice(&limit.to_le_bytes());
    body.extend(scopes.iter().flatten());
    structure(1, &body)
}

fn seal(table: &mut [u8]) {
    let length = table.len() as u32;
    table[4..8].copy_from_slice(&length.to_le_bytes());
    table[9] = 0;
    let sum = table.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    table[9] = 0u8.wrapping_sub(sum);
}

pub(crate) fn table(width: u8, structures: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0; HEADER_BYTES];
    bytes[..4].copy_from_slice(b"DMAR");
    bytes[8] = 1;
    bytes[10..16].copy_from_slice(b"ABSDTS");
    bytes[36] = width - 1;
    bytes[37] = 1;
    bytes.extend(structures.iter().flatten());
    seal(&mut bytes);
    bytes
}

const GFX_BASE: u64 = 0xfed9_0000;
const ALL_BASE: u64 = 0xfed9_1000;

pub(crate) fn client() -> Vec<u8> {
    table(
        39,
        &[
            drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])]),
            drhd(
                1,
                ALL_BASE,
                &[scope(3, 2, 0xf0, &[(31, 0)]), scope(4, 0, 0, &[(31, 0)])],
            ),
            rmrr(0x7a50_0000, 0x7a51_ffff, &[endpoint(0, &[(20, 0)])]),
            rmrr(0x7d00_0000, 0x7f7f_ffff, &[endpoint(0, &[(2, 0)])]),
        ],
    )
}

pub(crate) fn q35() -> Vec<u8> {
    table(39, &[drhd(1, GFX_BASE, &[scope(3, 0, 0xff, &[(0, 0)])])])
}

fn parsed(bytes: &[u8]) -> Result<Box<Table>, Error> {
    let mut table = Box::new(Table::EMPTY);
    parse(bytes, &mut table).map(|()| table)
}

fn refusal(bytes: &[u8]) -> Error {
    parsed(bytes).expect_err("accepted")
}

/// Bridges by function, for path walks.
pub(crate) struct Bridges(pub Vec<(Bdf, (u8, u8))>);

impl Buses for Bridges {
    fn bridge(&self, at: Bdf) -> Option<(u8, u8)> {
        self.0.iter().find(|(f, _)| *f == at).map(|&(_, b)| b)
    }

    fn upstream(&self, bus: u8) -> Option<Bdf> {
        let mut claims = self.0.iter().filter(|(_, (first, _))| *first == bus);
        let (bridge, _) = claims.next()?;
        claims.next().is_none().then_some(*bridge)
    }
}

pub(crate) fn bdf(bus: u8, device: u8, function: u8) -> Bdf {
    Bdf {
        bus,
        device,
        function,
    }
}

#[test]
fn the_client_shape_is_two_units_two_regions_and_no_deviation() {
    let table = parsed(&client()).unwrap();
    assert_eq!((table.haw, table.flags), (39, 1));
    assert!(table.deviations().is_empty());
    assert_eq!(table.skipped, Skipped::default());
    let [graphics, all] = table.units() else {
        panic!("units");
    };
    assert_eq!(
        (graphics.base, graphics.window, graphics.include_all),
        (GFX_BASE, 4096, false)
    );
    let [gpu] = graphics.scopes.as_slice() else {
        panic!("graphics scopes");
    };
    assert_eq!((gpu.kind, gpu.start_bus), (ScopeKind::Endpoint, 0));
    assert_eq!(gpu.path(), &[(2, 0)]);
    assert_eq!((all.base, all.include_all), (ALL_BASE, true));
    let [ioapic, hpet] = all.scopes.as_slice() else {
        panic!("include-all scopes");
    };
    assert_eq!(
        (ioapic.kind, ioapic.enumeration_id, ioapic.start_bus),
        (ScopeKind::IoApic, 2, 0xf0)
    );
    assert_eq!((hpet.kind, hpet.enumeration_id), (ScopeKind::Hpet, 0));
    let [usb, stolen] = table.rmrrs() else {
        panic!("rmrrs");
    };
    assert_eq!((usb.base, usb.limit), (0x7a50_0000, 0x7a51_ffff));
    assert_eq!(usb.scopes.as_slice()[0].path(), &[(20, 0)]);
    assert_eq!((stolen.base, stolen.limit), (0x7d00_0000, 0x7f7f_ffff));
    assert_eq!(stolen.scopes.as_slice()[0].path(), &[(2, 0)]);
}

#[test]
fn the_q35_shape_is_one_include_all_unit() {
    let table = parsed(&q35()).unwrap();
    let [unit] = table.units() else {
        panic!("units");
    };
    assert!(unit.include_all && table.rmrrs().is_empty());
    assert_eq!(unit.scopes.as_slice()[0].kind, ScopeKind::IoApic);
}

#[test]
fn header_refusals() {
    let good = client();
    assert_eq!(refusal(&good[..47]), Error::Length);
    let mut bytes = good.clone();
    bytes[0] = b'X';
    seal(&mut bytes);
    assert_eq!(refusal(&bytes), Error::Signature);
    // The length field disagreeing with the bytes handed in, both ways.
    let mut bytes = good.clone();
    bytes.push(0);
    assert_eq!(refusal(&bytes), Error::Length);
    assert_eq!(refusal(&good[..good.len() - 1]), Error::Length);
    let mut bytes = good.clone();
    bytes[8] = 2;
    seal(&mut bytes);
    assert_eq!(refusal(&bytes), Error::Revision(2));
    let mut bytes = good.clone();
    bytes[9] = bytes[9].wrapping_add(1);
    assert_eq!(refusal(&bytes), Error::Checksum);
    // A flipped payload byte with the checksum left alone.
    let mut bytes = good.clone();
    bytes[60] ^= 0x10;
    assert_eq!(refusal(&bytes), Error::Checksum);
    for raw in [0u8, 30, 52, 63, 255] {
        let mut bytes = good.clone();
        bytes[36] = raw;
        seal(&mut bytes);
        assert_eq!(refusal(&bytes), Error::AddressWidth(raw), "raw {raw}");
    }
    for raw in [31u8, 38, 47, 51] {
        let bytes = table(raw + 1, &[drhd(1, ALL_BASE, &[])]);
        assert_eq!(parsed(&bytes).unwrap().haw, raw + 1);
    }
    assert_eq!(refusal(&table(39, &[])), Error::MissingUnit);
    assert_eq!(
        refusal(&table(
            39,
            &[rmrr(0x1000, 0x1fff, &[endpoint(0, &[(20, 0)])])]
        )),
        Error::MissingUnit
    );
    assert_eq!(Error::Checksum.class(), Class::Malformed);
    assert_eq!(Error::Revision(2).class(), Class::Unsupported);
}

#[test]
fn truncated_and_zero_length_structures_refuse() {
    let unit = drhd(1, ALL_BASE, &[]);
    // Three stray bytes after a whole structure: no room for a header.
    let mut bytes = table(39, &[unit.clone(), vec![0, 0, 0]]);
    seal(&mut bytes);
    assert_eq!(refusal(&bytes), Error::StructureHeader { offset: 64 });
    // Zero length would never advance.
    for kind in [0u16, 1, 2, 5, 9] {
        let mut zero = kind.to_le_bytes().to_vec();
        zero.extend_from_slice(&[0, 0]);
        assert_eq!(
            refusal(&table(39, &[unit.clone(), zero])),
            Error::StructureLength { offset: 64, kind }
        );
    }
    // Shorter than the type's fixed part.
    let mut short = drhd(1, 0xfed9_2000, &[]);
    short.truncate(12);
    short[2] = 12;
    assert_eq!(
        refusal(&table(39, &[short])),
        Error::StructureLength {
            offset: 48,
            kind: 0
        }
    );
    let mut short = rmrr(0x1000, 0x1fff, &[]);
    short.truncate(20);
    short[2] = 20;
    assert_eq!(
        refusal(&table(39, &[unit.clone(), short])),
        Error::StructureLength {
            offset: 64,
            kind: 1
        }
    );
    // A length that runs past the end of the table, for kept and skipped types.
    for kind in [0u16, 1, 3, 7] {
        let mut long = structure(kind, &[0; 28]);
        long[2] = 33;
        assert_eq!(
            refusal(&table(39, &[unit.clone(), long])),
            Error::StructureLength { offset: 64, kind }
        );
    }
    // Every truncation of the client table is refused, never read short.
    let good = client();
    for cut in HEADER_BYTES..good.len() {
        let mut bytes = good[..cut].to_vec();
        seal(&mut bytes);
        assert!(
            parsed(&bytes).is_err() || cut == 72 || cut == 104 || cut == 136,
            "cut {cut}"
        );
    }
}

#[test]
fn scope_paths_cannot_leave_their_structure() {
    // The last scope claims two more hops than its DRHD holds; the bytes
    // that follow are a real structure inside the table.
    let mut long = endpoint(0, &[(2, 0)]);
    long[1] = 12;
    let bytes = table(
        39,
        &[
            drhd(0, GFX_BASE, &[long]),
            drhd(1, ALL_BASE, &[scope(3, 2, 0xf0, &[(31, 0)])]),
        ],
    );
    assert_eq!(refusal(&bytes), Error::ScopeLength { offset: 64 });
    // The same at the very end of the table.
    let mut long = endpoint(0, &[(20, 0)]);
    long[1] = 10;
    let bytes = table(39, &[drhd(1, ALL_BASE, &[]), rmrr(0x1000, 0x1fff, &[long])]);
    assert_eq!(refusal(&bytes), Error::ScopeLength { offset: 88 });
    // Too short for one hop, odd, zero, and a header cut by the structure.
    for length in [0u8, 5, 6, 7, 9] {
        let mut bad = endpoint(0, &[(2, 0), (0, 0)]);
        bad[1] = length;
        assert_eq!(
            refusal(&table(39, &[drhd(0, GFX_BASE, &[bad])])),
            Error::ScopeLength { offset: 64 },
            "length {length}"
        );
    }
    let mut cut = drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])]);
    cut.truncate(16 + 5);
    cut[2] = 21;
    assert_eq!(
        refusal(&table(39, &[cut])),
        Error::ScopeLength { offset: 64 }
    );
}

#[test]
fn scope_type_address_and_limits() {
    for kind in [0u8, 6, 255] {
        assert_eq!(
            refusal(&table(
                39,
                &[drhd(0, GFX_BASE, &[scope(kind, 0, 0, &[(2, 0)])])]
            )),
            Error::ScopeType { offset: 64, kind }
        );
    }
    for hop in [(32, 0), (0, 8), (255, 255)] {
        assert_eq!(
            refusal(&table(39, &[drhd(0, GFX_BASE, &[endpoint(0, &[hop])])])),
            Error::ScopeAddress { offset: 64 }
        );
        assert_eq!(
            refusal(&table(
                39,
                &[drhd(0, GFX_BASE, &[endpoint(0, &[(28, 4), hop])])]
            )),
            Error::ScopeAddress { offset: 64 }
        );
    }
    let deep = [(28, 0); MAX_PATH + 1];
    assert_eq!(
        refusal(&table(39, &[drhd(0, GFX_BASE, &[endpoint(0, &deep)])])),
        Error::PathLimit { offset: 64 }
    );
    assert!(
        parsed(&table(
            39,
            &[drhd(0, GFX_BASE, &[endpoint(0, &deep[..MAX_PATH])])]
        ))
        .is_ok()
    );
    let many: Vec<Vec<u8>> = (0..=MAX_SCOPES as u8)
        .map(|device| endpoint(0, &[(device, 0)]))
        .collect();
    assert_eq!(
        refusal(&table(39, &[drhd(0, GFX_BASE, &many)])),
        Error::ScopeLimit {
            offset: 64 + MAX_SCOPES * 8
        }
    );
    assert!(parsed(&table(39, &[drhd(0, GFX_BASE, &many[..MAX_SCOPES])])).is_ok());
    // IOAPIC and HPET are interrupt sources: not region owners.
    for kind in [3u8, 4, 5] {
        assert_eq!(
            refusal(&table(
                39,
                &[
                    drhd(1, ALL_BASE, &[]),
                    rmrr(0x1000, 0x1fff, &[scope(kind, 1, 0, &[(31, 0)])])
                ]
            )),
            Error::ScopeNotAllowed { offset: 88, kind }
        );
    }
}

#[test]
fn unit_refusals() {
    for base in [0u64, 0xfed9_0800, 1 << 39, !4095u64] {
        assert_eq!(
            refusal(&table(39, &[drhd(1, base, &[])])),
            Error::RegisterBase { offset: 48 },
            "base {base:#x}"
        );
    }
    // The last page inside the width is a base; a two-page window there is not.
    let top = (1u64 << 39) - 4096;
    assert!(parsed(&table(39, &[drhd(1, top, &[])])).is_ok());
    let mut wide = drhd(1, top, &[]);
    wide[5] = 1;
    assert_eq!(
        refusal(&table(39, &[wide])),
        Error::RegisterBase { offset: 48 }
    );
    let mut segment = drhd(1, ALL_BASE, &[]);
    segment[6] = 1;
    assert_eq!(
        refusal(&table(39, &[segment])),
        Error::Segment {
            offset: 48,
            segment: 1
        }
    );
    assert_eq!(
        refusal(&table(
            39,
            &[
                drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])]),
                drhd(1, GFX_BASE, &[])
            ]
        )),
        Error::DuplicateUnit { offset: 72 }
    );
    // A four-page window over the next unit's base.
    let mut wide = drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])]);
    wide[5] = 2;
    assert_eq!(
        refusal(&table(39, &[wide.clone(), drhd(1, ALL_BASE, &[])])),
        Error::OverlappingUnits { offset: 72 }
    );
    assert!(parsed(&table(39, &[wide, drhd(1, GFX_BASE + 0x4000, &[])])).is_ok());
    let units: Vec<Vec<u8>> = (0..=MAX_UNITS as u64)
        .map(|n| drhd(0, GFX_BASE + n * 4096, &[endpoint(0, &[(n as u8, 0)])]))
        .collect();
    assert_eq!(
        refusal(&table(39, &units)),
        Error::UnitLimit {
            offset: 48 + MAX_UNITS * 24
        }
    );
    assert_eq!(
        parsed(&table(39, &units[..MAX_UNITS]))
            .unwrap()
            .units()
            .len(),
        MAX_UNITS
    );
}

#[test]
fn include_all_is_single_last_and_lists_no_pci_scope() {
    assert_eq!(
        refusal(&table(
            39,
            &[
                drhd(1, ALL_BASE, &[]),
                drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])])
            ]
        )),
        Error::IncludeAllNotLast { offset: 64 }
    );
    assert_eq!(
        refusal(&table(
            39,
            &[drhd(1, ALL_BASE, &[]), drhd(1, GFX_BASE, &[])]
        )),
        Error::IncludeAllNotLast { offset: 64 }
    );
    for kind in [1u8, 2] {
        assert_eq!(
            refusal(&table(
                39,
                &[drhd(1, ALL_BASE, &[scope(kind, 0, 0, &[(2, 0)])])]
            )),
            Error::IncludeAllScope { offset: 48 }
        );
    }
}

/// The INCLUDE_PCI_ALL unit of a client as its firmware is expected to
/// write it: IOAPIC, HPET and ACPI namespace devices listed under it, a
/// scope flags byte set, and the ANDD structures the namespace entries
/// refer to. Shape only; every value is invented.
pub(crate) fn client_namespace() -> Vec<u8> {
    let mut lpss = scope(5, 1, 0, &[(21, 0)]);
    lpss[2] = 0x03;
    let andd = |number: u8| {
        let mut body = vec![0, 0, 0, number];
        body.extend_from_slice(b"\\_SB.PCI0.I2C0\0");
        structure(4, &body)
    };
    table(
        39,
        &[
            drhd(0, GFX_BASE, &[endpoint(0, &[(2, 0)])]),
            drhd(
                1,
                ALL_BASE,
                &[
                    scope(3, 2, 0xf0, &[(31, 0)]),
                    scope(4, 0, 0, &[(31, 0)]),
                    lpss,
                    scope(5, 2, 0, &[(21, 1)]),
                ],
            ),
            rmrr(0x7a50_0000, 0x7a51_ffff, &[endpoint(0, &[(20, 0)])]),
            rmrr(0x7d00_0000, 0x7f7f_ffff, &[endpoint(0, &[(2, 0)])]),
            andd(1),
            andd(2),
        ],
    )
}

#[test]
fn the_include_all_unit_keeps_its_interrupt_and_namespace_scopes() {
    let table = parsed(&client_namespace()).unwrap();
    assert!(table.deviations().is_empty());
    assert_eq!(table.skipped.andd, 2);
    let all = &table.units()[1];
    assert!(all.include_all);
    let kinds: Vec<ScopeKind> = all.scopes.as_slice().iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            ScopeKind::IoApic,
            ScopeKind::Hpet,
            ScopeKind::Namespace,
            ScopeKind::Namespace
        ]
    );
    // The flags byte is carried as found and is not a deviation.
    assert_eq!(all.scopes.as_slice()[2].flags, 0x03);
    assert_eq!(all.scopes.as_slice()[3].flags, 0);
    // A namespace device is a requester at its path, under that unit.
    let resolved = all.scopes.as_slice()[2].resolve(&Bridges(vec![])).unwrap();
    assert!(resolved.covers(bdf(0, 21, 0)));
    assert!(!resolved.covers(bdf(0, 21, 1)));
}

#[test]
fn one_subject_is_named_by_one_unit() {
    let gpu = endpoint(0, &[(2, 0)]);
    assert_eq!(
        refusal(&table(
            39,
            &[
                drhd(0, GFX_BASE, core::slice::from_ref(&gpu)),
                drhd(0, ALL_BASE, core::slice::from_ref(&gpu))
            ]
        )),
        Error::DuplicateScope { offset: 72 }
    );
    assert_eq!(
        refusal(&table(
            39,
            &[drhd(0, GFX_BASE, &[gpu.clone(), gpu.clone()])]
        )),
        Error::DuplicateScope { offset: 48 }
    );
    // An endpoint and a sub-hierarchy scope with one path are one function.
    assert_eq!(
        refusal(&table(
            39,
            &[
                drhd(0, GFX_BASE, &[endpoint(0, &[(28, 4)])]),
                drhd(0, ALL_BASE, &[scope(2, 0, 0, &[(28, 4)])])
            ]
        )),
        Error::DuplicateScope { offset: 72 }
    );
    for kind in [3u8, 4] {
        assert_eq!(
            refusal(&table(
                39,
                &[
                    drhd(
                        0,
                        GFX_BASE,
                        &[gpu.clone(), scope(kind, 2, 0xf0, &[(31, 0)])]
                    ),
                    drhd(1, ALL_BASE, &[scope(kind, 2, 0, &[(30, 0)])])
                ]
            )),
            Error::DuplicateScope { offset: 80 }
        );
    }
    // Different IDs, a different start bus, or a longer path are distinct.
    assert!(
        parsed(&table(
            39,
            &[
                drhd(
                    0,
                    GFX_BASE,
                    &[
                        gpu.clone(),
                        endpoint(1, &[(2, 0)]),
                        endpoint(0, &[(2, 0), (0, 0)]),
                        scope(3, 1, 0xf0, &[(31, 0)]),
                        scope(4, 2, 0xf0, &[(31, 0)])
                    ]
                ),
                drhd(1, ALL_BASE, &[scope(3, 2, 0xf0, &[(31, 0)])])
            ]
        ))
        .is_ok()
    );
    // A region may name a function a unit names: that is what it is for.
    assert!(parsed(&client()).is_ok());
}

#[test]
fn region_refusals() {
    let unit = drhd(1, ALL_BASE, &[]);
    let usb = endpoint(0, &[(20, 0)]);
    for (base, limit) in [
        (0x1800u64, 0x2fffu64),
        (0x1000, 0x2000),
        (0x1000, 0x1ffe),
        (0x2000, 0x1fff),
        (0x2000, 0x0fff),
        (0x1000, (1 << 39) + 0xfff),
        (0, u64::MAX),
    ] {
        assert_eq!(
            refusal(&table(
                39,
                &[unit.clone(), rmrr(base, limit, core::slice::from_ref(&usb))]
            )),
            Error::RmrrRange { offset: 64 },
            "{base:#x}..={limit:#x}"
        );
    }
    assert!(
        parsed(&table(
            39,
            &[
                unit.clone(),
                rmrr(0, (1 << 39) - 1, core::slice::from_ref(&usb))
            ]
        ))
        .is_ok()
    );
    assert_eq!(
        refusal(&table(39, &[unit.clone(), rmrr(0x1000, 0x1fff, &[])])),
        Error::RmrrNoScope { offset: 64 }
    );
    let mut segment = rmrr(0x1000, 0x1fff, core::slice::from_ref(&usb));
    segment[7] = 1;
    assert_eq!(
        refusal(&table(39, &[unit.clone(), segment])),
        Error::Segment {
            offset: 64,
            segment: 0x100
        }
    );
    let mut regions = vec![unit];
    regions.extend((0..=MAX_RMRRS as u64).map(|n| {
        rmrr(
            0x10_0000 * (n + 1),
            0x10_0000 * (n + 1) + 0xfff,
            core::slice::from_ref(&usb),
        )
    }));
    assert_eq!(
        refusal(&table(39, &regions)),
        Error::RmrrLimit {
            offset: 64 + MAX_RMRRS * 32
        }
    );
}

#[test]
fn later_structures_are_skipped_by_length_and_counted() {
    let atsr = structure(2, &[1, 0, 0, 0, 2, 8, 0, 0, 0, 0, 28, 0]);
    let rhsa = structure(3, &[0; 16]);
    // Bounded, not used: the name and the scopes are not kept.
    let andd = structure(4, &[0, 0, 0, 1, b'\\', b'_', b'S', b'B', 0]);
    let satc = structure(5, &[1, 0, 0, 0, 1, 8, 0, 0, 0, 0, 2, 0]);
    let sidp = structure(6, &[0; 4]);
    let later = structure(40, &[0xff; 3]);
    let bytes = table(
        39,
        &[
            drhd(1, ALL_BASE, &[]),
            rmrr(0x1000, 0x1fff, &[endpoint(0, &[(20, 0)])]),
            atsr.clone(),
            atsr,
            rhsa,
            andd,
            satc,
            sidp,
            later,
        ],
    );
    let table = parsed(&bytes).unwrap();
    assert_eq!(
        table.skipped,
        Skipped {
            atsr: 2,
            rhsa: 1,
            andd: 1,
            satc: 1,
            sidp: 1,
            unknown: 1
        }
    );
    assert!(table.deviations().is_empty());
    assert_eq!((table.units().len(), table.rmrrs().len()), (1, 1));
}

#[test]
fn later_structures_are_refused_below_their_fixed_part_or_with_broken_scopes() {
    // Codex vtd-117 finding 2: a header-only ATSR used to parse as valid.
    let unit = drhd(1, ALL_BASE, &[]);
    let refused = |extra: Vec<u8>| {
        let kind = u16::from_le_bytes([extra[0], extra[1]]);
        assert_eq!(
            refusal(&table(39, &[unit.clone(), extra])),
            Error::StructureLength { offset: 64, kind },
            "type {kind}"
        );
    };
    // One byte short of each fixed part (ANDD: no name byte), header-only.
    for (kind, fixed) in [(2u16, 8usize), (3, 20), (4, 9), (5, 8), (6, 8)] {
        refused(structure(kind, &vec![0; fixed - 5]));
        refused(structure(kind, &[]));
    }
    // Scopes after an ATSR, SATC or SIDP fixed part must be whole and inside.
    for kind in [2u16, 5, 6] {
        for scopes in [
            vec![1, 8, 0, 0, 0, 0, 2],      // cut inside the scope
            vec![1, 250, 0, 0, 0, 0, 2, 0], // runs past the structure
            vec![1, 7, 0, 0, 0, 0, 2],      // odd: half a hop
            vec![1, 6, 0, 0, 0, 0],         // no hop
            vec![1, 0, 0, 0, 0, 0, 0, 0],   // zero length would stall
        ] {
            let mut body = vec![0; 4];
            body.extend_from_slice(&scopes);
            assert_eq!(
                refusal(&table(39, &[unit.clone(), structure(kind, &body)])),
                Error::ScopeLength { offset: 64 + 8 },
                "type {kind} scopes {scopes:?}"
            );
        }
    }
    // The fixed part alone, with no scopes, is a valid ATSR.
    assert_eq!(
        parsed(&table(39, &[unit.clone(), structure(2, &[0; 4])]))
            .unwrap()
            .skipped
            .atsr,
        1
    );
}

#[test]
fn reserved_fields_and_order_are_deviations_not_silence() {
    let mut bytes = client();
    bytes[37] |= 0x80;
    bytes[40] = 1;
    bytes[48 + 4] |= 2; // first DRHD flags bit 1
    bytes[48 + 5] |= 0x10; // first DRHD size bits 7:4
    bytes[48 + 16 + 3] = 1; // its scope's reserved byte
    bytes[48 + 16 + 4] = 9; // and an enumeration ID on a PCI endpoint
    bytes[104 + 4] = 1; // first RMRR reserved
    seal(&mut bytes);
    let table = parsed(&bytes).unwrap();
    assert_eq!(
        table.deviations(),
        &[
            Deviation {
                offset: 37,
                field: Field::HeaderFlags
            },
            Deviation {
                offset: 38,
                field: Field::HeaderReserved
            },
            Deviation {
                offset: 52,
                field: Field::DrhdFlags
            },
            Deviation {
                offset: 53,
                field: Field::DrhdSize
            },
            Deviation {
                offset: 67,
                field: Field::ScopeReserved
            },
            Deviation {
                offset: 68,
                field: Field::ScopeEnumerationId
            },
            Deviation {
                offset: 108,
                field: Field::RmrrReserved
            },
        ]
    );
    // The deviating fields did not change what was read.
    assert_eq!(table.units()[0].window, 4096);
    assert!(!table.units()[0].include_all);
    assert_eq!(table.flags, 1);
    // A region before a unit: read, and recorded as out of order.
    let bytes = self::table(
        39,
        &[
            rmrr(0x1000, 0x1fff, &[endpoint(0, &[(20, 0)])]),
            drhd(1, ALL_BASE, &[]),
        ],
    );
    assert_eq!(
        parsed(&bytes).unwrap().deviations(),
        &[Deviation {
            offset: 80,
            field: Field::StructureOrder
        }]
    );
    // More deviations than are kept refuses: the list is never partial.
    let noisy: Vec<Vec<u8>> = (0..=MAX_DEVIATIONS as u8)
        .map(|device| {
            let mut scope = endpoint(0, &[(device, 0)]);
            scope[3] = 1;
            scope
        })
        .collect();
    assert_eq!(
        refusal(&self::table(
            39,
            &[
                drhd(0, GFX_BASE, &noisy[..MAX_SCOPES]),
                drhd(0, ALL_BASE, &noisy[MAX_SCOPES..])
            ]
        )),
        Error::DeviationLimit
    );
    assert_eq!(Error::DeviationLimit.class(), Class::Unsupported);
}

#[test]
fn paths_resolve_through_bridges_only() {
    // 00:1c.4 is a root port to bus 4; 04:00.0 is a bridge to buses 5..=6.
    let buses = Bridges(vec![(bdf(0, 28, 4), (4, 6)), (bdf(4, 0, 0), (5, 6))]);
    let unit = |scopes: &[Vec<u8>]| parsed(&table(39, &[drhd(0, GFX_BASE, scopes)])).unwrap();
    let table = unit(&[
        endpoint(0, &[(31, 6)]),
        endpoint(0, &[(28, 4), (1, 0)]),
        endpoint(0, &[(28, 4), (0, 0), (3, 1)]),
        scope(2, 0, 0, &[(28, 4)]),
        scope(3, 2, 0xf0, &[(31, 0)]),
    ]);
    let resolved: Vec<Resolved> = table.units()[0]
        .scopes
        .as_slice()
        .iter()
        .map(|scope| scope.resolve(&buses).unwrap())
        .collect();
    assert_eq!(
        resolved,
        [
            Resolved {
                function: bdf(0, 31, 6),
                below: None
            },
            Resolved {
                function: bdf(4, 1, 0),
                below: None
            },
            Resolved {
                function: bdf(5, 3, 1),
                below: None
            },
            Resolved {
                function: bdf(0, 28, 4),
                below: Some((4, 6))
            },
            Resolved {
                function: bdf(0xf0, 31, 0),
                below: None
            },
        ]
    );
    // An endpoint scope covers its function only; a sub-hierarchy covers
    // the bridge and every bus below it, and nothing beside it.
    assert!(resolved[1].covers(bdf(4, 1, 0)) && !resolved[1].covers(bdf(5, 0, 0)));
    assert!(resolved[3].covers(bdf(0, 28, 4)));
    assert!(resolved[3].covers(bdf(4, 0, 0)) && resolved[3].covers(bdf(6, 31, 7)));
    assert!(!resolved[3].covers(bdf(7, 0, 0)) && !resolved[3].covers(bdf(0, 28, 5)));

    let walk = |scopes: Vec<u8>, buses: &Bridges| {
        unit(&[scopes]).units()[0].scopes.as_slice()[0].resolve(buses)
    };
    let nested = walk(scope(2, 0, 0, &[(28, 4), (0, 0)]), &buses).unwrap();
    assert_eq!(
        nested,
        Resolved {
            function: bdf(4, 0, 0),
            below: Some((5, 6))
        }
    );
    assert!(nested.covers(bdf(5, 0, 0)) && !nested.covers(bdf(4, 1, 0)));
    // The first hop is not a bridge, so the second has no bus to be on.
    assert_eq!(
        walk(endpoint(0, &[(31, 6), (0, 0)]), &buses),
        Err(PathError::NotBridge { hop: 0 })
    );
    assert_eq!(
        walk(endpoint(0, &[(28, 4), (1, 0), (0, 0)]), &buses),
        Err(PathError::NotBridge { hop: 1 })
    );
    // A sub-hierarchy whose last function is an endpoint.
    assert_eq!(
        walk(scope(2, 0, 0, &[(31, 6)]), &buses),
        Err(PathError::NotBridge { hop: 0 })
    );
    // Bus numbers that do not go down: a loop, bus 0, or an empty range.
    for wrong in [(0u8, 0u8), (4, 9), (3, 9), (5, 4)] {
        let buses = Bridges(vec![(bdf(0, 28, 4), (4, 6)), (bdf(4, 0, 0), wrong)]);
        assert_eq!(
            walk(endpoint(0, &[(28, 4), (0, 0), (0, 0)]), &buses),
            Err(PathError::BusOrder { hop: 1 }),
            "{wrong:?}"
        );
        assert_eq!(
            walk(scope(2, 0, 0, &[(28, 4), (0, 0)]), &buses),
            Err(PathError::BusOrder { hop: 1 }),
            "{wrong:?}"
        );
    }
    // A start bus other than zero is taken as given.
    assert_eq!(
        walk(endpoint(4, &[(1, 0)]), &buses).unwrap().function,
        bdf(4, 1, 0)
    );
}

#[test]
fn a_bridge_wider_than_its_parent_or_an_endpoint_at_a_bridge_does_not_resolve() {
    // Codex vtd-contain round 2. 00:1c.4 forwards buses 4..=6; the bridge
    // 04:00.0 below it claims 5..=9, past its parent's subordinate bus.
    let buses = Bridges(vec![(bdf(0, 28, 4), (4, 6)), (bdf(4, 0, 0), (5, 9))]);
    let walk = |scopes: Vec<u8>| {
        parsed(&table(39, &[drhd(0, GFX_BASE, &[scopes])]))
            .unwrap()
            .units()[0]
            .scopes
            .as_slice()[0]
            .resolve(&buses)
    };
    assert_eq!(
        walk(scope(2, 0, 0, &[(28, 4), (0, 0)])),
        Err(PathError::Nesting { hop: 1 })
    );
    assert_eq!(
        walk(endpoint(0, &[(28, 4), (0, 0), (0, 0)])),
        Err(PathError::Nesting { hop: 1 })
    );
    // Inside the parent's range it resolves, the last bus included.
    let inside = Bridges(vec![(bdf(0, 28, 4), (4, 9)), (bdf(4, 0, 0), (5, 9))]);
    let unit = parsed(&table(
        39,
        &[drhd(0, GFX_BASE, &[scope(2, 0, 0, &[(28, 4), (0, 0)])])],
    ))
    .unwrap();
    assert_eq!(
        unit.units()[0].scopes.as_slice()[0].resolve(&inside),
        Ok(Resolved {
            function: bdf(4, 0, 0),
            below: Some((5, 9))
        })
    );
    // An endpoint scope naming a bridge, at the first hop or below.
    assert_eq!(
        walk(endpoint(0, &[(28, 4)])),
        Err(PathError::EndpointBridge { hop: 0 })
    );
    let deep = parsed(&table(
        39,
        &[drhd(0, GFX_BASE, &[endpoint(0, &[(28, 4), (0, 0)])])],
    ))
    .unwrap();
    assert_eq!(
        deep.units()[0].scopes.as_slice()[0].resolve(&inside),
        Err(PathError::EndpointBridge { hop: 1 })
    );
}

#[test]
fn a_scope_starting_below_the_root_keeps_its_ancestors_bound() {
    // Codex vtd-contain round 3, item 5. 00:1c.4 forwards buses 6..=7; the
    // bridge 06:00.0 claims 7..=9. A scope starting on bus 6 must not take
    // 7..=9 as covered because nothing in the scope names 00:1c.4.
    let buses = Bridges(vec![(bdf(0, 28, 4), (6, 7)), (bdf(6, 0, 0), (7, 9))]);
    let walk = |scopes: Vec<u8>, buses: &Bridges| {
        parsed(&table(39, &[drhd(0, GFX_BASE, &[scopes])]))
            .unwrap()
            .units()[0]
            .scopes
            .as_slice()[0]
            .resolve(buses)
    };
    assert_eq!(
        walk(scope(2, 0, 6, &[(0, 0)]), &buses),
        Err(PathError::Nesting { hop: 0 })
    );
    assert_eq!(
        walk(endpoint(6, &[(0, 0), (1, 0)]), &buses),
        Err(PathError::Nesting { hop: 0 })
    );
    // From bus 0 the same walk fails the same way.
    assert_eq!(
        walk(scope(2, 0, 0, &[(28, 4), (0, 0)]), &buses),
        Err(PathError::Nesting { hop: 1 })
    );
    // A start bus whose own ancestors are not nested, or which no single
    // bridge reaches, does not resolve.
    let above = Bridges(vec![
        (bdf(0, 28, 4), (6, 7)),
        (bdf(6, 0, 0), (7, 9)),
        (bdf(7, 0, 0), (8, 8)),
    ]);
    assert_eq!(bus_bound(&above, 8), Err(PathError::StartBus { bus: 8 }));
    assert_eq!(
        walk(endpoint(8, &[(1, 0)]), &above),
        Err(PathError::StartBus { bus: 8 })
    );
    assert_eq!(
        walk(endpoint(12, &[(0, 0)]), &buses),
        Err(PathError::StartBus { bus: 12 })
    );
    // Nested correctly, the bound is the nearest bridge's subordinate bus.
    let good = Bridges(vec![(bdf(0, 28, 4), (6, 9)), (bdf(6, 0, 0), (7, 9))]);
    assert_eq!(bus_bound(&good, 7), Ok(9));
    assert_eq!(bus_bound(&good, 0), Ok(u8::MAX));
    assert_eq!(
        walk(scope(2, 0, 6, &[(0, 0)]), &good).map(|r| r.below),
        Ok(Some((7, 9)))
    );
}

#[test]
fn refusal_words_are_distinct() {
    let all = [
        Error::Length,
        Error::Signature,
        Error::Revision(0),
        Error::Checksum,
        Error::AddressWidth(0),
        Error::StructureHeader { offset: 0 },
        Error::StructureLength { offset: 0, kind: 0 },
        Error::UnitLimit { offset: 0 },
        Error::RmrrLimit { offset: 0 },
        Error::ScopeLimit { offset: 0 },
        Error::PathLimit { offset: 0 },
        Error::Segment {
            offset: 0,
            segment: 0,
        },
        Error::RegisterBase { offset: 0 },
        Error::DuplicateUnit { offset: 0 },
        Error::OverlappingUnits { offset: 0 },
        Error::IncludeAllNotLast { offset: 0 },
        Error::IncludeAllScope { offset: 0 },
        Error::ScopeLength { offset: 0 },
        Error::ScopeType { offset: 0, kind: 0 },
        Error::ScopeAddress { offset: 0 },
        Error::ScopeNotAllowed { offset: 0, kind: 0 },
        Error::DuplicateScope { offset: 0 },
        Error::RmrrRange { offset: 0 },
        Error::RmrrNoScope { offset: 0 },
        Error::MissingUnit,
        Error::DeviationLimit,
    ];
    for (index, error) in all.iter().enumerate() {
        assert!(
            all[..index]
                .iter()
                .all(|other| other.word() != error.word())
        );
    }
}
