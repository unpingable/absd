extern crate std;
use super::*;
use crate::acpi::{self, Error, HEADER_BYTES, Madt};
use crate::operator_policy::topology;
use std::vec;
use std::vec::Vec;

const MAX: usize = 6; // Exercise a caller limit below the eight-bit mask capacity.
const ENABLED: u32 = 1;
const ONLINE_CAPABLE: u32 = 2;

// Synthesized tables in the shapes firmware produces; no captured bytes.

fn lapic(uid: u8, apic: u8, flags: u32) -> Vec<u8> {
    let mut entry = vec![0, 8, uid, apic];
    entry.extend_from_slice(&flags.to_le_bytes());
    entry
}

fn x2apic(apic: u32, flags: u32, uid: u32) -> Vec<u8> {
    let mut entry = vec![9, 16, 0, 0];
    entry.extend_from_slice(&apic.to_le_bytes());
    entry.extend_from_slice(&flags.to_le_bytes());
    entry.extend_from_slice(&uid.to_le_bytes());
    entry
}

fn lapic_nmi(uid: u8) -> Vec<u8> {
    vec![4, 6, uid, 5, 0, 1]
}

fn ioapic() -> Vec<u8> {
    let mut entry = vec![1, 12, 2, 0];
    entry.extend_from_slice(&0xfec0_0000u32.to_le_bytes());
    entry.extend_from_slice(&0u32.to_le_bytes());
    entry
}

fn iso(source: u8, gsi: u32, flags: u16) -> Vec<u8> {
    let mut entry = vec![2, 10, 0, source];
    entry.extend_from_slice(&gsi.to_le_bytes());
    entry.extend_from_slice(&flags.to_le_bytes());
    entry
}

fn madt_bytes(revision: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_BYTES];
    bytes[..4].copy_from_slice(b"APIC");
    bytes[8] = revision;
    bytes.extend_from_slice(&0xfee0_0000u32.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    for entry in entries {
        bytes.extend_from_slice(entry);
    }
    let length = bytes.len() as u32;
    bytes[4..8].copy_from_slice(&length.to_le_bytes());
    bytes
}

fn parse(revision: u8, entries: &[Vec<u8>]) -> Madt {
    acpi::parse_madt(&madt_bytes(revision, entries)).unwrap()
}

/// 2 cores x 2 threads; eight Local APIC entries of which four are
/// enabled, one NMI entry each, an IOAPIC and two overrides: 0xBC bytes.
fn laptop() -> Vec<Vec<u8>> {
    let mut entries: Vec<Vec<u8>> = (0..4).map(|id| lapic(id + 1, id, ENABLED)).collect();
    entries.extend((4..8).map(|uid| lapic(uid + 1, 0xff, 0)));
    entries.push(ioapic());
    entries.push(iso(0, 2, 0));
    entries.push(iso(9, 9, 0xd));
    entries.extend((1..=8).map(lapic_nmi));
    entries
}

/// 8 cores x 2 threads with a gap in the APIC ID space.
fn sparse16() -> Vec<Vec<u8>> {
    let ids = (0..8u8).chain(16..24);
    ids.enumerate()
        .map(|(uid, id)| lapic(uid as u8, id, ENABLED))
        .collect()
}

/// `-smp 4,maxcpus=8` as newer firmware writes it: hot-add placeholders
/// are online capable instead of enabled (MADT revision 5).
fn hotplug() -> Vec<Vec<u8>> {
    (0..8)
        .map(|id| lapic(id, id, if id < 4 { ENABLED } else { ONLINE_CAPABLE }))
        .collect()
}

/// Every processor listed as a Local APIC and as a Local x2APIC entry.
fn both_kinds(count: u8) -> Vec<Vec<u8>> {
    let mut entries: Vec<Vec<u8>> = (0..count).map(|id| lapic(id, id, ENABLED)).collect();
    entries.extend((0..count).map(|id| x2apic(u32::from(id), ENABLED, u32::from(id))));
    entries
}

fn census_of(found: usize, enabled: usize, startable: usize) -> Census {
    Census {
        found,
        enabled,
        online_capable: 0,
        disabled: found - enabled,
        startable,
        skipped_x2apic: enabled - startable,
    }
}

#[test]
fn laptop_table_with_disabled_placeholders() {
    let bytes = madt_bytes(3, &laptop());
    assert_eq!(bytes.len(), 0xbc);
    let madt = acpi::parse_madt(&bytes).unwrap();
    assert_eq!((madt.cpus().len(), madt.enabled(), madt.other), (8, 4, 8));
    assert_eq!(census(madt.cpus()), census_of(8, 4, 4));
    // The fixed policy refused this table outright.
    assert!(topology(madt.cpus(), 0, 0xfee0_0000, 0xfee0_0000, 4).is_err());
    let four = plan(madt.cpus(), 0, 4, MAX).unwrap();
    assert_eq!((four.apic(), four.unstarted()), (&[0, 1, 2, 3][..], 0));
    let two = plan(madt.cpus(), 0, 2, MAX).unwrap();
    assert_eq!((two.apic(), two.unstarted()), (&[0, 1][..], 2));
    assert_eq!(plan(madt.cpus(), 0, 6, MAX), Err(Refusal::TooFew));
}

#[test]
fn sparse_ids_and_more_processors_than_the_kernel_runs() {
    let madt = parse(4, &sparse16());
    assert_eq!(census(madt.cpus()), census_of(16, 16, 16));
    let six = plan(madt.cpus(), 0, 6, MAX).unwrap();
    assert_eq!((six.apic(), six.unstarted()), (&[0, 1, 2, 3, 4, 5][..], 10));
    // A BSP that is not APIC ID 0 takes index 0; the rest stay ascending.
    let six = plan(madt.cpus(), 18, 6, MAX).unwrap();
    assert_eq!(six.apic(), &[18, 0, 1, 2, 3, 4]);
    // IDs that skip values inside the selection.
    let gaps: Vec<Vec<u8>> = [0u8, 2, 4, 6, 16, 18]
        .iter()
        .map(|&id| lapic(id, id, ENABLED))
        .collect();
    let madt = parse(4, &gaps);
    assert_eq!(plan(madt.cpus(), 0, 4, MAX).unwrap().apic(), &[0, 2, 4, 6]);
    assert_eq!(
        plan(madt.cpus(), 4, 6, MAX).unwrap().apic(),
        &[4, 0, 2, 6, 16, 18]
    );
    // The caller can impose a tighter limit than the plan capacity.
    for requested in [0, 1, 7, 8, 16, usize::MAX] {
        assert_eq!(plan(madt.cpus(), 0, requested, MAX), Err(Refusal::Request));
    }
    assert_eq!(
        plan(madt.cpus(), 0, MAX_PLAN + 1, 64),
        Err(Refusal::Request)
    );
}

#[test]
fn placeholders_and_x2apic_only_entries_are_counted_not_started() {
    let madt = parse(5, &hotplug());
    assert_eq!(
        census(madt.cpus()),
        Census {
            found: 8,
            enabled: 4,
            online_capable: 4,
            disabled: 0,
            startable: 4,
            skipped_x2apic: 0,
        }
    );
    assert_eq!(plan(madt.cpus(), 0, 4, MAX).unwrap().apic(), &[0, 1, 2, 3]);
    assert_eq!(plan(madt.cpus(), 0, 6, MAX), Err(Refusal::TooFew));
    // The BSP may not be a placeholder.
    assert_eq!(plan(madt.cpus(), 5, 4, MAX), Err(Refusal::BspAbsent));

    // Four xAPIC processors and four reachable only in x2APIC mode: IDs
    // above 255, a low ID listed only as type 9, and xAPIC ID 255.
    let mut entries: Vec<Vec<u8>> = (0..4).map(|id| lapic(id, id, ENABLED)).collect();
    entries.push(x2apic(256, ENABLED, 4));
    entries.push(x2apic(0x1_0000, ENABLED, 5));
    entries.push(x2apic(7, ENABLED, 6));
    entries.push(lapic(7, 0xff, ENABLED));
    let madt = parse(5, &entries);
    assert_eq!(census(madt.cpus()), census_of(8, 8, 4));
    let four = plan(madt.cpus(), 0, 4, MAX).unwrap();
    assert_eq!(
        (four.apic(), four.census.skipped_x2apic),
        (&[0, 1, 2, 3][..], 4)
    );
    assert_eq!(plan(madt.cpus(), 0, 6, MAX), Err(Refusal::TooFew));
    for bsp in [7, 255, 256, 0x1_0000] {
        assert_eq!(plan(madt.cpus(), bsp, 2, MAX), Err(Refusal::BspNotXapic));
    }
    assert_eq!(plan(madt.cpus(), 9, 2, MAX), Err(Refusal::BspAbsent));
}

#[test]
fn a_processor_listed_as_both_kinds_is_one_processor() {
    for count in [2u8, 4, 6] {
        let madt = parse(4, &both_kinds(count));
        assert_eq!(madt.cpus().len(), usize::from(count));
        assert_eq!(madt.pairs, usize::from(count));
        assert!(madt.cpus().iter().all(|cpu| cpu.kind == CpuKind::Xapic));
        let n = usize::from(count);
        assert_eq!(census(madt.cpus()), census_of(n, n, n));
        let ids: Vec<u8> = (0..count).collect();
        assert_eq!(plan(madt.cpus(), 0, n, MAX).unwrap().apic(), &ids[..]);
    }
    // The x2APIC entry first, the Local APIC entry second.
    let madt = parse(
        4,
        &[
            x2apic(3, ENABLED, 9),
            lapic(9, 3, ENABLED),
            lapic(0, 0, ENABLED),
        ],
    );
    assert_eq!((madt.cpus().len(), madt.pairs), (2, 1));
    assert_eq!(madt.cpus()[0].kind, CpuKind::Xapic);
    assert_eq!(plan(madt.cpus(), 0, 2, MAX).unwrap().apic(), &[0, 3]);
    // A disabled twin is a placeholder, not a pair.
    let madt = parse(
        4,
        &[lapic(0, 0, ENABLED), x2apic(0, 0, 0), lapic(1, 1, ENABLED)],
    );
    assert_eq!((madt.cpus().len(), madt.pairs), (3, 0));
    assert_eq!(census(madt.cpus()), census_of(3, 2, 2));
}

#[test]
fn hostile_tables_refuse_by_name() {
    let refused = |entries: &[Vec<u8>]| acpi::parse_madt(&madt_bytes(4, entries)).map(|_| ());
    // The same APIC ID twice in one kind, a third entry after a pair, and
    // a pair that disagrees on whether the processor is enabled.
    for entries in [
        vec![lapic(0, 0, ENABLED), lapic(1, 0, ENABLED)],
        vec![x2apic(300, ENABLED, 0), x2apic(300, ENABLED, 1)],
        vec![lapic(0, 1, ENABLED), lapic(1, 1, ONLINE_CAPABLE)],
        vec![
            lapic(0, 1, ENABLED),
            x2apic(1, ENABLED, 0),
            lapic(2, 1, ENABLED),
        ],
        vec![
            lapic(0, 1, ENABLED),
            x2apic(1, ENABLED, 0),
            x2apic(1, ENABLED, 2),
        ],
        vec![lapic(0, 1, ENABLED), x2apic(1, ONLINE_CAPABLE, 0)],
    ] {
        assert_eq!(
            refused(&entries),
            Err(Error::MadtDuplicateApic),
            "{entries:?}"
        );
    }
    // Zero-length, one-byte, wrong-length and truncated entries, after a
    // valid one and at every cut of a valid table.
    for bad in [
        vec![0u8, 0],
        vec![9, 0],
        vec![0x80, 1],
        vec![0, 6, 0, 0, 1, 0],
        vec![9, 8, 0, 0, 1, 0, 0, 0],
        vec![0, 16, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x80, 200, 0, 0],
        vec![0],
    ] {
        assert_eq!(
            refused(&[lapic(0, 0, ENABLED), bad.clone()]),
            Err(Error::MadtEntry),
            "{bad:?}"
        );
    }
    let whole = madt_bytes(3, &laptop());
    let boundaries: Vec<usize> = {
        let mut at = HEADER_BYTES + 8;
        let mut all = vec![at];
        while at < whole.len() {
            at += usize::from(whole[at + 1]);
            all.push(at);
        }
        all
    };
    for cut in 0..whole.len() {
        let result = acpi::parse_madt(&whole[..cut]);
        assert_eq!(result.is_ok(), boundaries.contains(&cut), "cut {cut}");
    }
    // Unknown entry types are skipped by their length.
    let madt = parse(
        6,
        &[
            lapic(0, 0, ENABLED),
            vec![0x18, 4, 0xaa, 0xbb],
            vec![0xf0, 2],
            lapic(1, 1, ENABLED),
        ],
    );
    assert_eq!((madt.enabled(), madt.other), (2, 2));
    // More processor entries than the reader holds.
    let many: Vec<Vec<u8>> = (0..=acpi::MAX_CPUS as u32)
        .map(|id| x2apic(1000 + id, ENABLED, id))
        .collect();
    assert_eq!(refused(&many), Err(Error::MadtTooMany));
    // The plan itself refuses a slice with two startable entries of one ID.
    let cpu = |apic| Cpu {
        kind: CpuKind::Xapic,
        uid: apic,
        apic,
        flags: ENABLED,
    };
    assert_eq!(
        plan(&[cpu(0), cpu(1), cpu(1)], 0, 2, MAX),
        Err(Refusal::Duplicate)
    );
    assert_eq!(plan(&[], 0, 2, MAX), Err(Refusal::BspAbsent));
}

/// Every (table shape x requested count) decision, written out.
#[test]
fn decision_table() {
    let ok = |ids: &[u8]| Ok(ids.to_vec());
    type Decisions = [Result<Vec<u8>, Refusal>; 3];
    let shapes: [(&str, Vec<Vec<u8>>, Decisions); 9] = [
        (
            "two",
            (0..2).map(|id| lapic(id, id, ENABLED)).collect(),
            [ok(&[0, 1]), Err(Refusal::TooFew), Err(Refusal::TooFew)],
        ),
        (
            "four",
            (0..4).map(|id| lapic(id, id, ENABLED)).collect(),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), Err(Refusal::TooFew)],
        ),
        (
            "six",
            (0..6).map(|id| lapic(id, id, ENABLED)).collect(),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), ok(&[0, 1, 2, 3, 4, 5])],
        ),
        (
            "three",
            (0..3).map(|id| lapic(id, id, ENABLED)).collect(),
            [ok(&[0, 1]), Err(Refusal::TooFew), Err(Refusal::TooFew)],
        ),
        (
            "laptop",
            laptop(),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), Err(Refusal::TooFew)],
        ),
        (
            "hotplug",
            hotplug(),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), Err(Refusal::TooFew)],
        ),
        (
            "sparse16",
            sparse16(),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), ok(&[0, 1, 2, 3, 4, 5])],
        ),
        (
            "both-kinds",
            both_kinds(4),
            [ok(&[0, 1]), ok(&[0, 1, 2, 3]), Err(Refusal::TooFew)],
        ),
        (
            "one",
            vec![lapic(0, 0, ENABLED)],
            [
                Err(Refusal::TooFew),
                Err(Refusal::TooFew),
                Err(Refusal::TooFew),
            ],
        ),
    ];
    for (name, entries, expected) in shapes {
        let madt = parse(5, &entries);
        for (requested, expected) in [2, 4, 6].into_iter().zip(expected) {
            let decided = plan(madt.cpus(), 0, requested, MAX).map(|plan| plan.apic().to_vec());
            assert_eq!(decided, expected, "{name} requested={requested}");
        }
    }
}

/// Whatever the fixed policy accepted (exactly 2, 4 or 6 enabled xAPIC
/// entries with IDs 0..n in any order, BSP 0) gets the identity map.
#[test]
fn every_configuration_accepted_before_keeps_the_identity_map() {
    for n in [2u32, 4, 6] {
        for rotate in 0..n {
            let cpus: Vec<Cpu> = (0..n)
                .map(|i| (i + rotate) % n)
                .map(|apic| Cpu {
                    kind: CpuKind::Xapic,
                    uid: 100 + apic,
                    apic,
                    flags: ENABLED,
                })
                .collect();
            assert!(topology(&cpus, 0, 0xfee0_0000, 0xfee0_0000, n as usize).is_ok());
            let plan = plan(&cpus, 0, n as usize, MAX).unwrap();
            let identity: Vec<u8> = (0..n as u8).collect();
            assert_eq!(plan.apic(), &identity[..]);
            assert_eq!(plan.census, census_of(n as usize, n as usize, n as usize));
            assert_eq!(plan.unstarted(), 0);
        }
    }
    // Random small tables: the old acceptance always implies the identity
    // plan, and every plan obeys its own rules.
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut accepted_before, mut planned) = (0, 0);
    for _ in 0..300_000 {
        let length = 1 + next() as usize % 8;
        let cpus: Vec<Cpu> = (0..length)
            .map(|uid| Cpu {
                kind: if next() % 8 == 0 {
                    CpuKind::X2apic
                } else {
                    CpuKind::Xapic
                },
                uid: uid as u32,
                apic: if next() % 16 == 0 {
                    255
                } else {
                    (next() % 8) as u32
                },
                flags: [1, 1, 1, 1, 1, 0, 2, 3][next() as usize % 8],
            })
            .collect();
        let bsp = (next() % 3) as u32;
        for requested in [2usize, 4, 6] {
            let before = topology(&cpus, bsp, 0xfee0_0000, 0xfee0_0000, requested).is_ok();
            let now = plan(&cpus, bsp, requested, MAX);
            if before {
                accepted_before += 1;
                let identity: Vec<u8> = (0..requested as u8).collect();
                assert_eq!(now.unwrap().apic(), &identity[..], "{cpus:?}");
            }
            if let Ok(plan) = now {
                planned += 1;
                let ids = plan.apic();
                assert_eq!(ids.len(), requested);
                assert_eq!(u32::from(ids[0]), bsp);
                assert!(ids[1..].windows(2).all(|pair| pair[0] < pair[1]));
                assert!(!ids[1..].contains(&ids[0]));
                for id in ids {
                    assert!(
                        cpus.iter()
                            .any(|cpu| startable(cpu) && cpu.apic == u32::from(*id))
                    );
                }
                // The lowest IDs: nothing startable below the last one is left out.
                let last = ids.iter().copied().skip(1).max().unwrap();
                assert!(
                    cpus.iter().filter(|cpu| startable(cpu)).all(|cpu| {
                        cpu.apic > u32::from(last) || ids.contains(&(cpu.apic as u8))
                    })
                );
            }
        }
    }
    assert!(
        accepted_before > 20 && planned > 1000,
        "{accepted_before} {planned}"
    );
}

#[test]
fn apic_map_translates_sparse_ids_both_ways() {
    let map = ApicMap::<6>::identity();
    for index in 0..6 {
        assert_eq!(map.apic(index), index as u8);
        assert_eq!(map.index(index as u8, 6), Some(index as u8));
    }
    // Outside the configured count nothing resolves, as before.
    assert_eq!(map.index(4, 4), None);
    assert_eq!(map.index(6, 6), None);
    assert_eq!(map.index(0, 0), None);

    // BSP at APIC ID 18, APs at 0, 2 and 16: no index equals its APIC ID.
    assert!(map.publish(&[18, 0, 2, 16]));
    assert_eq!(
        [map.apic(0), map.apic(1), map.apic(2), map.apic(3)],
        [18, 0, 2, 16]
    );
    assert_eq!(map.index(18, 4), Some(0));
    assert_eq!(map.index(0, 4), Some(1));
    assert_eq!(map.index(2, 4), Some(2));
    assert_eq!(map.index(16, 4), Some(3));
    // An APIC ID that is a valid index but not a planned processor, and a
    // planned processor's index used as if it were an APIC ID.
    assert_eq!(map.index(1, 4), None);
    assert_eq!(map.index(3, 4), None);
    // Slots beyond the plan keep the identity value but are out of count.
    assert_eq!(map.index(4, 4), None);
    assert_eq!(map.index(16, 3), None);

    // Refusals store nothing.
    let map = ApicMap::<4>::identity();
    for bad in [&[0u8, 1, 2, 3, 4][..], &[0, 255], &[5, 6, 5]] {
        assert!(!map.publish(bad));
        assert_eq!([map.apic(0), map.apic(1), map.apic(2)], [0, 1, 2]);
    }
    // A plan publishes cleanly.
    let cpus: Vec<Cpu> = [6u32, 4, 2, 0]
        .iter()
        .map(|&apic| Cpu {
            kind: CpuKind::Xapic,
            uid: apic,
            apic,
            flags: ENABLED,
        })
        .collect();
    let plan = plan(&cpus, 2, 4, MAX).unwrap();
    assert!(map.publish(plan.apic()));
    assert_eq!(map.index(2, 4), Some(0));
    assert_eq!(map.index(6, 4), Some(3));
    assert_eq!(map.apic(1), 0);
}
