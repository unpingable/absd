use super::*;
use std::vec::Vec;

fn checksum(data: &mut [u8]) {
    data[9] = 0;
    data[9] = 0u8.wrapping_sub(data.iter().fold(0u8, |n, b| n.wrapping_add(*b)));
}

fn dmar(include_all: bool, scopes: &[u8]) -> Vec<u8> {
    let len = 64 + scopes.len();
    let mut data = vec![0; len];
    data[..4].copy_from_slice(b"DMAR");
    data[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    data[8] = 1;
    data[36] = 38; // HAW is encoded as width minus one.
    data[50..52].copy_from_slice(&((16 + scopes.len()) as u16).to_le_bytes());
    data[52] = u8::from(include_all);
    data[56..64].copy_from_slice(&0xfed9_0000u64.to_le_bytes());
    data[64..].copy_from_slice(scopes);
    checksum(&mut data);
    data
}

const ENDPOINT: [u8; 8] = [1, 8, 0, 0, 0, 0, 4, 0];
const IOAPIC: [u8; 8] = [3, 8, 0, 0, 0, 255, 0, 0];
const TARGET: Requester = Requester {
    bus: 0,
    device: 4,
    function: 0,
};

fn cap_raw() -> u64 {
    // Independent architectural literals: ND=6, CM, SAGAW[1], MGAW=38,
    // FRO=0x22, NFR=0, DRD/DWD set.
    6 | (1 << 7) | (2 << 8) | (38 << 16) | (0x22 << 24) | (3 << 54)
}
fn caps() -> Caps {
    Caps::decode(cap_raw(), 0xf << 8, 39, 4096).unwrap()
}

#[test]
fn explicit_scope_and_include_all_cover_only_root_requesters() {
    let explicit = parse_dmar(&dmar(false, &[ENDPOINT, IOAPIC].concat())).unwrap();
    assert_eq!(
        (explicit.haw, explicit.register_base, explicit.include_all),
        (39, 0xfed90000, false)
    );
    assert_eq!(explicit.covers_root_endpoint(TARGET), Ok(()));
    assert_eq!(
        explicit.covers_root_endpoint(Requester {
            device: 5,
            ..TARGET
        }),
        Err(ScopeError::NotCovered)
    );
    let all = parse_dmar(&dmar(true, &IOAPIC)).unwrap();
    assert_eq!(all.covers_root_endpoint(TARGET), Ok(()));
    assert_eq!(
        all.covers_root_endpoint(Requester { bus: 1, ..TARGET }),
        Err(ScopeError::NotRootEndpoint)
    );
    assert_eq!(
        all.covers_root_endpoint(Requester {
            device: 32,
            ..TARGET
        }),
        Err(ScopeError::NotRootEndpoint)
    );
    assert_eq!(
        all.covers_root_endpoint(Requester {
            function: 8,
            ..TARGET
        }),
        Err(ScopeError::NotRootEndpoint)
    );
    // IOAPIC scope is never interpreted as PCI DMA permission.
    let io = parse_dmar(&dmar(false, &IOAPIC)).unwrap();
    assert_eq!(
        io.covers_root_endpoint(Requester {
            device: 0,
            ..TARGET
        }),
        Err(ScopeError::NotCovered)
    );
}

#[test]
fn unrelated_q35_root_functions_are_validated_without_requiring_every_scope_to_be_edu() {
    // Independently described scope bytes, not a captured firmware fixture:
    // root host, direct EDU at 05.0, ICH9 LPC, SATA and SMBus, plus IOAPIC.
    let scopes = [
        IOAPIC,
        [1, 8, 0, 0, 0, 0, 0, 0],
        [1, 8, 0, 0, 0, 0, 5, 0],
        [1, 8, 0, 0, 0, 0, 31, 0],
        [1, 8, 0, 0, 0, 0, 31, 2],
        [1, 8, 0, 0, 0, 0, 31, 3],
    ]
    .concat();
    let parsed = parse_dmar(&dmar(false, &scopes)).unwrap();
    assert_eq!(
        parsed.covers_root_endpoint(Requester {
            device: 5,
            ..TARGET
        }),
        Ok(())
    );
    assert_eq!(
        parsed.covers_root_endpoint(Requester {
            device: 6,
            ..TARGET
        }),
        Err(ScopeError::NotCovered)
    );
    // Later unsupported scopes must refuse even after the requested endpoint.
    let mut unsupported = scopes;
    unsupported.extend_from_slice(&[2, 8, 0, 0, 0, 0, 3, 0]);
    assert_eq!(
        parse_dmar(&dmar(false, &unsupported)),
        Err(DmarError::UnsupportedScope)
    );
}

#[test]
fn malformed_headers_and_every_truncated_prefix_refuse_without_panicking() {
    let valid = dmar(true, &IOAPIC);
    for n in 0..valid.len() {
        assert!(parse_dmar(&valid[..n]).is_err(), "prefix {n}");
    }
    for (offset, value, want) in [
        (0, b'X', DmarError::Signature),
        (8, 2, DmarError::Revision),
        (38, 1, DmarError::Reserved),
        (36, 64, DmarError::AddressWidth),
        (52, 2, DmarError::Reserved),
        (53, 1, DmarError::Reserved),
        (54, 1, DmarError::Segment),
        (56, 1, DmarError::RegisterBase),
    ] {
        let mut data = valid.clone();
        data[offset] = value;
        checksum(&mut data);
        assert_eq!(parse_dmar(&data), Err(want), "offset {offset}");
    }
    let mut data = valid.clone();
    data[10] ^= 1;
    assert_eq!(parse_dmar(&data), Err(DmarError::Checksum));
    let mut data = valid;
    data.push(0);
    assert_eq!(parse_dmar(&data), Err(DmarError::Length));
}

#[test]
fn scope_structure_cannot_expand_the_claim_to_bridges_or_hidden_requesters() {
    for (scope, want) in [
        ([2, 8, 0, 0, 0, 0, 4, 0], DmarError::UnsupportedScope),
        ([9, 8, 0, 0, 0, 0, 4, 0], DmarError::UnsupportedScope),
        ([1, 8, 1, 0, 0, 0, 4, 0], DmarError::Reserved),
        ([1, 8, 0, 0, 0, 1, 4, 0], DmarError::ScopeAddress),
        ([1, 8, 0, 0, 0, 0, 32, 0], DmarError::ScopeAddress),
        ([1, 8, 0, 0, 0, 0, 4, 8], DmarError::ScopeAddress),
        ([1, 0, 0, 0, 0, 0, 4, 0], DmarError::ScopeLength),
        ([1, 10, 0, 0, 0, 0, 4, 0], DmarError::ScopeLength),
    ] {
        assert_eq!(parse_dmar(&dmar(false, &scope)), Err(want));
    }
    assert_eq!(
        parse_dmar(&dmar(false, &[ENDPOINT, ENDPOINT].concat())),
        Err(DmarError::DuplicateScope)
    );
}

#[test]
fn extra_units_reserved_memory_and_unbounded_tables_refuse() {
    let mut missing = dmar(true, &[]);
    missing.truncate(48);
    missing[4..8].copy_from_slice(&48u32.to_le_bytes());
    checksum(&mut missing);
    assert_eq!(parse_dmar(&missing), Err(DmarError::MissingUnit));
    let mut data = dmar(true, &[]);
    data.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 0xd9, 0xfe, 0, 0, 0, 0]);
    let n = data.len() as u32;
    data[4..8].copy_from_slice(&n.to_le_bytes());
    checksum(&mut data);
    assert_eq!(parse_dmar(&data), Err(DmarError::MultipleUnits));
    data[64] = 1;
    checksum(&mut data);
    assert_eq!(parse_dmar(&data), Err(DmarError::UnsupportedStructure));
    assert_eq!(
        parse_dmar(&vec![0; MAX_DMAR_BYTES + 1]),
        Err(DmarError::Length)
    );
    let mut scopes = Vec::new();
    for devfn in 0..=MAX_SCOPES {
        scopes.extend_from_slice(&[1, 8, 0, 0, 0, 0, (devfn / 8) as u8, (devfn % 8) as u8]);
    }
    assert_eq!(parse_dmar(&dmar(true, &scopes)), Err(DmarError::ScopeLimit));
}

#[test]
fn inner_structure_lengths_are_checked_even_with_a_valid_outer_checksum() {
    for length in [0u16, 3, 15, 1000] {
        let mut data = dmar(true, &[]);
        data[50..52].copy_from_slice(&length.to_le_bytes());
        checksum(&mut data);
        assert_eq!(parse_dmar(&data), Err(DmarError::Length));
    }
    let mut data = dmar(true, &[3]);
    checksum(&mut data);
    assert_eq!(parse_dmar(&data), Err(DmarError::ScopeLength));
}

#[test]
fn capabilities_derive_registers_and_sizes_instead_of_assuming_qemu_offsets() {
    let c = caps();
    assert_eq!(
        (
            c.haw,
            c.mgaw,
            c.domain_bits,
            c.iotlb_offset,
            c.fault_offset,
            c.fault_records
        ),
        (39, 39, 16, 0xf8, 0x220, 1)
    );
    assert!(c.cm && c.drd && c.dwd);
    let relocated = Caps::decode(
        (cap_raw() & !(0x3ff << 24)) | (0x30 << 24) | (3 << 40),
        0x20 << 8,
        48,
        4096,
    )
    .unwrap();
    assert_eq!(
        (
            relocated.iotlb_offset,
            relocated.fault_offset,
            relocated.fault_records
        ),
        (0x208, 0x300, 4)
    );
}

#[test]
fn unsupported_width_domain_and_register_extents_refuse() {
    for haw in [0, 11, 53, 64] {
        assert_eq!(
            Caps::decode(cap_raw(), 0xf << 8, haw, 4096),
            Err(CapError::AddressWidth)
        );
    }
    assert_eq!(
        Caps::decode(cap_raw() & !(2 << 8), 0xf << 8, 39, 4096),
        Err(CapError::UnsupportedWidth)
    );
    assert_eq!(
        Caps::decode((cap_raw() & !(63 << 16)) | (37 << 16), 0xf << 8, 39, 4096),
        Err(CapError::UnsupportedWidth)
    );
    assert_eq!(
        Caps::decode(cap_raw() | 7, 0xf << 8, 39, 4096),
        Err(CapError::DomainWidth)
    );
    // Review F1: the flush's completion polarity is unverified, so a unit
    // that needs it is refused here as on the contain path.
    assert_eq!(
        Caps::decode(cap_raw() | (1 << 4), 0xf << 8, 39, 4096),
        Err(CapError::WriteBuffer)
    );
    assert_eq!(
        Caps::decode(cap_raw(), 0xf << 8, 39, 0x22f),
        Err(CapError::RegisterRange)
    );
    assert_eq!(
        Caps::decode(cap_raw(), 0, 39, 4096),
        Err(CapError::RegisterRange)
    );
    assert_eq!(
        Caps::decode(cap_raw(), 0x22 << 8, 39, 4096),
        Err(CapError::RegisterOverlap)
    );
}

#[test]
fn entry_words_match_independent_legacy_three_level_vectors() {
    let c = caps();
    assert_eq!(root_entry(0x201000, &c), Ok([0x201001, 0]));
    assert_eq!(context_entry(0x202000, 1, &c), Ok([0x202001, 0x101]));
    assert_eq!(table_pointer(0x203000, &c), Ok(0x203003));
    assert_eq!(leaf(0x110000, Perm::Read, &c), Ok(0x110001));
    assert_eq!(leaf(0x110000, Perm::Write, &c), Ok(0x110002));
    assert_eq!(leaf(0x110000, Perm::ReadWrite, &c), Ok(0x110003));
    assert_eq!(indices39(0x123456789), Ok([4, 282, 86]));
    assert_eq!(indices39((1 << 39) - 1), Ok([511, 511, 511]));
    assert_eq!(indices39(1 << 39), Err(EntryError::Iova));
}

#[test]
fn encoders_reject_misalignment_and_high_bits_instead_of_truncating() {
    let c = caps();
    for pa in [1, 0x201001] {
        assert_eq!(root_entry(pa, &c), Err(EntryError::Alignment));
        assert_eq!(context_entry(pa, 1, &c), Err(EntryError::Alignment));
        assert_eq!(table_pointer(pa, &c), Err(EntryError::Alignment));
        assert_eq!(leaf(pa, Perm::Read, &c), Err(EntryError::Alignment));
    }
    for pa in [1 << 39, !4095u64] {
        assert_eq!(root_entry(pa, &c), Err(EntryError::PhysicalAddress));
        assert_eq!(context_entry(pa, 1, &c), Err(EntryError::PhysicalAddress));
        assert_eq!(table_pointer(pa, &c), Err(EntryError::PhysicalAddress));
        assert_eq!(
            leaf(pa, Perm::ReadWrite, &c),
            Err(EntryError::PhysicalAddress)
        );
    }
    assert_eq!(context_entry(0x202000, 0, &c), Err(EntryError::Domain));
    let narrow = Caps::decode(cap_raw() & !7, 0xf << 8, 39, 4096).unwrap();
    assert_eq!(
        context_entry(0x202000, 16, &narrow),
        Err(EntryError::Domain)
    );
    assert_eq!(context_entry(0x202000, 15, &narrow), Ok([0x202001, 0xf01]));
}

#[test]
fn fault_decoding_requires_present_and_preserves_requester_address_and_direction() {
    assert_eq!(fault(0x130000, 0), None);
    assert_eq!(
        fault(0x130abc, 0xc000000600000020),
        Some(Fault {
            requester: 0x20,
            reason: 6,
            address: 0x130000,
            write: false
        })
    );
    assert_eq!(
        fault(0x110000, 0x8000000500000020),
        Some(Fault {
            requester: 0x20,
            reason: 5,
            address: 0x110000,
            write: true
        })
    );
}

#[test]
fn runtime_can_distinguish_exact_edu_write_fault_from_wrong_sid_read_and_address() {
    let expected = Fault {
        requester: 0x28,
        reason: 5,
        address: 0x120000,
        write: true,
    };
    assert_eq!(fault(0x120000, 0x8000000500000028), Some(expected));
    assert_ne!(fault(0x120000, 0x8000000500000030), Some(expected));
    assert_ne!(fault(0x120000, 0xc000000500000028), Some(expected));
    assert_ne!(fault(0x121000, 0x8000000500000028), Some(expected));
    assert_ne!(fault(0x120000, 0x0000000500000028), Some(expected));
}

/// Codex review r1 #4: the q35 fixture's EDU gets a stop token only once
/// its context is withdrawn and the invalidation confirmed; with the
/// context live (or the invalidation unconfirmed) the stop is refused and
/// nothing is written. Does not compile at 8f187308.
#[test]
fn the_fixture_never_settles_a_live_context() {
    use crate::stop_authority::{Basis, Custody, Outcome, Path, authorize};
    for context in [FixtureContext::Live, FixtureContext::WithdrawnUnconfirmed] {
        assert_eq!(
            authorize(
                Path::VtdOracle,
                0x28,
                Custody::Enforced(fixture_settled(context))
            )
            .err(),
            Some(Outcome::Lost),
            "{context:?}"
        );
    }
    assert_eq!(
        authorize(
            Path::VtdOracle,
            0x28,
            Custody::Enforced(fixture_settled(FixtureContext::Withdrawn))
        )
        .map(|stop| stop.basis()),
        Ok(Basis::Settled)
    );
}

/// Codex review r2 (d): on any path, a live context is withdrawn and
/// invalidated before the stop authority is asked for the EDU; an
/// unconfirmed withdrawal is recorded as such. Does not compile at 88062b62
/// (the error path asked with the context live).
#[test]
fn the_fixture_withdraws_a_live_context_before_any_stop() {
    assert_eq!(fixture_step(None), FixtureStep::Nothing);
    assert_eq!(
        fixture_step(Some(FixtureContext::Live)),
        FixtureStep::Withdraw
    );
    assert_eq!(
        fixture_step(Some(FixtureContext::Withdrawn)),
        FixtureStep::AskAuthority
    );
    assert_eq!(
        fixture_step(Some(FixtureContext::WithdrawnUnconfirmed)),
        FixtureStep::Unconfirmed
    );
}

/// Codex review r3 #3: the EDU is read on the fixture's way to the stop
/// authority only after a confirmed withdrawal. Does not compile at
/// 3a7a253c (no `fixture_reads_device`).
#[test]
fn the_fixture_reads_its_device_only_after_a_confirmed_withdrawal() {
    assert!(fixture_reads_device(FixtureStep::AskAuthority));
    assert!(!fixture_reads_device(FixtureStep::Unconfirmed));
    assert!(!fixture_reads_device(FixtureStep::Withdraw));
    assert!(!fixture_reads_device(FixtureStep::Nothing));
}

/// Codex review r3 #3: a failed invalidation is recorded as what the unit
/// showed, a timeout only when the bounded wait ran out. Does not compile
/// at 3a7a253c (every failure was `timeout`).
#[test]
fn an_invalidation_failure_is_recorded_as_the_unit_showed_it() {
    assert_eq!(invalidation_word("invalidation-busy"), "busy");
    assert_eq!(
        invalidation_word("context-granularity"),
        "context-granularity"
    );
    assert_eq!(invalidation_word("iotlb-granularity"), "iotlb-granularity");
    assert_eq!(invalidation_word("translation-state"), "translation-state");
    assert_eq!(invalidation_word("bounded-wait"), "timeout");
    assert_eq!(invalidation_word("other"), "error");
}
