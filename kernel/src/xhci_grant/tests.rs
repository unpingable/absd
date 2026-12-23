extern crate std;
use super::*;
use crate::amdvi::{self, IOVA_LIMIT, MAX_GRANT, Tables};
use std::collections::HashMap;
use std::vec::Vec;

/// Fixed pages at distinct, aligned addresses in a kernel-image-like window.
fn fixed() -> [u64; FIXED] {
    core::array::from_fn(|at| 0x0020_0000 + at as u64 * PAGE)
}

fn pool(count: usize) -> Vec<u64> {
    (0..count as u64)
        .map(|at| 0x0030_0000 + at * PAGE)
        .collect()
}

#[test]
fn the_grant_is_exactly_the_driver_pages_and_the_scratchpads_asked_for() {
    for count in 0..=MAX_SCRATCHPADS {
        let scratch = pool(count);
        let grant = grant(&fixed(), &scratch).unwrap();
        let mut want: Vec<(u64, Perm)> = fixed()
            .iter()
            .enumerate()
            .filter(|&(at, _)| at != SCRATCHPAD_ARRAY || count > 0)
            .map(|(at, &page)| (page, role(at).1))
            .collect();
        want.extend(scratch.iter().map(|&page| (page, Perm::READ_WRITE)));
        assert_eq!(grant.pages(), &want[..], "{count} scratchpads");
        let expected = FIXED - 1 + usize::from(count > 0) + count;
        assert_eq!(grant.pages().len(), expected);
        assert!(grant.pages().len() <= MAX_PAGES);
        let roles: Vec<&str> = (0..grant.pages().len()).map(|at| grant.role(at)).collect();
        assert_eq!(roles.contains(&"scratchpad-array"), count > 0);
        assert_eq!(roles.iter().filter(|r| **r == "scratchpad").count(), count);
        assert!(roles.contains(&"endpoint-buffer") && roles.contains(&"erst"));
    }
}

#[test]
fn every_structure_has_the_least_access_its_role_needs() {
    // Check each physical page in driver order. A lookup by role alone
    // can find a later slot's EP0 data page when the first is missing.
    let fixed = fixed();
    let scratch = pool(2);
    let grant = grant(&fixed, &scratch).unwrap();
    let controller = [
        ("dcbaa", Perm::READ),
        ("command-ring", Perm::READ),
        ("event-ring", Perm::READ_WRITE),
        ("erst", Perm::READ),
        ("input-context", Perm::READ),
        ("scratchpad-array", Perm::READ),
    ];
    let slot = [
        ("device-context", Perm::READ_WRITE),
        ("ep0-ring", Perm::READ),
        ("ep0-data", Perm::READ_WRITE),
        ("endpoint-ring", Perm::READ),
        ("endpoint-buffer", Perm::READ_WRITE),
        ("endpoint-buffer-1", Perm::READ),
        ("endpoint-buffer-2", Perm::READ),
        ("endpoint-buffer-3", Perm::READ),
    ];
    let expected = controller
        .into_iter()
        .chain([slot; 4].into_iter().flatten())
        .chain([("scratchpad", Perm::READ_WRITE); 2]);
    let pages = fixed.iter().chain(&scratch);
    assert_eq!(expected.clone().count(), pages.clone().count());
    for (at, (&page, (role, access))) in pages.zip(expected).enumerate() {
        assert_eq!(grant.pages()[at], (page, access), "page {at}: {role}");
        assert_eq!(grant.role(at), role, "page {at}");
    }
    assert_eq!(grant.pages().len(), fixed.len() + scratch.len());
}

#[test]
fn more_scratchpads_than_the_pool_are_refused() {
    assert_eq!(
        grant(&fixed(), &pool(MAX_SCRATCHPADS + 1)).unwrap_err(),
        GrantError::Scratchpads(MAX_SCRATCHPADS + 1)
    );
}

#[test]
fn a_page_must_be_whole_nonzero_and_named_once() {
    let mut bad = fixed();
    bad[3] += 8;
    assert_eq!(grant(&bad, &[]).unwrap_err(), GrantError::Address(bad[3]));
    let mut zero = fixed();
    zero[0] = 0;
    assert_eq!(grant(&zero, &[]).unwrap_err(), GrantError::Address(0));
    let mut twice = pool(3);
    twice[2] = twice[0];
    assert_eq!(
        grant(&fixed(), &twice).unwrap_err(),
        GrantError::Duplicate(twice[0])
    );
    let shared = [fixed()[1]];
    assert_eq!(
        grant(&fixed(), &shared).unwrap_err(),
        GrantError::Duplicate(shared[0])
    );
}

#[test]
fn the_operator_admits_a_full_xhci_grant_and_nothing_larger() {
    let full = grant(&fixed(), &pool(MAX_SCRATCHPADS)).unwrap();
    assert_eq!(full.pages().len(), MAX_PAGES);
    const { assert!(MAX_PAGES > MAX_GRANT) };
    // The ordinary limit refuses it; the xHCI limit admits it.
    assert_eq!(
        amdvi::check_grant(full.pages(), IOVA_LIMIT, &[]),
        Err(amdvi::GrantError::TooMany)
    );
    assert_eq!(
        amdvi::check_grant_within(full.pages(), MAX_PAGES, IOVA_LIMIT, &[]),
        Ok(())
    );
    // No limit lifts a grant past the largest target grant.
    let mut more = full.pages().to_vec();
    more.push((0x0050_0000, Perm::READ));
    assert_eq!(
        amdvi::check_grant_within(&more, usize::MAX, IOVA_LIMIT, &[]),
        Err(amdvi::GrantError::TooMany)
    );
}

/// Counts the tables a grant's mapping allocates.
#[derive(Default)]
struct Counted {
    next: u64,
    entries: HashMap<(u64, usize), u64>,
}

impl Tables for Counted {
    fn allocate(&mut self) -> Option<u64> {
        self.next += 1;
        Some(0x4000_0000 + self.next * PAGE)
    }
    fn read(&self, table: u64, index: usize) -> u64 {
        *self.entries.get(&(table, index)).unwrap_or(&0)
    }
    fn write(&mut self, table: u64, index: usize, value: u64) {
        self.entries.insert((table, index), value);
    }
}

#[test]
fn a_full_grant_costs_at_most_its_stated_table_frames() {
    // Worst spread below 1 GiB: every page in its own 2 MiB region.
    let spread: [u64; FIXED] = core::array::from_fn(|at| (at as u64 + 1) << 21);
    let scratch: Vec<u64> = (0..MAX_SCRATCHPADS as u64)
        .map(|at| (at + 1 + FIXED as u64) << 21)
        .collect();
    let full = grant(&spread, &scratch).unwrap();
    let mut tables = Counted::default();
    let root = tables.allocate().unwrap();
    for &(page, perm) in full.pages() {
        amdvi::map(&mut tables, root, page, page, perm).unwrap();
    }
    assert_eq!(tables.next as usize, table_frames_bound(full.pages().len()));
    // Packed as the kernel image packs them: a handful.
    let packed = grant(&fixed(), &pool(MAX_SCRATCHPADS)).unwrap();
    let mut tables = Counted::default();
    let root = tables.allocate().unwrap();
    for &(page, perm) in packed.pages() {
        amdvi::map(&mut tables, root, page, page, perm).unwrap();
    }
    assert!(tables.next <= 4, "{}", tables.next);
}

#[test]
fn a_controller_asking_for_more_scratchpads_than_the_pool_is_refused_not_shortened() {
    let pool = pool(MAX_SCRATCHPADS);
    assert_eq!(
        surface(&fixed(), &pool, MAX_SCRATCHPADS + 1).unwrap_err(),
        GrantError::Scratchpads(MAX_SCRATCHPADS + 1)
    );
    let full = surface(&fixed(), &pool, MAX_SCRATCHPADS).unwrap();
    assert_eq!(full.pages().len(), MAX_PAGES);
    assert_eq!(
        surface(&fixed(), &pool, 0).unwrap().pages().len(),
        FIXED - 1
    );
}

/// The driver's DMA structures, enumerated by symbol from its source and
/// mapped to their roles here, independently of the role table: a role given to
/// the wrong page, a page added to the driver without a grant, or a grant
/// built from anything but `pages()` and the pool fails here.
#[test]
fn the_grant_follows_the_structures_the_driver_actually_allocated() {
    let xhci = include_str!("../xhci.rs");
    let events = include_str!("../xhci_events.rs");
    let controller = [
        (
            "DriverPage::Own(dma_page(set, DmaPage::Dcbaa))",
            ("dcbaa", Perm::READ),
        ),
        (
            "DriverPage::Own(dma_page(set, DmaPage::CommandRing))",
            ("command-ring", Perm::READ),
        ),
        (
            "DriverPage::Events(events::RING.in_set(set))",
            ("event-ring", Perm::READ_WRITE),
        ),
        (
            "DriverPage::Events(events::SEGMENT_TABLE.in_set(set))",
            ("erst", Perm::READ),
        ),
        (
            "DriverPage::Own(dma_page(set, DmaPage::InputContext))",
            ("input-context", Perm::READ),
        ),
        (
            "DriverPage::Own(dma_page(set, DmaPage::ScratchpadArray))",
            ("scratchpad-array", Perm::READ),
        ),
    ];
    let body = xhci
        .split_once("fn pages(set: DmaSet) -> impl Iterator<Item = DriverPage>")
        .unwrap()
        .1
        .split_once("    ];")
        .unwrap()
        .0;
    let actual: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("DriverPage::"))
        .map(|line| line.trim_end_matches(','))
        .collect();
    assert_eq!(actual, controller.map(|(symbol, _)| symbol));
    assert_eq!(CONTROLLER_ROLES, controller.map(|(_, role)| role));
    let expected_slot = [
        ("output", ("device-context", Perm::READ_WRITE)),
        ("ep0", ("ep0-ring", Perm::READ)),
        ("data", ("ep0-data", Perm::READ_WRITE)),
        ("endpoint_ring", ("endpoint-ring", Perm::READ)),
        ("endpoint_buffer", ("endpoint-buffer", Perm::READ_WRITE)),
        ("endpoint_buffer_1", ("endpoint-buffer-1", Perm::READ)),
        ("endpoint_buffer_2", ("endpoint-buffer-2", Perm::READ)),
        ("endpoint_buffer_3", ("endpoint-buffer-3", Perm::READ)),
    ];
    let fields = xhci
        .split_once("struct SlotPages {")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    let fields: Vec<_> = fields
        .lines()
        .filter_map(|line| line.trim().strip_suffix(": Page,"))
        .collect();
    assert_eq!(fields, expected_slot.map(|(name, _)| name));
    let pointers = xhci
        .split_once("fn pages(self) -> [*mut Page;")
        .unwrap()
        .1
        .split_once('}')
        .unwrap()
        .0;
    let order: Vec<_> = pointers
        .split(|ch: char| ch.is_whitespace() || "[],".contains(ch))
        .filter_map(|word| word.strip_prefix("self."))
        .collect();
    assert_eq!(order, fields);
    for (at, (field, want)) in expected_slot.into_iter().enumerate() {
        assert!(xhci.contains(&std::format!(
            "{field}: core::ptr::addr_of_mut!((*slot).{field})"
        )));
        assert_eq!(role(CONTROLLER_PAGES + at), want);
    }
    assert!(xhci.contains("#[repr(C)]\nstruct SlotPages {"));
    assert!(xhci.contains("CONTROLLER_PAGES + usize::from(id - 1) * SLOT_PAGES"));
    assert!(xhci.contains("(set.base + index as u64 * scratch::PAGE_BYTES) as *mut SlotPages"));
    let driver: std::string::String = xhci.chars().filter(|ch| !ch.is_whitespace()).collect();
    assert!(driver.contains(
        "(1..=SLOTSasu8).flat_map(move|id|SlotPointers::of(set,id).pages().map(DriverPage::Own))"
    ));
    assert!(events.contains("pub(super) const RING: RingPage = RingPage(false);"));
    assert!(events.contains("pub(super) const SEGMENT_TABLE: RingPage = RingPage(true);"));
    assert!(events.contains("let index = DRIVER_PAGES + usize::from(self.page.0);"));
    assert!(events.contains("(self.set.base + index as u64 * scratch::PAGE_BYTES)"));
    assert!(events.contains("const DMA_PAGES: usize = 2;"));
    assert!(xhci.contains(
        "enum DmaPage {\n    Dcbaa,\n    CommandRing,\n    InputContext,\n    ScratchpadArray,\n}"
    ));
    assert!(xhci.contains("(set.base + which as u64 * scratch::PAGE_BYTES)"));
    assert!(xhci.contains("(set.base + (FIXED + index) as u64 * scratch::PAGE_BYTES)"));
    assert!(driver.contains("letinitial=ifportable{INSTALLER_CONTROLLERS}else{1};"));
    assert!(driver.contains("ifid.index()<initial{returnSome(core::ptr::addr_of_mut!(INITIAL_DMA_SET).cast::<[Page;SET_PAGES]>().wrapping_add(id.index())asu64,);"));
    assert!(
        xhci.contains(".allocate_contiguous_below(SET_PAGES, FrameOwner::Kernel, IDENTITY_LIMIT)")
    );
    let mut statics: Vec<&str> = [xhci, events]
        .iter()
        .flat_map(|source| source.lines())
        .filter_map(|line| {
            let (name, ty) = line.strip_prefix("static mut ")?.split_once(": ")?;
            (ty.starts_with("[[Page;")
                || ty.starts_with("[Page;")
                || ty.starts_with("[[SlotPages;"))
            .then_some(name)
        })
        .collect();
    statics.sort_unstable();
    assert_eq!(statics, ["INITIAL_DMA_SET"]);
    let surface_fn = xhci.split_once("fn surface(").unwrap().1;
    assert!(surface_fn.contains("fixed.iter_mut().zip(pages(set))"));
    assert!(surface_fn.contains("*address = which.grant_address();"));
    assert!(surface_fn.contains("*slot = page(scratchpad(set, index));"));
    assert!(surface_fn.contains("xhci_grant::surface_for(&fixed, &pool, scratchpads, portable)"));
    // And prepare_scratchpads hands the controller pool pages 0..n.
    assert!(xhci.contains("let buffer = scratchpad(self.set(), index as usize);"));
}

/// Codex review r3, quarantine audit note A: a grant holding scratchpads
/// exposes the pool from the grant on, not from the first install. Does
/// not compile at 3a7a253c (no `exposes_scratchpads`).
#[test]
fn a_grant_with_scratchpads_exposes_the_pool_before_any_install() {
    assert!(!grant(&fixed(), &pool(0)).unwrap().exposes_scratchpads());
    for count in 1..=MAX_SCRATCHPADS {
        assert!(grant(&fixed(), &pool(count)).unwrap().exposes_scratchpads());
    }
}

#[test]
fn the_initial_grant_covers_four_slot_page_sets() {
    const EXPECTED_RW: [bool; 8] = [true, false, true, false, true, false, false, false];
    let addresses = fixed();
    let grant = grant(&addresses, &[]).unwrap();
    assert_eq!(grant.pages().len(), 37);
    for slot in 0..4 {
        for (at, writable) in EXPECTED_RW.into_iter().enumerate() {
            let address = addresses[6 + slot * 8 + at];
            let permission = if writable {
                Perm::READ_WRITE
            } else {
                Perm::READ
            };
            assert!(
                grant.pages().contains(&(address, permission)),
                "slot {} page {at}",
                slot + 1
            );
        }
    }
}

#[test]
fn every_iso_packet_stays_inside_its_statically_mapped_slot_payload() {
    use crate::xhci_iso::{DEPTH, PACKET_BYTES, payload};
    let addresses = fixed();
    let mapped = grant(&addresses, &[]).unwrap();
    for slot in 0..4 {
        for packet in 0..DEPTH {
            let (buffer, offset) = payload(packet);
            assert_eq!(buffer, packet / 16);
            assert_eq!(offset, packet % 16 * 192);
            assert!(offset + PACKET_BYTES <= PAGE as usize);
            let address = addresses[6 + slot * 8 + 4 + buffer];
            let permission = if buffer == 0 {
                Perm::READ_WRITE
            } else {
                Perm::READ
            };
            assert!(mapped.pages().contains(&(address, permission)));
        }
    }
    let transport = include_str!("../xhci_iso_out.rs");
    let keyboard = include_str!("../xhci_keyboard.rs");
    let driver = include_str!("../xhci.rs");
    assert!(transport.contains("pages.payload(position.index)"));
    assert_eq!(driver.matches("contain::expose(Driver::Xhci").count(), 1);
    assert!(!transport.contains("contain::expose") && !keyboard.contains("contain::expose"));
}

#[test]
fn packed_grants_cover_each_context_and_no_pcm_payloads() {
    let pages = fixed();
    for width in [32, 64] {
        assert_eq!(packed_slots(width), if width == 32 { 8 } else { 4 });
        for n in 0..=MAX_SCRATCHPADS {
            let g = surface_for(&pages, &pool(n), n, true).unwrap();
            let mut expected = Vec::new();
            for (at, addr) in pages.iter().enumerate() {
                if (at < CONTROLLER_PAGES + 5 || at == CONTROLLER_PAGES + SLOT_PAGES)
                    && (at != SCRATCHPAD_ARRAY || n > 0)
                {
                    expected.push((*addr, role(at).1));
                }
            }
            expected.extend(pool(n).into_iter().map(|p| (p, Perm::READ_WRITE)));
            assert_eq!(g.pages(), expected);
            let mut ranges = Vec::new();
            for slot in 1..=packed_slots(width) {
                let (id, offset, size) = packed_context(slot, width);
                let base = pages[CONTROLLER_PAGES + usize::from(id - 1) * SLOT_PAGES];
                assert!(g.pages().contains(&(base, Perm::READ_WRITE)));
                assert_eq!(size, 32 * width);
                assert!(offset + size <= PAGE);
                let start = base + offset;
                assert!(
                    ranges
                        .iter()
                        .all(|&(lo, hi)| start >= hi || start + size <= lo)
                );
                ranges.push((start, start + size));
            }
        }
    }
}

#[test]
fn all_requesters_have_disjoint_target_records() {
    let mut targets = std::vec![amdvi::NIC, amdvi::AUDIO];
    targets.extend((0..amdvi::USB_BANKS).map(amdvi::usb_target));
    targets.extend((0..amdvi::STORAGE_BANKS).map(amdvi::storage_target));
    targets.extend((0..amdvi::STORAGE_BANKS).map(amdvi::flash_target));
    targets.sort_unstable();
    assert_eq!(targets, (0..amdvi::OPERATOR_TARGETS).collect::<Vec<_>>());
}
