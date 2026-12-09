use crate::layout::{KERNEL_STACK_PAGES, USER_REGION_BASE, USER_REGION_END};
use crate::regions::{
    ChargeScope, Kind, MAX_PLACEMENT_TRIALS, MAX_REGIONS, Permissions, Region, RegionPlan,
};

fn region(start: u64, pages: u64, permissions: Permissions) -> Region {
    Region::new(start, start + pages * 4096, start, permissions, Kind::Image).unwrap()
}

#[test]
fn shared_leaf_and_sparse_holes_have_exact_frame_charges() {
    let mut plan = RegionPlan::EMPTY;
    plan.insert(region(USER_REGION_BASE, 1, Permissions::READ_EXECUTE))
        .unwrap();
    plan.insert(region(USER_REGION_BASE + 8192, 1, Permissions::READ_WRITE))
        .unwrap();
    let charge = plan.charge(ChargeScope::Initial).unwrap();
    assert_eq!(charge.data_pages, 2);
    assert_eq!(charge.leaf_tables, 1);
    assert_eq!(charge.upper_tables, 3);
    assert_eq!(charge.kernel_stack_frames, KERNEL_STACK_PAGES);
    assert_eq!(charge.total(), Some(2 + 1 + 3 + KERNEL_STACK_PAGES));
    assert!(plan.allows(USER_REGION_BASE, false, true));
    assert!(!plan.allows(USER_REGION_BASE, true, false));
    assert!(!plan.allows(USER_REGION_BASE + 4096, false, false));
    assert!(plan.allows(USER_REGION_BASE + 8192, true, false));
    assert!(!plan.allows(USER_REGION_BASE + 8192, false, true));
}

#[test]
fn descriptor_exhaustion_and_overlap_do_not_mutate_the_plan() {
    assert_eq!(MAX_REGIONS, 16);
    let mut plan = RegionPlan::EMPTY;
    for index in 0..MAX_REGIONS {
        plan.insert(region(
            USER_REGION_BASE + index as u64 * 8192,
            1,
            Permissions::READ_WRITE,
        ))
        .unwrap();
    }
    let before = plan;
    assert!(
        plan.insert(region(
            USER_REGION_BASE + 1_048_576,
            1,
            Permissions::READ_WRITE
        ))
        .is_err()
    );
    assert_eq!(plan, before);
    let mut small = RegionPlan::EMPTY;
    small
        .insert(region(USER_REGION_BASE, 2, Permissions::READ_WRITE))
        .unwrap();
    let before = small;
    assert!(
        small
            .insert(region(USER_REGION_BASE + 4096, 2, Permissions::READ))
            .is_err()
    );
    assert_eq!(small, before);
}

#[test]
fn declaration_validation_and_no_writable_executable_permission() {
    for (start, end, initial) in [
        (USER_REGION_BASE, USER_REGION_BASE, USER_REGION_BASE),
        (
            USER_REGION_BASE + 1,
            USER_REGION_BASE + 4096,
            USER_REGION_BASE + 1,
        ),
        (
            USER_REGION_BASE - 4096,
            USER_REGION_BASE,
            USER_REGION_BASE - 4096,
        ),
        (
            USER_REGION_END - 4096,
            USER_REGION_END + 4096,
            USER_REGION_END - 4096,
        ),
        (
            USER_REGION_BASE,
            USER_REGION_BASE + 4096,
            USER_REGION_BASE + 8192,
        ),
    ] {
        assert!(
            Region::new(
                start,
                end,
                initial,
                Permissions::READ_WRITE,
                Kind::Anonymous
            )
            .is_err()
        );
    }
    assert!(Permissions::from_elf(7).is_err());
    assert!(Permissions::from_elf(8).is_err());
    let p = Permissions::from_elf(1).unwrap();
    assert!(p.readable()); // x86 present user pages are readable, not execute-only.
    assert!(p.executable());
    assert!(!p.writable());
}

#[test]
fn initial_and_declared_commitments_are_different_and_guards_are_unbacked() {
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            USER_REGION_BASE,
            USER_REGION_BASE + 4096,
            USER_REGION_BASE + 4096,
            Permissions::NONE,
            Kind::Guard,
        )
        .unwrap(),
    )
    .unwrap();
    plan.insert(
        Region::new(
            USER_REGION_BASE + 4096,
            USER_REGION_BASE + 5 * 4096,
            USER_REGION_BASE + 3 * 4096,
            Permissions::READ_WRITE,
            Kind::Stack,
        )
        .unwrap(),
    )
    .unwrap();
    let initial = plan.charge(ChargeScope::Initial).unwrap();
    let declared = plan.charge(ChargeScope::Declared).unwrap();
    assert_eq!(initial.data_pages, 2);
    assert_eq!(declared.data_pages, 4);
    assert_eq!((initial.leaf_tables, declared.leaf_tables), (1, 1));
    assert!(!plan.allows(USER_REGION_BASE, false, false));
}

#[test]
fn exhaustive_small_disjoint_region_sets_match_an_independent_page_union() {
    use std::collections::BTreeSet;
    for mask in 1u32..64 {
        let mut plan = RegionPlan::EMPTY;
        let mut pages = BTreeSet::new();
        let mut leaves = BTreeSet::new();
        for index in 0..6 {
            if mask & (1 << index) == 0 {
                continue;
            }
            let address = USER_REGION_BASE + index * (1 << 20);
            plan.insert(region(address, 1, Permissions::READ_WRITE))
                .unwrap();
            pages.insert(address / 4096);
            leaves.insert(address / (2 << 20));
        }
        let charge = plan.charge(ChargeScope::Initial).unwrap();
        assert_eq!(
            (charge.data_pages, charge.leaf_tables),
            (pages.len(), leaves.len())
        );
    }
}

#[test]
fn live_split_preflights_final_16_17_counts_without_partial_metadata() {
    let mut plan = RegionPlan::EMPTY;
    plan.insert(region(USER_REGION_BASE, 4, Permissions::READ_WRITE))
        .unwrap();
    for index in 1..15 {
        plan.insert(region(
            USER_REGION_BASE + index * (1 << 20),
            2,
            Permissions::READ_WRITE,
        ))
        .unwrap();
    }
    assert_eq!(plan.regions().len(), 15);
    plan.replace(
        USER_REGION_BASE,
        &[
            region(USER_REGION_BASE, 1, Permissions::READ_WRITE),
            region(USER_REGION_BASE + 3 * 4096, 1, Permissions::READ_WRITE),
        ],
    )
    .unwrap();
    assert_eq!(plan.regions().len(), 16);
    assert!(!plan.allows(USER_REGION_BASE + 4096, false, false));
    let before = plan;
    let old = USER_REGION_BASE + (1 << 20);
    assert!(
        plan.replace(
            old,
            &[
                region(old, 1, Permissions::READ_WRITE),
                region(old + 4096, 1, Permissions::READ_WRITE),
            ]
        )
        .is_err()
    );
    assert_eq!(plan, before);
}

#[test]
fn ordinary_regions_refuse_the_mandatory_stack_guard() {
    let guard = crate::layout::USER_STACK_BASE - 4096;
    assert!(
        Region::new(
            guard,
            guard + 4096,
            guard,
            Permissions::READ_WRITE,
            Kind::Anonymous
        )
        .is_err()
    );
    let explicit = Region::new(
        guard,
        guard + 4096,
        guard + 4096,
        Permissions::NONE,
        Kind::Guard,
    )
    .unwrap();
    let mut plan = RegionPlan::EMPTY;
    plan.insert(explicit).unwrap();
    assert_eq!(plan.regions().len(), 1);
    assert!(!plan.allows(guard, false, false));
}

#[test]
fn split_cannot_widen_permissions_purpose_or_initial_backing() {
    let mut plan = RegionPlan::EMPTY;
    plan.insert(region(USER_REGION_BASE, 2, Permissions::READ_EXECUTE))
        .unwrap();
    let before = plan;
    assert!(
        plan.replace(
            USER_REGION_BASE,
            &[region(USER_REGION_BASE, 1, Permissions::READ_WRITE)]
        )
        .is_err()
    );
    assert_eq!(plan, before);
    let demand = Region::new(
        USER_REGION_BASE,
        USER_REGION_BASE + 4096,
        USER_REGION_BASE + 4096,
        Permissions::READ,
        Kind::Anonymous,
    )
    .unwrap();
    assert!(plan.replace(USER_REGION_BASE, &[demand]).is_err());
    assert_eq!(plan, before);
}

#[test]
fn native_plan_permits_only_authorized_anonymous_rx_transitions() {
    use crate::layout::{USER_HEAP_BASE, USER_HEAP_END, USER_IMAGE_MIN, USER_STACK_BASE};
    use crate::process::{Identity, Process, ProcessState};

    let mut image = crate::elf::Image {
        entry: USER_IMAGE_MIN,
        segments: [crate::elf::LoadSegment::EMPTY; crate::elf::MAX_LOAD_SEGMENTS],
        segment_count: 1,
    };
    image.segments[0].virtual_address = USER_IMAGE_MIN;
    image.segments[0].memory_size = 4096;
    image.segments[0].flags = crate::elf::PF_READ | crate::elf::PF_WRITE;
    let plan = RegionPlan::native(&image, USER_HEAP_END).unwrap();
    let mut process = Process::EMPTY;
    process.pid = 42;
    process.incarnation = 7;
    process.state = ProcessState::Created;
    let identity = Identity {
        pid: 42,
        incarnation: 7,
    };
    assert!(process.bind_regions(identity, plan));

    assert!(process.region_allows(identity, USER_HEAP_BASE, true, false));
    assert!(!process.region_allows(identity, USER_HEAP_BASE, false, true));
    process.execute_memory = true;
    assert!(process.region_allows(identity, USER_HEAP_BASE, false, true));
    assert!(process.region_allows(identity, USER_HEAP_BASE, true, false));
    assert!(!process.region_allows(identity, USER_HEAP_BASE, true, true));
    assert!(!process.region_allows(identity, USER_IMAGE_MIN, false, true));
    assert!(!process.region_allows(identity, USER_STACK_BASE, false, true));
}

#[test]
fn process_region_binding_rejects_stale_incarnations_and_terminal_mutation() {
    use crate::process::{Identity, Process, ProcessState};
    let mut process = Process::EMPTY;
    process.pid = 42;
    process.incarnation = 7;
    process.state = ProcessState::Created;
    let identity = Identity {
        pid: 42,
        incarnation: 7,
    };
    let stale = Identity {
        pid: 42,
        incarnation: 6,
    };
    let mut plan = RegionPlan::EMPTY;
    plan.insert(region(USER_REGION_BASE, 2, Permissions::READ_WRITE))
        .unwrap();
    let before = process;
    assert!(!process.bind_regions(stale, plan));
    assert_eq!(process, before);
    assert!(process.bind_regions(identity, plan));
    assert!(process.region_allows(identity, USER_REGION_BASE, true, false));
    assert!(!process.region_allows(stale, USER_REGION_BASE, true, false));
    let before = process;
    assert!(!process.bind_regions(identity, RegionPlan::EMPTY));
    assert_eq!(process, before);
    process.state = ProcessState::Killed;
    assert!(!process.region_allows(identity, USER_REGION_BASE, true, false));
    let before = process;
    assert!(!process.bind_regions(identity, plan));
    assert_eq!(process, before);
    // A reused PID cannot inherit the old incarnation's region binding.
    process.state = ProcessState::Created;
    process.incarnation = 8;
    assert!(!process.region_allows(
        Identity {
            pid: 42,
            incarnation: 8
        },
        USER_REGION_BASE,
        true,
        false
    ));
}

#[test]
fn construction_identity_requires_both_incarnations_and_created_open_child() {
    use crate::process::{Identity, ProcessState, ProcessTable};
    use crate::staged_spawn::ConstructionIdentity;
    let mut table = ProcessTable::new();
    let parent = table.claim(0, 0).unwrap();
    table.entries[parent].state = ProcessState::Running;
    let parent_id = table.entries[parent].identity();
    let child = table.claim(parent_id.pid, 0).unwrap();
    let child_id = table.entries[child].identity();
    let stamp = ConstructionIdentity {
        constructor: parent_id,
        child: child_id,
    };
    assert!(stamp.valid(&table, parent));
    table.entries[parent].incarnation += 1;
    assert!(!stamp.valid(&table, parent));
    table.entries[parent].incarnation = parent_id.incarnation;
    table.entries[child].incarnation += 1;
    assert!(!stamp.valid(&table, parent));
    table.entries[child].incarnation = child_id.incarnation;
    for state in [
        ProcessState::Runnable,
        ProcessState::Running,
        ProcessState::Terminating,
        ProcessState::Killed,
    ] {
        table.entries[child].state = state;
        assert!(!stamp.valid(&table, parent));
    }
    table.entries[child].state = ProcessState::Created;
    table.entries[child].parent = 999;
    assert!(!stamp.valid(&table, parent));
    table.entries[child].parent = parent_id.pid;
    let wrong = ConstructionIdentity {
        constructor: Identity {
            pid: parent_id.pid,
            incarnation: parent_id.incarnation + 1,
        },
        child: child_id,
    };
    assert!(!wrong.valid(&table, parent));
}

#[test]
fn stale_stage_take_preserves_the_current_construction() {
    use crate::staged_spawn::{Slot, Stage};
    let mut slot = Slot::new();
    slot.put(Stage::new(9, 1, 42u64).unwrap());
    for token in [0, 8, 10, u64::MAX] {
        assert!(slot.take(token).is_err());
        assert_eq!(slot.get(9).unwrap().resource, 42);
    }
    assert_eq!(slot.take(9).unwrap().resource, 42);
    assert!(slot.take(9).is_err());
}

#[test]
fn each_x86_departure_obstacle_refuses_reclamation_independently() {
    use crate::departure::X86Departure;
    let ready = X86Departure {
        stack_base: 0x1000,
        stack_top: 0x9000,
        rsp: 0x20000,
        on_cpu_stack: true,
        tss_rsp0: 0x30000,
        cpu_entry_top: 0x30000,
        process_root: 0x40000,
        cr3: 0x50000,
        boot_root: 0x50000,
        cr4: 0,
    };
    assert!(ready.check().is_ok());
    for blocked in [
        X86Departure {
            rsp: 0x1000,
            ..ready
        },
        X86Departure {
            rsp: 0x8fff,
            ..ready
        },
        X86Departure {
            on_cpu_stack: false,
            ..ready
        },
        X86Departure {
            tss_rsp0: 0x9000,
            ..ready
        },
        X86Departure {
            tss_rsp0: 0x30008,
            ..ready
        },
        X86Departure {
            cr3: 0x40000,
            ..ready
        },
        X86Departure {
            cr3: 0x60000,
            ..ready
        },
        X86Departure {
            cr4: 1 << 17,
            ..ready
        },
        X86Departure {
            stack_base: 0,
            ..ready
        },
        X86Departure {
            stack_top: 0x1000,
            ..ready
        },
    ] {
        assert!(blocked.check().is_err(), "{blocked:?}");
    }
    // RSP at the top is outside the abandoned stack; TSS at the top still
    // points into that stack and must continue to refuse.
    assert!(
        X86Departure {
            rsp: ready.stack_top,
            ..ready
        }
        .check()
        .is_ok()
    );
}

#[test]
fn back_requires_never_backed_rw_contiguous_pages() {
    let start = USER_REGION_BASE + 0x400000;
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            start,
            start + 65536,
            start + 65536,
            Permissions::READ_WRITE,
            Kind::Heap,
        )
        .unwrap(),
    )
    .unwrap();
    plan.back(0, start, start + 8192).unwrap();
    assert_eq!(plan.regions()[0].ever_backed(), (start, start + 8192));
    assert!(plan.back(0, start, start + 4096).is_err());
    assert!(plan.back(0, start + 4096, start + 8192).is_err());
    plan.back(0, start + 8192, start + 12288).unwrap();
    assert_eq!(plan.regions()[0].ever_backed(), (start, start + 12288));
    for (a, b) in [
        (start + 1, start + 4096),
        (start, start + 1),
        (start, u64::MAX),
        (start + 65536, start + 69632),
    ] {
        assert!(plan.back(0, a, b).is_err());
    }
}

#[test]
fn back_preserves_never_backed_holes_between_extents() {
    let start = USER_REGION_BASE + 0x400000;
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            start,
            start + 12288,
            start + 12288,
            Permissions::READ_WRITE,
            Kind::Anonymous,
        )
        .unwrap(),
    )
    .unwrap();
    plan.back(0, start, start + 4096).unwrap();
    plan.back(0, start + 8192, start + 12288).unwrap();
    plan.back(0, start + 4096, start + 8192).unwrap();
    assert!(plan.back(0, start, start + 4096).is_err());
    assert!(plan.back(0, start + 4096, start + 8192).is_err());
    assert!(plan.back(0, start + 8192, start + 12288).is_err());
}

#[test]
fn back_allows_only_the_never_backed_prefix_of_a_partial_region() {
    let start = USER_REGION_BASE + 0x400000;
    let mut plan = RegionPlan::EMPTY;
    plan.insert(
        Region::new(
            start,
            start + 12288,
            start + 4096,
            Permissions::READ_WRITE,
            Kind::Anonymous,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(plan.back(0, start + 4096, start + 8192).is_err());
    plan.back(0, start, start + 4096).unwrap();
    assert!(plan.back(0, start, start + 4096).is_err());
}

#[test]
fn back_rejects_initial_backing_images_guards_and_non_rw_regions() {
    let start = USER_REGION_BASE + 0x400000;
    for (kind, permissions, initial) in [
        (Kind::Anonymous, Permissions::READ_WRITE, start),
        (Kind::Image, Permissions::READ_WRITE, start),
        (Kind::Anonymous, Permissions::READ, start + 65536),
        (Kind::Anonymous, Permissions::READ_EXECUTE, start + 65536),
        (Kind::Guard, Permissions::NONE, start + 65536),
    ] {
        let mut plan = RegionPlan::EMPTY;
        plan.insert(Region::new(start, start + 65536, initial, permissions, kind).unwrap())
            .unwrap();
        assert!(plan.back(0, start, start + 4096).is_err());
    }
}

/// The search `place` replaced: one candidate per page of the region.
fn page_by_page(plan: &RegionPlan, index: usize, pages: u64) -> Option<u64> {
    let region = plan.regions()[index];
    let mut start = region.start();
    while start < region.end() {
        let mut trial = *plan;
        if trial.back(index, start, start + pages * 4096).is_ok() {
            return Some(start);
        }
        start += 4096;
    }
    None
}

#[test]
fn back_placement_matches_the_page_by_page_search_within_the_trial_bound() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let start = USER_REGION_BASE + 0x400000;
    for _ in 0..400 {
        let pages = 24 + next() % 40;
        let end = start + pages * 4096;
        let initial = end - (next() % 3) * 4096;
        let mut plan = RegionPlan::EMPTY;
        // A second region's extents must never influence the first's search.
        plan.insert(
            Region::new(
                start,
                end,
                initial,
                Permissions::READ_WRITE,
                Kind::Anonymous,
            )
            .unwrap(),
        )
        .unwrap();
        plan.insert(
            Region::new(
                end + 4096,
                end + 5 * 4096,
                end + 3 * 4096,
                Permissions::READ_WRITE,
                Kind::Heap,
            )
            .unwrap(),
        )
        .unwrap();
        for _ in 0..48 {
            let run = 1 + next() % 5;
            let mut trials = 0;
            let placed = plan.place_counting(0, run, &mut trials);
            assert_eq!(placed, page_by_page(&plan, 0, run));
            assert!(trials <= MAX_PLACEMENT_TRIALS);
            if next() % 3 == 0 {
                let address = start + (next() % pages) * 4096;
                let _ = plan.back(0, address, address + run * 4096);
            } else if let Some(address) = placed {
                plan.back(0, address, address + run * 4096).unwrap();
            }
        }
    }
}

#[test]
fn back_placement_cost_does_not_grow_with_the_region_or_the_request() {
    // The largest Anonymous region a declaration can name: 229,376 pages.
    let start = crate::layout::USER_STACK_BASE;
    let end = USER_REGION_END;
    let region_pages = (end - start) / 4096;
    assert_eq!(region_pages, 229_376);
    let mut plan = RegionPlan::EMPTY;
    plan.insert(Region::new(start, end, end, Permissions::READ_WRITE, Kind::Anonymous).unwrap())
        .unwrap();
    // A full history of single pages, two pages apart, in the middle.
    let middle = start + (end - start) / 2;
    for extent in 0..MAX_REGIONS as u64 {
        let page = middle + extent * 2 * 4096;
        plan.back(0, page, page + 4096).unwrap();
    }
    for (pages, expected) in [
        (1, Some(middle - 4096)),
        (512, Some(middle - 512 * 4096)),
        (65_536, Some(middle - 65_536 * 4096)),
        (114_688, Some(start)),
        // One page more than the space on either side of the history.
        (114_689, None),
        // Exactly the space above it also fits below, and the lowest wins.
        (114_657, Some(start + 31 * 4096)),
        (region_pages, None),
        (region_pages + 1, None),
        (0, None),
        (u64::MAX / 4096, None),
        (u64::MAX, None),
    ] {
        let mut trials = 0;
        assert_eq!(
            plan.place_counting(0, pages, &mut trials),
            expected,
            "pages={pages}"
        );
        assert!(
            trials <= MAX_PLACEMENT_TRIALS,
            "pages={pages} trials={trials}"
        );
    }
    assert_eq!(plan.place(1, 1), None);
}
