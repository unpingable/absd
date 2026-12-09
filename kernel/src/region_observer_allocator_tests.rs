use crate::memory::{FrameAllocator, FrameOwner, PAGE_SIZE};
use crate::process::Identity;
use std::boxed::Box;

fn allocator() -> Box<FrameAllocator> {
    let mut f = Box::new(FrameAllocator::new());
    assert_eq!(f.add_usable(PAGE_SIZE, 32 * PAGE_SIZE), 31);
    f
}

#[test]
fn admission_alone_witnesses_independent_held_peak_and_presence() {
    let id = Identity {
        pid: 7,
        incarnation: 19,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    assert!(
        f.observe_snapshot(id)
            .unwrap()
            .current
            .reservation
            .is_none()
    );
    f.admit(7, 4).unwrap();
    let admitted = f.observe_snapshot(id).unwrap();
    assert_eq!(admitted.peaks.held.value, 4);
    assert_eq!(admitted.peaks.held.at.event, 1);
    assert_eq!(admitted.peaks.total.value, 0);
    assert_eq!(admitted.peaks.held.at.reservation.unwrap().total, 4);
    let frame = f.allocate_contiguous(4, FrameOwner::UserPage(7)).unwrap();
    let used = f.observe_snapshot(id).unwrap();
    assert_eq!(used.current.reservation.unwrap().used, 4);
    assert_eq!(used.current.held(), 0);
    assert_eq!(used.peaks.held, admitted.peaks.held);
    f.observe_check(id).unwrap();
    for n in 0..4 {
        f.free(
            crate::memory::Frame(frame.0 + n * PAGE_SIZE),
            FrameOwner::UserPage(7),
        )
        .unwrap();
    }
    f.retire_reservation(7).unwrap();
    let closed = f.observe_close(id).unwrap();
    assert!(closed.current.reservation.is_none());
    assert_eq!(closed.current.owned(), 0);
    assert_eq!(closed.peaks.held.value, 4);
}

#[test]
fn role_peaks_are_not_summed_and_transient_rollback_is_observed() {
    let id = Identity {
        pid: 7,
        incarnation: 20,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    let user = f.allocate_contiguous(4, FrameOwner::UserPage(7)).unwrap();
    for n in 0..4 {
        f.free(
            crate::memory::Frame(user.0 + n * PAGE_SIZE),
            FrameOwner::UserPage(7),
        )
        .unwrap();
    }
    let table = f.allocate_contiguous(3, FrameOwner::PageTable(7)).unwrap();
    for n in 0..3 {
        f.free(
            crate::memory::Frame(table.0 + n * PAGE_SIZE),
            FrameOwner::PageTable(7),
        )
        .unwrap();
    }
    f.observe_check(id).unwrap();
    let s = f.observe_close(id).unwrap();
    assert_eq!(s.peaks.user.value, 4);
    assert_eq!(s.peaks.tables.value, 3);
    assert_eq!(s.peaks.total.value, 4);
    assert_eq!(s.peaks.total.at.owned(), 4);
    assert_eq!(s.current.owned(), 0);
}

#[test]
fn failed_mutations_leave_exact_observer_state_unchanged() {
    let id = Identity {
        pid: 7,
        incarnation: 21,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    let frame = f.allocate(FrameOwner::UserPage(7)).unwrap();
    let before = f.observe_snapshot(id).unwrap();
    assert!(f.allocate_contiguous(32, FrameOwner::UserPage(7)).is_none());
    assert!(f.free(frame, FrameOwner::UserPage(8)).is_err());
    assert!(f.admit(7, 32).is_err());
    assert_eq!(f.observe_snapshot(id).unwrap(), before);
    f.observe_check(id).unwrap();
}

#[test]
fn unclosed_reuse_and_wrong_incarnation_refuse_without_resetting_owner() {
    let old = Identity {
        pid: 7,
        incarnation: 22,
    };
    let new = Identity {
        pid: 7,
        incarnation: 23,
    };
    let mut f = allocator();
    f.observe_claim(0, old).unwrap();
    let frame = f.allocate(FrameOwner::KernelStack(7)).unwrap();
    assert!(f.observe_claim(0, new).is_err());
    assert!(f.observe_snapshot(new).is_err());
    assert!(f.observe_close(old).is_err());
    assert_eq!(f.observe_snapshot(old).unwrap().current.stack, 1);
    f.free(frame, FrameOwner::KernelStack(7)).unwrap();
    f.observe_close(old).unwrap();
    f.observe_claim(0, new).unwrap();
    assert_eq!(f.observe_snapshot(new).unwrap().peaks.total.value, 0);
}

#[test]
fn separate_real_allocators_do_not_share_a_ledger() {
    let id = Identity {
        pid: 7,
        incarnation: 24,
    };
    let mut a = allocator();
    let mut b = allocator();
    a.observe_claim(0, id).unwrap();
    b.observe_claim(0, id).unwrap();
    a.allocate(FrameOwner::UserPage(7)).unwrap();
    b.admit(7, 3).unwrap();
    assert_eq!(a.observe_snapshot(id).unwrap().current.user, 1);
    assert!(
        a.observe_snapshot(id)
            .unwrap()
            .current
            .reservation
            .is_none()
    );
    assert_eq!(b.observe_snapshot(id).unwrap().current.user, 0);
    assert_eq!(b.observe_snapshot(id).unwrap().peaks.held.value, 3);
}

#[test]
fn fully_used_admission_preserves_present_zero_held_witness() {
    let id = Identity {
        pid: 7,
        incarnation: 25,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    let frame = f.allocate(FrameOwner::UserPage(7)).unwrap();
    f.admit(7, 1).unwrap();
    let s = f.observe_snapshot(id).unwrap();
    assert_eq!(s.peaks.held.value, 0);
    let witness = s.peaks.held.at.reservation.unwrap();
    assert_eq!((witness.total, witness.used), (1, 1));
    assert_eq!(s.peaks.held.at.event, 2);
    assert_eq!(s.peaks.total.at.reservation, None);
    f.free(frame, FrameOwner::UserPage(7)).unwrap();
    f.retire_reservation(7).unwrap();
    let closed = f.observe_close(id).unwrap();
    assert!(closed.current.reservation.is_none());
    assert_eq!(closed.peaks.held.value, 1);
}

#[test]
fn overlapping_owners_and_quota_refusals_are_independent() {
    let a = Identity {
        pid: 7,
        incarnation: 26,
    };
    let b = Identity {
        pid: 8,
        incarnation: 27,
    };
    let mut f = allocator();
    f.observe_claim(0, a).unwrap();
    f.observe_claim(1, b).unwrap();
    let frame = f.allocate(FrameOwner::UserPage(7)).unwrap();
    f.allocate_contiguous(3, FrameOwner::PageTable(8)).unwrap();
    f.set_quota(Some(4));
    let before = (
        f.observe_snapshot(a).unwrap(),
        f.observe_snapshot(b).unwrap(),
    );
    assert!(f.allocate(FrameOwner::UserPage(7)).is_none());
    assert!(f.free(frame, FrameOwner::UserPage(8)).is_err());
    assert_eq!(
        (
            f.observe_snapshot(a).unwrap(),
            f.observe_snapshot(b).unwrap()
        ),
        before
    );
    f.observe_check(a).unwrap();
    f.observe_check(b).unwrap();
    assert_eq!(before.0.peaks.total.value, 1);
    assert_eq!(before.1.peaks.total.value, 3);
}

#[test]
fn unregistered_successful_owner_invalidates_measurement_without_changing_policy() {
    let id = Identity {
        pid: 7,
        incarnation: 28,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    let frame = f.allocate(FrameOwner::UserPage(8)).unwrap();
    assert_eq!(
        f.state(frame),
        crate::memory::FrameState::Allocated(FrameOwner::UserPage(8))
    );
    assert_eq!(f.allocated_frames(), 1);
    assert_eq!(
        f.observe_fault(),
        Some(crate::region_observer::Error::UnknownOwner(8))
    );
    assert!(f.observe_snapshot(id).is_err());
}

#[test]
fn boot_global_operations_do_not_retag_live_owner_or_change_its_ledger() {
    let id = Identity {
        pid: 7,
        incarnation: 29,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    let frame = f.allocate(FrameOwner::UserPage(7)).unwrap();
    let before = f.observe_snapshot(id).unwrap();
    assert!(!f.reserve(frame.0, frame.0 + PAGE_SIZE));
    assert_eq!(f.unreserve(frame.0, frame.0 + PAGE_SIZE), 0);
    assert_eq!(f.add_usable(frame.0, frame.0 + PAGE_SIZE), 0);
    let replacement = Box::leak(vec![0u32; 65537].into_boxed_slice());
    assert!(!f.extend_tags(replacement));
    assert_eq!(f.observe_snapshot(id).unwrap(), before);
    assert_eq!(
        f.state(frame),
        crate::memory::FrameState::Allocated(FrameOwner::UserPage(7))
    );
    f.observe_check(id).unwrap();
}

#[test]
fn coherent_heap_and_leaf_maxima_do_not_borrow_each_others_checkpoint() {
    use crate::layout::USER_HEAP_BASE;
    use crate::region_observer::Coverage;
    let id = Identity {
        pid: 7,
        incarnation: 32,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    f.allocate_contiguous(4, FrameOwner::PageTable(7)).unwrap();
    let data = f.allocate_contiguous(4, FrameOwner::UserPage(7)).unwrap();
    let first = f
        .observe_checkpoint(
            id,
            Coverage {
                heap_pages: 4,
                leaves: 1,
                tables: 4,
                user_pages: 4,
                heap_low: USER_HEAP_BASE,
                heap_high: USER_HEAP_BASE + 4 * PAGE_SIZE,
            },
        )
        .unwrap();
    for n in 0..4 {
        f.free(
            crate::memory::Frame(data.0 + n * PAGE_SIZE),
            FrameOwner::UserPage(7),
        )
        .unwrap();
    }
    f.allocate(FrameOwner::PageTable(7)).unwrap();
    f.allocate(FrameOwner::UserPage(7)).unwrap();
    let second = f
        .observe_checkpoint(
            id,
            Coverage {
                heap_pages: 1,
                leaves: 2,
                tables: 5,
                user_pages: 1,
                heap_low: USER_HEAP_BASE,
                heap_high: USER_HEAP_BASE + PAGE_SIZE,
            },
        )
        .unwrap();
    let s = f.observe_snapshot(id).unwrap();
    assert_eq!(s.coverage.heap.value, 4);
    assert_eq!(s.coverage.heap.at, first);
    assert_eq!(s.coverage.leaves.value, 2);
    assert_eq!(s.coverage.leaves.at, second);
    assert_ne!(first.sequence, second.sequence);
    assert_eq!(s.coverage.heap.at.coverage.leaves, 1);
    assert_eq!(s.coverage.leaves.at.coverage.heap_pages, 1);
}

#[test]
fn impossible_or_unaligned_coherent_inputs_cannot_match_ownership_totals() {
    use crate::layout::USER_HEAP_BASE;
    use crate::region_observer::Coverage;
    for (user, leaves, low_offset) in [(4, 0, 0), (4, 1, 1), (513, 1, 0)] {
        let id = Identity {
            pid: 7,
            incarnation: 33,
        };
        let mut f = Box::new(FrameAllocator::new());
        f.add_usable(PAGE_SIZE, 1024 * PAGE_SIZE);
        f.observe_claim(0, id).unwrap();
        f.allocate_contiguous(4, FrameOwner::PageTable(7)).unwrap();
        f.allocate_contiguous(user as usize, FrameOwner::UserPage(7))
            .unwrap();
        let low = USER_HEAP_BASE + low_offset;
        assert!(
            f.observe_checkpoint(
                id,
                Coverage {
                    heap_pages: user,
                    leaves,
                    tables: 4,
                    user_pages: user,
                    heap_low: low,
                    heap_high: low + user * PAGE_SIZE
                }
            )
            .is_err()
        );
    }
}

#[test]
fn coherent_checkpoint_cannot_hide_unlinked_transient_tables() {
    let id = Identity {
        pid: 7,
        incarnation: 34,
    };
    let mut f = allocator();
    f.observe_claim(0, id).unwrap();
    f.allocate_contiguous(4, FrameOwner::PageTable(7)).unwrap();
    let coverage = crate::region_observer::Coverage {
        tables: 3,
        ..crate::region_observer::Coverage::EMPTY
    };
    assert!(f.observe_checkpoint(id, coverage).is_err());
    assert!(f.observe_snapshot(id).is_err());
}
