//! The shared frame role (memory objects): the existing per-PID accounting
//! covers it with no second counter, and the wrong-owner check still holds.
extern crate std;
use super::*;
use std::boxed::Box;
use std::vec::Vec;

fn pool(pages: usize) -> Box<FrameAllocator> {
    let mut f = Box::new(FrameAllocator::new());
    f.add_usable(PAGE_SIZE, (pages as u64 + 1) * PAGE_SIZE);
    f
}

#[test]
fn shared_tag_round_trips_and_no_other_state_decodes_as_shared() {
    for pid in [0, 1, 7, MAX_OWNER_ID] {
        let tag = FrameOwner::SharedPage(pid).encode().unwrap();
        assert_eq!(tag >> TAG_SHIFT, STATE_SHARED_PAGE);
        assert_eq!(FrameOwner::decode(tag), Some(FrameOwner::SharedPage(pid)));
        assert_eq!(FrameOwner::SharedPage(pid).pid(), Some(pid));
    }
    assert_eq!(FrameOwner::SharedPage(MAX_OWNER_ID + 1).encode(), None);
    for state in 0..16u32 {
        let decoded = FrameOwner::decode((state << TAG_SHIFT) | 9);
        assert_eq!(
            matches!(decoded, Some(FrameOwner::SharedPage(9))),
            state == STATE_SHARED_PAGE,
            "state {state}"
        );
    }
}

#[test]
fn shared_frames_are_counted_for_their_custodian_exactly_once() {
    let mut f = pool(16);
    let private = f.allocate(FrameOwner::UserPage(3)).unwrap();
    let shared: Vec<Frame> = (0..4)
        .map(|_| f.allocate(FrameOwner::SharedPage(3)).unwrap())
        .collect();
    let other = f.allocate(FrameOwner::SharedPage(4)).unwrap();
    assert_eq!(f.frames_owned_by(3), 5);
    assert_eq!(f.frames_owned_by(4), 1);
    assert_eq!(f.shared_frames(), 5);
    assert_eq!(f.check_reclaimed(3), 5);
    // The wrong-owner defence: a shared frame is not the PID's user page,
    // not another custodian's, and not a page table.
    for wrong in [
        FrameOwner::UserPage(3),
        FrameOwner::PageTable(3),
        FrameOwner::KernelStack(3),
        FrameOwner::SharedPage(4),
        FrameOwner::Kernel,
    ] {
        assert_eq!(
            f.free(shared[0], wrong),
            Err(FrameError::WrongOwner(FrameOwner::SharedPage(3))),
            "{wrong:?}"
        );
    }
    assert_eq!(
        f.free(private, FrameOwner::SharedPage(3)),
        Err(FrameError::WrongOwner(FrameOwner::UserPage(3)))
    );
    assert_eq!(f.frames_owned_by(3), 5);
    for frame in shared {
        f.free(frame, FrameOwner::SharedPage(3)).unwrap();
    }
    f.free(private, FrameOwner::UserPage(3)).unwrap();
    assert_eq!(f.check_reclaimed(3), 0);
    assert_eq!(f.check_reclaimed(4), 1);
    f.free(other, FrameOwner::SharedPage(4)).unwrap();
    assert_eq!((f.shared_frames(), f.allocated_frames()), (0, 0));
}

#[test]
fn recharge_refuses_before_changing_any_tag() {
    let mut f = pool(16);
    let a: Vec<Frame> = (0..3)
        .map(|_| f.allocate(FrameOwner::SharedPage(1)).unwrap())
        .collect();
    let stray = f.allocate(FrameOwner::UserPage(1)).unwrap();
    let snapshot = |f: &FrameAllocator| (f.frames_owned_by(1), f.frames_owned_by(2));
    // One frame of the set is not shared-for-1: nothing moves.
    let mixed = [a[0], a[1], stray];
    assert_eq!(
        f.recharge_shared(3, 1, 2, |i| mixed[i]),
        Err(FrameError::WrongOwner(FrameOwner::UserPage(1)))
    );
    assert_eq!(snapshot(&f), (4, 0));
    // A frame named twice would be charged twice: refused and rolled back.
    let twice = [a[0], a[1], a[0]];
    assert!(f.recharge_shared(3, 1, 2, |i| twice[i]).is_err());
    assert_eq!(snapshot(&f), (4, 0));
    for frame in &a {
        assert_eq!(
            f.state(*frame),
            FrameState::Allocated(FrameOwner::SharedPage(1))
        );
    }
    assert!(f.recharge_shared(3, 1, 0, |i| a[i]).is_err());
    assert!(f.recharge_shared(3, 0, 2, |i| a[i]).is_err());
    assert_eq!(snapshot(&f), (4, 0));
    f.recharge_shared(3, 1, 2, |i| a[i]).unwrap();
    assert_eq!(snapshot(&f), (1, 3));
    assert_eq!(f.shared_frames(), 3);
    assert_eq!(f.allocated_frames(), 4);
}

#[cfg(feature = "frame-admission-core")]
#[test]
fn reservation_use_follows_shared_frames_and_recharge_moves_it_in_one_step() {
    let mut f = pool(32);
    f.admit(1, 8).unwrap();
    f.admit(2, 4).unwrap();
    let frames: Vec<Frame> = (0..4)
        .map(|_| f.allocate(FrameOwner::SharedPage(1)).unwrap())
        .collect();
    assert_eq!(f.reservation(1), Some((8, 4)));
    let idle = f.idle_reserved_frames();
    assert!(f.admission_accounting().consistent);
    // Custodian 2 has room for exactly four.
    let extra = f.allocate(FrameOwner::UserPage(2)).unwrap();
    assert!(!f.can_recharge_shared(1, 2, 4));
    assert!(f.recharge_shared(4, 1, 2, |i| frames[i]).is_err());
    assert_eq!(f.reservation(1), Some((8, 4)));
    assert_eq!(f.reservation(2), Some((4, 1)));
    f.free(extra, FrameOwner::UserPage(2)).unwrap();
    f.recharge_shared(4, 1, 2, |i| frames[i]).unwrap();
    assert_eq!(f.reservation(1), Some((8, 0)));
    assert_eq!(f.reservation(2), Some((4, 4)));
    assert_eq!(f.idle_reserved_frames(), idle);
    assert!(f.admission_accounting().consistent);
    // The old custodian can now retire; the new one cannot until freed.
    f.retire_reservation(1).unwrap();
    assert!(f.retire_reservation(2).is_err());
    // To an unreserved custodian from a reserved one: the reservation gets
    // its idle backing back, which must exist.
    f.recharge_shared(4, 2, 3, |i| frames[i]).unwrap();
    assert_eq!(f.reservation(2), Some((4, 0)));
    assert!(f.admission_accounting().consistent);
    for frame in frames {
        f.free(frame, FrameOwner::SharedPage(3)).unwrap();
    }
    assert_eq!(f.frames_owned_by(3), 0);
}

#[cfg(feature = "frame-admission-core")]
#[test]
fn shared_allocation_is_bounded_by_the_custodians_reservation() {
    let mut f = pool(32);
    f.admit(1, 3).unwrap();
    assert!(f.can_allocate_pages(FrameOwner::SharedPage(1), 3));
    assert!(!f.can_allocate_pages(FrameOwner::SharedPage(1), 4));
    f.admit(2, 6).unwrap();
    // A sibling's reservation is not spent by an unreserved creator.
    let free = f.free_frames();
    assert!(!f.can_allocate_pages(FrameOwner::SharedPage(9), free - 8));
    assert!(f.can_allocate_pages(FrameOwner::SharedPage(9), free - 9));
    assert_eq!(f.reservation(2), Some((6, 0)));
}
