//! Hostile concurrency and pressure counterexamples for headroom admission.
//!
//! Every allocator transition runs inside one kernel entry under the big
//! kernel lock (`vm::frames` asserts the owner), so an SMP interleaving is a
//! sequence of whole operations: admit, allocate, free, retire. These tests
//! enumerate such sequences against the real allocator. Expectations come
//! from an independent model built only from public observations (frame
//! counts, tag ownership scans, reservation records), never from the
//! constants or code paths under test.
//!
//! Only the designated bootstrap holder reaches `admit_self`; the other
//! admitter that competes for the same capacity is a reserved spawn
//! (`sched::spawn` -> `FrameAllocator::admit`), modelled here directly.
use super::*;
use crate::{
    memory::{AdmissionError, Frame, FrameAllocator, FrameOwner},
    syscall::*,
};
use std::vec::Vec;

const H: u64 = FRAME_ADMIT_HEADROOM;
const MAX: usize = MAX_FRAME_ADMISSION_FRAMES as usize;

fn allocator(frames: usize) -> FrameAllocator {
    let mut f = FrameAllocator::new();
    assert_eq!(f.add_usable(4096, (frames as u64 + 1) * 4096), frames);
    f
}

/// Owns `count` frames for `pid` across all three roles, one frame at a time.
fn own(f: &mut FrameAllocator, pid: u32, count: usize) -> Vec<(Frame, FrameOwner)> {
    (0..count)
        .map(|i| {
            let owner = match i % 4 {
                0 => FrameOwner::PageTable(pid),
                1 => FrameOwner::KernelStack(pid),
                _ => FrameOwner::UserPage(pid),
            };
            (f.allocate(owner).expect("fixture frame"), owner)
        })
        .collect()
}

/// Frames nobody has reserved and that a non-reserved owner may take now,
/// derived from public counts only.
fn unreserved_room(f: &FrameAllocator) -> usize {
    let available = f.free_frames().min(
        f.quota()
            .map_or(usize::MAX, |q| q.saturating_sub(f.allocated_frames())),
    );
    available
        .checked_sub(f.idle_reserved_frames())
        .expect("idle reservations exceed allocatable frames")
}

/// Global and per-record invariants that must hold between any two kernel
/// entries. `used` is cross-checked against an independent tag scan.
fn check(f: &FrameAllocator, pids: &[u32]) {
    let accounting = f.admission_accounting();
    assert!(accounting.consistent, "inconsistent accounting");
    let mut idle = 0;
    let mut records = 0;
    for &pid in pids {
        if let Some((total, used)) = f.reservation(pid) {
            records += 1;
            assert_eq!(used, f.frames_owned_by(pid), "pid {pid} charge drifted");
            assert!(used <= total, "pid {pid} exceeds its reservation");
            idle += total - used;
        }
    }
    assert_eq!(accounting.records, records);
    assert_eq!(f.idle_reserved_frames(), idle);
    assert!(f.idle_reserved_frames() <= f.free_frames());
    if let Some(q) = f.quota() {
        assert!(f.allocated_frames() + f.idle_reserved_frames() <= q);
    }
    let _ = unreserved_room(f);
}

fn release(f: &mut FrameAllocator, owned: &mut Vec<(Frame, FrameOwner)>) {
    for (frame, owner) in owned.drain(..) {
        f.free(frame, owner).unwrap();
    }
}

#[test]
fn two_admitters_racing_for_the_last_headroom_exactly_one_wins() {
    for headroom_first in [true, false] {
        let mut f = allocator(300);
        let mut init = own(&mut f, 1, 48);
        let mut child = own(&mut f, 2, 20);
        let room = unreserved_room(&f);
        assert_eq!(room, 300 - 68);
        let before = (f.free_frames(), f.allocated_frames());
        let (winner, loser) = if headroom_first {
            assert_eq!(
                admit_self(&mut f, 1, true, room as u64, H, 0),
                (48 + room) as i64
            );
            assert_eq!(f.admit(2, 20 + room), Err(AdmissionError::NoCapacity));
            (1, 2)
        } else {
            assert_eq!(f.admit(2, 20 + room), Ok(()));
            assert_eq!(admit_self(&mut f, 1, true, room as u64, H, 0), -12);
            (2, 1)
        };
        // The loser's refusal changed nothing; the winner holds the room.
        assert_eq!(f.reservation(loser), None);
        assert_eq!((f.free_frames(), f.allocated_frames()), before);
        assert_eq!(f.idle_reserved_frames(), room);
        assert_eq!(unreserved_room(&f), 0);
        check(&f, &[1, 2]);
        // Not one frame more for anyone without a reservation, the loser
        // included, nor for the kernel.
        assert_eq!(f.allocate(FrameOwner::UserPage(loser)), None);
        assert_eq!(f.allocate(FrameOwner::Kernel), None);
        assert_eq!(
            admit_self(&mut f, 1, true, 1, H, 0),
            if winner == 1 { -22 } else { -12 }
        );
        assert_eq!(f.admit(3, 1), Err(AdmissionError::NoCapacity));
        // The winner exits; only its retirement returns the room.
        let (winner_frames, loser_frames) = if winner == 1 {
            (&mut init, &mut child)
        } else {
            (&mut child, &mut init)
        };
        let loser_owned = loser_frames.len();
        release(&mut f, winner_frames);
        assert_eq!(unreserved_room(&f), 0, "dying reservation leaked early");
        check(&f, &[1, 2]);
        f.retire_reservation(winner).unwrap();
        assert_eq!(f.check_reclaimed(winner), 0);
        let room = unreserved_room(&f);
        if loser == 1 {
            assert_eq!(
                admit_self(&mut f, 1, true, room as u64, H, 0),
                (loser_owned + room) as i64
            );
        } else {
            assert_eq!(f.admit(2, loser_owned + room), Ok(()));
        }
        check(&f, &[1, 2]);
    }
}

#[test]
fn split_room_admits_both_and_the_third_frame_is_refused_everywhere() {
    let mut f = allocator(300);
    own(&mut f, 1, 48);
    own(&mut f, 2, 20);
    let room = unreserved_room(&f);
    let half = room / 2;
    assert_eq!(f.admit(2, 20 + (room - half)), Ok(()));
    // One more than what is left loses; exactly what is left wins.
    assert_eq!(admit_self(&mut f, 1, true, half as u64 + 1, H, 0), -12);
    assert_eq!(f.reservation(1), None);
    assert_eq!(
        admit_self(&mut f, 1, true, half as u64, H, 0),
        (48 + half) as i64
    );
    assert_eq!(unreserved_room(&f), 0);
    assert_eq!(f.admit(3, 1), Err(AdmissionError::NoCapacity));
    check(&f, &[1, 2, 3]);
}

#[test]
fn admission_during_reclamation_cannot_take_a_dying_reservation() {
    let mut f = allocator(400);
    own(&mut f, 1, 48);
    let mut dying = own(&mut f, 2, 30);
    assert_eq!(f.admit(2, 130), Ok(()));
    dying.extend(own(&mut f, 2, 60));
    assert_eq!(f.reservation(2), Some((130, 90)));
    let room = unreserved_room(&f);
    assert_eq!(room, 400 - 48 - 130);
    // Teardown returns frames one at a time, kernel stack first; between any
    // two returns another entry may try to admit. Returned frames belong to
    // the dying reservation until it is retired.
    dying.sort_by_key(|(_, owner)| !matches!(owner, FrameOwner::KernelStack(_)));
    let mut left = dying.len();
    for (frame, owner) in dying {
        f.free(frame, owner).unwrap();
        left -= 1;
        assert_eq!(unreserved_room(&f), room);
        assert_eq!(admit_self(&mut f, 1, true, room as u64 + 1, H, 0), -12);
        assert_eq!(f.reservation(1), None);
        if left != 0 {
            assert_eq!(f.retire_reservation(2), Err(AdmissionError::StillOwned));
            assert_eq!(f.reservation(2), Some((130, left)));
        }
        check(&f, &[1, 2]);
    }
    assert_eq!(f.reservation(2), Some((130, 0)));
    f.retire_reservation(2).unwrap();
    assert_eq!(f.check_reclaimed(2), 0);
    let room = unreserved_room(&f);
    assert_eq!(room, 400 - 48);
    assert_eq!(admit_self(&mut f, 1, true, room as u64 + 1, H, 0), -12);
    assert_eq!(admit_self(&mut f, 1, true, room as u64, H, 0), 400);
    // A reused pid 2 inherits nothing: no record, no backing.
    assert_eq!(f.reservation(2), None);
    assert_eq!(f.allocate(FrameOwner::UserPage(2)), None);
    check(&f, &[1, 2]);
}

#[test]
fn headroom_requests_at_and_over_every_limit() {
    let mut f = allocator(1000);
    own(&mut f, 1, 48);
    let snapshot = (
        f.free_frames(),
        f.allocated_frames(),
        f.idle_reserved_frames(),
    );
    // Shape refusals precede capacity: owned + headroom above the record
    // maximum, and values that only fit after truncation, are -22.
    for headroom in [
        (MAX - 47) as u64,
        MAX as u64,
        MAX as u64 + 1,
        1 << 32,
        (1 << 32) + 128,
        (1 << 63) + 128,
        u64::MAX,
    ] {
        assert_eq!(
            admit_self(&mut f, 1, true, headroom, H, 0),
            -22,
            "{headroom}"
        );
    }
    // Exactly at the record maximum the shape is legal; capacity refuses it.
    assert_eq!(admit_self(&mut f, 1, true, (MAX - 48) as u64, H, 0), -12);
    assert_eq!(
        (
            f.free_frames(),
            f.allocated_frames(),
            f.idle_reserved_frames()
        ),
        snapshot
    );
    assert_eq!(f.reservation(1), None);
    // Capacity boundary: one over refuses, exactly the room succeeds.
    let room = unreserved_room(&f);
    assert_eq!(room, 952);
    assert_eq!(admit_self(&mut f, 1, true, room as u64 + 1, H, 0), -12);
    assert_eq!(admit_self(&mut f, 1, true, room as u64, H, 0), 1000);
    assert_eq!(f.allocate(FrameOwner::Kernel), None);
    check(&f, &[1]);
}

#[test]
fn exit_after_admission_retires_cleanly_and_a_reused_pid_starts_over() {
    let mut f = allocator(512);
    let initial = f.free_frames();
    let mut owned = own(&mut f, 1, 48);
    assert_eq!(admit_self(&mut f, 1, true, 128, H, 0), 176);
    owned.extend(own(&mut f, 1, 100));
    // An exit before every frame is back cannot retire the promise.
    assert_eq!(f.retire_reservation(1), Err(AdmissionError::StillOwned));
    assert_eq!(f.reservation(1), Some((176, 148)));
    // Mixed-role return order: stacks, then user pages, then tables.
    owned.sort_by_key(|(_, owner)| match owner {
        FrameOwner::KernelStack(_) => 0,
        FrameOwner::UserPage(_) => 1,
        _ => 2,
    });
    release(&mut f, &mut owned);
    assert_eq!(f.reservation(1), Some((176, 0)));
    assert_eq!(f.idle_reserved_frames(), 176);
    f.retire_reservation(1).unwrap();
    assert_eq!(f.check_reclaimed(1), 0);
    assert!(f.admission_accounting().clean());
    assert_eq!((f.free_frames(), f.allocated_frames()), (initial, 0));
    // A refused admission leaves no record, so a later exit retires nothing.
    own(&mut f, 1, 4);
    assert_eq!(admit_self(&mut f, 1, true, 600, H, 0), -12);
    assert_eq!(f.reservation(1), None);
    assert_eq!(f.retire_reservation(1), Ok(()));
    // The same pid admitted again measures its new, smaller ownership.
    assert_eq!(admit_self(&mut f, 1, true, 5, H, 0), 9);
    assert_eq!(f.reservation(1), Some((9, 4)));
    check(&f, &[1]);
}

#[test]
fn pressure_meets_headroom_at_exact_boundaries() {
    for quota in [None, Some(400)] {
        let mut f = allocator(600);
        f.set_quota(quota);
        let mut init = own(&mut f, 1, 48);
        assert_eq!(admit_self(&mut f, 1, true, 128, H, 0), 176);
        // Pressure without a reservation takes exactly the unreserved room.
        let room = unreserved_room(&f);
        assert_eq!(room, quota.unwrap_or(600) - 176);
        let mut pressure = Vec::new();
        while let Some(frame) = f.allocate(FrameOwner::UserPage(2)) {
            pressure.push(frame);
        }
        assert_eq!(pressure.len(), room);
        assert_eq!(f.allocate(FrameOwner::Kernel), None);
        check(&f, &[1, 2]);
        // The reservation still backs exactly its headroom, then caps it.
        init.extend(own(&mut f, 1, 128));
        assert_eq!(f.allocate(FrameOwner::UserPage(1)), None);
        assert_eq!(f.idle_reserved_frames(), 0);
        check(&f, &[1, 2]);
        // A frame pressure returns is pressure's to retake, never the
        // capped reservation's.
        f.free(pressure.pop().unwrap(), FrameOwner::UserPage(2))
            .unwrap();
        assert_eq!(f.allocate(FrameOwner::UserPage(1)), None);
        pressure.push(f.allocate(FrameOwner::UserPage(2)).unwrap());
        assert_eq!(f.allocate(FrameOwner::UserPage(2)), None);
        // A frame the reservation returns stays its own, never pressure's.
        let (frame, owner) = init.pop().unwrap();
        f.free(frame, owner).unwrap();
        assert_eq!(f.idle_reserved_frames(), 1);
        assert_eq!(f.allocate(FrameOwner::UserPage(2)), None);
        assert!(f.allocate(FrameOwner::UserPage(1)).is_some());
        check(&f, &[1, 2]);
    }
}

/// Small deterministic generator; no external crate.
struct Lcg(u64);
impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

#[test]
fn admit_release_churn_never_leaks_accounting() {
    const PIDS: [u32; 4] = [1, 2, 3, 4];
    for (seed, quota) in [(1u64, None), (7, Some(300)), (42, Some(200))] {
        let mut f = allocator(400);
        f.set_quota(quota);
        let initial = f.free_frames();
        let mut rng = Lcg(seed);
        let mut owned: [Vec<(Frame, FrameOwner)>; 4] = Default::default();
        let mut outcomes = [0usize; 8];
        for step in 0..12_000 {
            let slot = rng.below(PIDS.len());
            let pid = PIDS[slot];
            let held = f.frames_owned_by(pid);
            let record = f.reservation(pid);
            let room = unreserved_room(&f);
            match rng.below(20) {
                0..=9 => {
                    // Single-frame allocation: backed by the record if any,
                    // otherwise only by unreserved room.
                    let expect = record.map_or(room >= 1, |(total, used)| used < total);
                    let owner = [
                        FrameOwner::UserPage(pid),
                        FrameOwner::PageTable(pid),
                        FrameOwner::KernelStack(pid),
                    ][rng.below(3)];
                    let got = f.allocate(owner);
                    assert_eq!(got.is_some(), expect, "step {step} alloc pid {pid}");
                    if let Some(frame) = got {
                        owned[slot].push((frame, owner));
                        outcomes[0] += 1;
                    } else {
                        outcomes[1] += 1;
                    }
                }
                10..=12 if !owned[slot].is_empty() => {
                    let i = rng.below(owned[slot].len());
                    let (frame, owner) = owned[slot].swap_remove(i);
                    f.free(frame, owner).unwrap();
                    outcomes[2] += 1;
                }
                13 | 14 => {
                    let headroom = 1 + rng.below(200);
                    let expect = if record.is_some() || held + headroom > MAX {
                        -22
                    } else if headroom > room {
                        -12
                    } else {
                        (held + headroom) as i64
                    };
                    let got = admit_self(&mut f, pid, true, headroom as u64, H, 0);
                    assert_eq!(got, expect, "step {step} headroom pid {pid}");
                    outcomes[if got > 0 { 3 } else { 4 }] += 1;
                }
                15 | 16 => {
                    let total = held + rng.below(200);
                    let expect = if total == 0 {
                        Err(AdmissionError::Invalid)
                    } else if record.is_some() {
                        Err(AdmissionError::AlreadyAdmitted)
                    } else if total - held > room {
                        Err(AdmissionError::NoCapacity)
                    } else {
                        Ok(())
                    };
                    assert_eq!(f.admit(pid, total), expect, "step {step} total pid {pid}");
                    outcomes[5] += 1;
                }
                17 => {
                    // Exit: a premature retire is refused and changes nothing;
                    // after every frame is back the promise retires.
                    if record.is_some() && held != 0 {
                        assert_eq!(f.retire_reservation(pid), Err(AdmissionError::StillOwned));
                        assert_eq!(f.reservation(pid), record);
                    }
                    let mut frames = core::mem::take(&mut owned[slot]);
                    release(&mut f, &mut frames);
                    f.retire_reservation(pid).unwrap();
                    assert_eq!(f.check_reclaimed(pid), 0);
                    assert_eq!(f.reservation(pid), None);
                    outcomes[6] += 1;
                }
                _ => outcomes[7] += 1,
            }
            check(&f, &PIDS);
        }
        std::eprintln!("churn seed={seed} quota={quota:?} outcomes={outcomes:?}");
        // Every path was exercised, not just the cheap ones.
        assert!(outcomes.iter().all(|&n| n > 0), "{outcomes:?}");
        for (slot, &pid) in PIDS.iter().enumerate() {
            release(&mut f, &mut owned[slot]);
            f.retire_reservation(pid).unwrap();
            assert_eq!(f.check_reclaimed(pid), 0);
        }
        assert!(f.admission_accounting().clean());
        assert_eq!((f.free_frames(), f.allocated_frames()), (initial, 0));
        assert_eq!(f.idle_reserved_frames(), 0);
    }
}

#[test]
fn full_record_table_refuses_both_modes_with_no_memory() {
    let records = crate::process::MAX_PROCESSES;
    let mut f = allocator(records + 200);
    own(&mut f, 1, 48);
    for pid in 2..2 + records as u32 {
        assert_eq!(f.admit(pid, 1), Ok(()));
    }
    let snapshot = (
        f.free_frames(),
        f.allocated_frames(),
        f.idle_reserved_frames(),
        f.admission_accounting().records,
    );
    assert_eq!(snapshot.3, records);
    assert!(unreserved_room(&f) >= 128);
    // Capacity exists; only the record table is exhausted: -12, never -22.
    assert_eq!(admit_self(&mut f, 1, true, 128, H, 0), -12);
    assert_eq!(admit_self(&mut f, 1, true, 176, 0, 0), -12);
    assert_eq!(f.reservation(1), None);
    assert_eq!(
        (
            f.free_frames(),
            f.allocated_frames(),
            f.idle_reserved_frames(),
            f.admission_accounting().records,
        ),
        snapshot
    );
}
