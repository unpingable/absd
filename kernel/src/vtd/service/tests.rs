//! Host tests of the operator's decisions. They say what the kernel will
//! decide from a read-out or a grant request, not that a unit produced the
//! read-out.

extern crate std;
use super::*;
use std::vec::Vec;

fn fault(requester: u16, address: u64, write: bool) -> Fault {
    Fault {
        requester,
        reason: 5,
        address,
        write,
    }
}

#[test]
fn any_dropped_fault_record_is_terminal() {
    assert_eq!(after_read_out(false, false), Next::Continue);
    // Review F8: overflow ends the boot's targets, as on AMD-Vi.
    assert_eq!(
        after_read_out(true, false),
        Next::Terminal("fault-overflow")
    );
    assert_eq!(after_read_out(false, true), Next::Terminal("unit-failed"));
    // A lost unit is the stronger statement.
    assert_eq!(after_read_out(true, true), Next::Terminal("unit-failed"));
}

#[test]
fn a_one_record_unit_behind_a_noisy_master_cannot_hide_a_target_fault() {
    // The single record is the noisy master's; the unit reports overflow
    // because the target's fault had nowhere to go.
    let mut read = ReadOut::new();
    read.push(1, fault(0x00a0, 0x1000, true));
    assert_eq!(read.records().len(), 1);
    assert!(read.dropped(true));
    assert_eq!(
        after_read_out(read.dropped(true), false),
        Next::Terminal("fault-overflow")
    );
    // Without overflow the same single record is a complete read-out.
    assert!(!read.dropped(false));
    assert_eq!(after_read_out(read.dropped(false), false), Next::Continue);
}

#[test]
fn a_read_out_keeps_a_bounded_number_and_says_when_it_did_not_keep_all() {
    let mut read = ReadOut::default();
    assert!(read.records().is_empty() && !read.dropped(false));
    for index in 0..MAX_READ as u16 {
        read.push(
            (index % 3) as u8,
            fault(index, u64::from(index) << 12, false),
        );
    }
    assert_eq!(read.records().len(), MAX_READ);
    assert_eq!(read.uncounted(), 0);
    assert!(!read.dropped(false));
    // In read order, unit and record together.
    assert_eq!(read.records()[4], (1, fault(4, 4 << 12, false)));
    read.push(0, fault(0xffff, 0, true));
    read.push(0, fault(0xfffe, 0, true));
    assert_eq!(read.records().len(), MAX_READ);
    assert_eq!(read.uncounted(), 2);
    assert!(read.dropped(false));
    assert!(read.records().iter().all(|(_, f)| f.requester < 0xfffe));
}

#[test]
fn the_forbidden_transfer_is_the_targets_write_at_the_canary() {
    let (target, canary) = (0x00b8, 0x0123_4000);
    assert!(forbidden_fault(
        &fault(target, canary, true),
        target,
        canary
    ));
    for other in [
        fault(target + 1, canary, true),
        fault(target, canary + 0x1000, true),
        fault(target, canary, false),
    ] {
        assert!(!forbidden_fault(&other, target, canary));
    }
}

#[test]
fn a_grant_never_names_a_held_frame_the_canary_or_another_targets_page() {
    let held = [0x0100_0000u64, 0x0100_1000, 0x0100_5000];
    let canary = 0x0200_0000;
    let rw = Perm::READ_WRITE;
    let none = || core::iter::empty::<&[(u64, Perm)]>();
    let ok = [(0x0040_0000, rw), (0x0040_1000, Perm::READ)];
    assert_eq!(check_grant(&ok, &held, canary, none()), Ok(()));
    // Each held frame: a table or a queue page.
    for frame in held {
        let pages = [(0x0040_0000, rw), (frame, Perm::READ)];
        assert_eq!(check_grant(&pages, &held, canary, none()), Err("grant"));
    }
    // The pages beside them are not held.
    let beside = [(0x0100_2000, rw), (0x0100_4000, rw)];
    assert_eq!(check_grant(&beside, &held, canary, none()), Ok(()));
    assert_eq!(
        check_grant(&[(canary, rw)], &held, canary, none()),
        Err("grant")
    );
    // The AMD-Vi rules hold here too: empty, page zero, unaligned, twice,
    // the interrupt message range.
    let bad: [&[(u64, Perm)]; 5] = [
        &[],
        &[(0, rw)],
        &[(0x0040_0800, rw)],
        &[(0x0040_0000, rw), (0x0040_0000, rw)],
        &[(0xfee0_0000, rw)],
    ];
    for pages in bad {
        assert_eq!(check_grant(pages, &held, canary, none()), Err("grant"));
    }
    // Another target's page, wherever it is in either list.
    let theirs: Vec<(u64, Perm)> = [(0x0050_0000, rw), (0x0040_1000, rw)].into();
    let others = [&theirs[..]];
    assert_eq!(
        check_grant(&ok, &held, canary, others.iter().copied()),
        Err("grant-overlap")
    );
    let apart = [(0x0060_0000, rw)];
    assert_eq!(
        check_grant(&apart, &held, canary, others.iter().copied()),
        Ok(())
    );
}
