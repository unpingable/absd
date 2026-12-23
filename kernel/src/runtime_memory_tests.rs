use super::*;

const ROOT: u64 = 0x1000;
const BASE: u64 = 0x400000;

fn request(kind: TransitionKind, target: Protection) -> Request {
    Request {
        root: ROOT,
        kind,
        base: BASE,
        pages: 2,
        target,
    }
}

fn begin(
    table: &mut SpaceTable,
    kind: TransitionKind,
    target: Protection,
    active: u64,
    returners: u64,
) -> u64 {
    table
        .begin(request(kind, target), active, returners, 0)
        .unwrap()
}

fn reach(table: &SpaceTable, process: u8, cpu: u8) -> (bool, bool) {
    (
        table.user_access(ROOT, process, cpu, Access::Write),
        table.user_access(ROOT, process, cpu, Access::Execute),
    )
}

#[test]
fn highest_operator_cpu_must_acknowledge_before_completion() {
    let mut table = SpaceTable::new();
    let cpu = 7;
    let change = request(TransitionKind::Protect, Protection::RX);
    let sequence = table.begin(change, 1 << cpu, 0, 0).unwrap();
    assert_eq!(table.finish(change), Some(Completion::Pending));
    assert!(table.acknowledge(Ack {
        root: ROOT,
        sequence,
        cpu
    }));
    assert_eq!(table.finish(change), Some(Completion::Complete));
}

#[test]
fn two_writers_cannot_replace_each_others_transition_or_waiting_set() {
    let mut table = SpaceTable::new();
    begin(&mut table, TransitionKind::Protect, Protection::RW, 0, 0);
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RW)),
        Some(Completion::Complete)
    );
    let sequence = begin(
        &mut table,
        TransitionKind::Protect,
        Protection::RX,
        1 << 1,
        0,
    );
    let before = table.transition(ROOT).unwrap();

    assert_eq!(
        table.begin(
            request(TransitionKind::Protect, Protection::RW),
            1 << 2,
            1 << 7,
            0
        ),
        Err(BeginError::Busy)
    );
    assert_eq!(table.transition(ROOT), Some(before));
    assert_eq!(table.sequence(ROOT), sequence);
    assert_eq!(table.transition(ROOT).unwrap().waiting_cpus, 1 << 1);
    assert_eq!(reach(&table, 0, 1), (true, false));
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RX)),
        Some(Completion::Pending)
    );
}

#[test]
fn an_old_or_duplicate_ack_completes_nothing() {
    let mut table = SpaceTable::new();
    let first = begin(
        &mut table,
        TransitionKind::Protect,
        Protection::RX,
        1 << 1,
        0,
    );
    let ack = Ack {
        root: ROOT,
        sequence: first,
        cpu: 1,
    };
    assert!(table.acknowledge(ack));
    assert!(!table.acknowledge(ack));
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RX)),
        Some(Completion::Complete)
    );
    assert!(!table.acknowledge(ack));

    let second = begin(
        &mut table,
        TransitionKind::Protect,
        Protection::RW,
        1 << 1,
        0,
    );
    assert_ne!(first, second);
    assert!(!table.acknowledge(ack));
    assert_eq!(table.transition(ROOT).unwrap().waiting_cpus, 1 << 1);
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RW)),
        Some(Completion::Pending)
    );
    assert!(table.acknowledge(Ack {
        root: ROOT,
        sequence: second,
        cpu: 1
    }));
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RW)),
        Some(Completion::Complete)
    );
}

#[test]
fn a_missing_ack_keeps_the_same_request_pending_and_quarantined() {
    let mut table = SpaceTable::new();
    let sequence = begin(&mut table, TransitionKind::End, Protection::NONE, 1 << 1, 0);
    let end = request(TransitionKind::End, Protection::NONE);
    assert!(table.quarantined(ROOT));
    assert_eq!(table.finish(end), Some(Completion::Pending));
    assert_eq!(table.resume(end), Some(sequence));
    assert_eq!(table.sequence(ROOT), sequence);
    assert_eq!(table.transition(ROOT).unwrap().waiting_cpus, 1 << 1);
    assert!(table.quarantined(ROOT));

    assert!(table.acknowledge(Ack {
        root: ROOT,
        sequence,
        cpu: 1
    }));
    assert_eq!(table.finish(end), Some(Completion::Complete));
    assert!(!table.quarantined(ROOT));
    assert_eq!(table.resume(end), None);
}

#[test]
fn departure_discharges_only_the_exact_cpu_obligation() {
    let mut table = SpaceTable::new();
    let sequence = begin(
        &mut table,
        TransitionKind::Revoke,
        Protection::NONE,
        (1 << 1) | (1 << 2),
        1 << 5,
    );
    let revoke = request(TransitionKind::Revoke, Protection::NONE);

    assert!(table.depart(ROOT, sequence, 1));
    assert!(!table.depart(ROOT, sequence, 1));
    assert!(!table.depart(ROOT, sequence + 1, 2));
    assert_eq!(table.transition(ROOT).unwrap().waiting_cpus, 1 << 2);
    assert_eq!(reach(&table, 0, 1), (false, false));
    assert_eq!(reach(&table, 0, 2), (false, false));
    assert_eq!(table.finish(revoke), Some(Completion::Pending));

    assert!(table.depart(ROOT, sequence, 2));
    assert_eq!(table.finish(revoke), Some(Completion::Pending));
    assert!(
        table
            .return_fence(ReturnToken {
                root: ROOT,
                sequence,
                process: 5
            })
            .is_some()
    );
    assert_eq!(table.finish(revoke), Some(Completion::Complete));
}

#[test]
fn an_inactive_return_fences_before_its_first_user_access() {
    let mut table = SpaceTable::new();
    let sequence = begin(
        &mut table,
        TransitionKind::Protect,
        Protection::RX,
        0,
        1 << 7,
    );
    assert_eq!(reach(&table, 7, 1), (false, false));
    assert!(!table.user_access(ROOT, 7, 1, Access::Read));
    assert!(
        table
            .return_fence(ReturnToken {
                root: ROOT,
                sequence: sequence + 1,
                process: 7
            })
            .is_none()
    );
    assert!(
        table
            .return_fence(ReturnToken {
                root: ROOT,
                sequence,
                process: 6
            })
            .is_none()
    );

    let fence = table
        .return_fence(ReturnToken {
            root: ROOT,
            sequence,
            process: 7,
        })
        .unwrap();
    assert_eq!(fence.base, BASE);
    assert_eq!(fence.pages, 2);
    assert!(
        table
            .return_fence(ReturnToken {
                root: ROOT,
                sequence,
                process: 7
            })
            .is_none()
    );
    assert_eq!(reach(&table, 7, 1), (false, false));
    assert!(!table.user_access(ROOT, 7, 1, Access::Read));
    assert_eq!(
        table.finish(request(TransitionKind::Protect, Protection::RX)),
        Some(Completion::Complete)
    );
    assert_eq!(reach(&table, 7, 1), (false, true));
    assert!(table.user_access(ROOT, 7, 1, Access::Read));
}

#[test]
fn wx_holds_for_every_stale_alias_interleaving_in_both_directions() {
    for (from, to) in [
        (Protection::RW, Protection::RX),
        (Protection::RX, Protection::RW),
    ] {
        for return_first in [false, true] {
            let mut table = SpaceTable::new();
            assert_eq!(table.protection(ROOT), Protection::NONE);
            let initial = begin(&mut table, TransitionKind::Protect, from, 0, 0);
            assert_eq!(
                table.finish(request(TransitionKind::Protect, from)),
                Some(Completion::Complete)
            );
            assert!(!table.acknowledge(Ack {
                root: ROOT,
                sequence: initial,
                cpu: 1
            }));

            let sequence = begin(&mut table, TransitionKind::Protect, to, 1 << 1, 1 << 3);
            let ack = Ack {
                root: ROOT,
                sequence,
                cpu: 1,
            };
            let token = ReturnToken {
                root: ROOT,
                sequence,
                process: 3,
            };
            let discharge = |table: &mut SpaceTable, ack_first: bool| {
                if ack_first {
                    assert!(table.acknowledge(ack));
                    assert!(table.return_fence(token).is_some());
                } else {
                    assert!(table.return_fence(token).is_some());
                    assert!(table.acknowledge(ack));
                }
            };
            assert_eq!(
                reach(&table, 0, 1),
                match from {
                    Protection::RW => (true, false),
                    Protection::RX => (false, true),
                    _ => unreachable!(),
                }
            );
            assert_eq!(reach(&table, 0, 0), (false, false));
            assert!(!(reach(&table, 0, 1).0 && reach(&table, 0, 1).1));

            discharge(&mut table, return_first);
            assert_eq!(reach(&table, 0, 0), (false, false));
            assert_eq!(reach(&table, 0, 1), (false, false));
            assert_eq!(reach(&table, 3, 1), (false, false));
            assert_eq!(
                table.finish(request(TransitionKind::Protect, to)),
                Some(Completion::Complete)
            );
            assert_eq!(
                reach(&table, 0, 1),
                match to {
                    Protection::RW => (true, false),
                    Protection::RX => (false, true),
                    _ => unreachable!(),
                }
            );
            assert_eq!(reach(&table, 3, 1), reach(&table, 0, 1));
            assert!(!(reach(&table, 0, 1).0 && reach(&table, 0, 1).1));
        }
    }
}

#[test]
fn publication_writer_releases_the_odd_version_before_payload_stores() {
    let source = include_str!("runtime_memory.rs");
    let writer = source
        .split("fn begin_write(&self) {")
        .nth(1)
        .expect("publication writer");
    let writer = &writer[..writer.find("\n    }\n").expect("end of publication writer")];
    let odd = writer
        .find("fetch_add(1, Ordering::AcqRel)")
        .expect("odd increment");
    let release = writer
        .find("core::sync::atomic::fence(Ordering::Release)")
        .expect("release fence after the odd increment");
    assert!(
        odd < release,
        "the next writer's payload must not precede its release fence"
    );
}

#[test]
fn publication_revalidates_an_inactive_decision() {
    let publication = Publication::new();
    let read = publication.start();
    publication.publish(
        request(TransitionKind::Revoke, Protection::NONE),
        1,
        1 << 1,
        false,
    );
    assert_eq!(read.validate(1), Err(PublicationError::Changed));
    assert_eq!(
        publication.snapshot(1),
        Some(Shootdown {
            root: ROOT,
            sequence: 1,
            base: BASE,
            pages: 2,
        })
    );
}

#[test]
fn publication_revalidates_a_nonmember_decision() {
    let publication = Publication::new();
    publication.publish(
        request(TransitionKind::Revoke, Protection::NONE),
        1,
        1 << 2,
        false,
    );
    let read = publication.start();
    publication.complete();
    publication.publish(
        request(TransitionKind::Revoke, Protection::NONE),
        2,
        1 << 1,
        false,
    );
    assert_eq!(read.validate(1), Err(PublicationError::Changed));
    assert_eq!(publication.snapshot(1).unwrap().sequence, 2);
}
