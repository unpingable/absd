//! Effect-owner records and the obligation ledger (absd-coord #134 witness
//! (c), `early-retirement`; #140 owns effect custody). The kernel lease
//! observations stand in for the authenticated kernel adapter, as in the
//! lease tests above; dispatch, opens, commits and device effects are the
//! real Server over the real filesystem.

use super::*;
use crate::effects::{Authority, Ledger, State};
use alloc::string::{String, ToString};

/// The effect records the server emitted since the last call, as text.
fn records<D: Device>(server: &mut Server<D>) -> Vec<String> {
    core::mem::take(&mut server.events)
        .into_iter()
        .filter_map(|event| match event {
            crate::Event::Effect(record) => Some(record.short()),
            _ => None,
        })
        .collect()
}

fn listing_text<D: Device>(server: &mut Server<D>) -> String {
    let reply = server.dispatch(CONTROL, body(&Frame::request(op::EFFECTS).finish()), &quiet, 1);
    let mut reader = Reader(body(&reply));
    assert_eq!(reader.i64(), Some(0));
    String::from_utf8(reader.rest().to_vec()).unwrap()
}

/// The owner's obligation listing as an operator's channel reads it.
fn listing<D: Device>(server: &mut Server<D>, channel: usize) -> (i64, Vec<(u64, u64, State)>) {
    let reply = server.dispatch(channel, body(&Frame::request(op::EFFECTS).finish()), &quiet, 1);
    let mut reader = Reader(body(&reply));
    let status = reader.i64().unwrap();
    if status < 0 {
        return (status, Vec::new());
    }
    (status, crate::effects::parse_listing(reader.rest()).expect("listing parses"))
}

fn served_lease<D: Device>(server: &mut Server<D>, status: crate::lease_status::LeaseStatus, name: &[u8]) -> usize {
    served_lease_with(server, status, session_mounts(name))
}

fn served_lease_with<D: Device>(server: &mut Server<D>, status: crate::lease_status::LeaseStatus, mounts: Vec<Mount>) -> usize {
    let channel = server.install_lease(status, mounts).unwrap();
    server.prepare_lease(status.reference()).unwrap();
    server.activate_lease(lease_committed(status)).unwrap();
    assert!(server.active(channel));
    channel
}

/// A second root lease for pid 22, distinct from the first lease's account.
fn successor_observation(row: u64) -> crate::lease_status::LeaseStatus {
    let mut words = lease_observation(row, 101, 11, 22, None).words();
    words[5] = 1;
    words[6] = 18;
    crate::lease_status::LeaseStatus::from_words(words).unwrap()
}

fn committed_bytes(disk: &Disk, path: &[u8]) -> Option<Vec<u8>> {
    let mut fs = Fs::mount(disk.clone(), false).unwrap();
    let handle = fs.open(path, OpenFlags { read: true, ..Default::default() }).ok()?;
    let mut bytes = vec![0; 256];
    let count = fs.read_at(handle, 0, &mut bytes).unwrap();
    bytes.truncate(count);
    Some(bytes)
}

const FILE: &[u8] = b"/home/operator/early-retirement";
const BOOT: &[u8] = b"0123456789abcdef0123456789abcdef";

fn auth(pid: u64) -> Authority {
    Authority { pid, slot: 0, issue: 100 }
}

/// The `early-retirement` fixture: accept, retire the requester before
/// settlement, start a successor, present the retired authority again.
#[test]
fn early_retirement_keeps_obligations_fences_the_old_authority_and_never_replays() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease(&mut h.server, old, b"retire-old");
    records(&mut h.server);

    // Accepted under pid 12: a create, which the filesystem commits at once,
    // and a write, which waits for a close, a commit or the idle bound.
    let handle = h.open(channel, 2 | 8, FILE);
    assert!(handle > 0);
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"payload").finish();
    assert_eq!(h.status(channel, write.clone()), 7);
    // A read is not an effect and is not recorded.
    assert_eq!(h.status(channel, Frame::request(op::STAT).bytes(FILE).finish()), 0);
    assert_eq!(
        records(&mut h.server),
        [
            "effect op=1 authority=12 event=accepted",
            "effect op=1 authority=12 event=committed",
            "effect op=2 authority=12 event=accepted"
        ]
    );
    assert_eq!(committed_bytes(&disk, FILE), Some(Vec::new()), "the create is durable, the write is not");

    // The requester dies before settlement: its row is withdrawn.
    h.server.withdraw_lease(old.reference());
    assert_eq!(
        listing(&mut h.server, CONTROL).1,
        [(1, 12, State::Committed), (2, 12, State::Pending)],
        "death is not settlement"
    );
    assert!(records(&mut h.server).is_empty(), "death fabricates no outcome");

    // A successor incarnation starts. Its view has no scratch to prepare, so
    // its admission commits nothing.
    let next = served_lease_with(&mut h.server, successor_observation(1), vec![Mount::new(b"/home/operator", true)]);
    h.server.observe_effects();
    assert!(records(&mut h.server).is_empty());

    // The retired authority is presented again: refused, recorded, no effect.
    assert_eq!(h.status(channel, write), status::DENIED);
    assert_eq!(h.path_op(channel, op::MKDIR, b"/home/operator/stale"), status::DENIED);
    assert_eq!(
        records(&mut h.server),
        ["effect op=3 authority=12 event=refused", "effect op=4 authority=12 event=refused"]
    );
    assert_eq!(h.read_all(next, FILE), Ok(b"payload".to_vec()), "visible once, not applied again");
    assert_eq!(h.server.fs.stat(b"/home/operator/stale"), Err(Error::NotFound));

    // Every accepted op exactly once with its true state; refusals are not obligations.
    assert_eq!(listing(&mut h.server, next).1, [(1, 12, State::Committed), (2, 12, State::Pending)]);
    assert_eq!(committed_bytes(&disk, FILE), Some(Vec::new()), "the listing agrees with the durable view");

    // The successor's own effect commits the filesystem, and with it the
    // predecessor's accepted write. A commit after death is legal; it is the
    // owner's settlement of the op it accepted, not a replay of it.
    assert_eq!(h.path_op(next, op::MKDIR, b"/home/operator/successor"), 0);
    assert_eq!(
        records(&mut h.server),
        [
            "effect op=5 authority=22 event=accepted",
            "effect op=2 authority=12 event=committed",
            "effect op=5 authority=22 event=committed"
        ]
    );
    assert_eq!(committed_bytes(&disk, FILE), Some(b"payload".to_vec()));

    // Fencing the dead row closes its file; nothing is settled twice.
    assert_eq!(h.server.fence_lease(old.reference()), Ok(true));
    assert!(records(&mut h.server).is_empty(), "each op is settled once");
    assert_eq!(committed_bytes(&disk, FILE), Some(b"payload".to_vec()));
    assert_eq!(
        listing(&mut h.server, next).1,
        [(1, 12, State::Committed), (2, 12, State::Committed), (5, 22, State::Committed)]
    );
    assert!(records(&mut h.server).is_empty(), "the listing is not an effect");
}

/// The idle commit settles a dead requester's pending write, and not
/// before its bound: no record anticipates the commit.
#[test]
fn the_idle_commit_settles_a_dead_requesters_write_only_when_it_commits() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease_with(&mut h.server, old, vec![Mount::new(b"/home/operator", true)]);
    h.server.sync().unwrap();
    assert_eq!(h.write_file(channel, FILE, b""), 0);
    let handle = h.open(channel, 2, FILE);
    records(&mut h.server);
    h.now = 10;
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"late").finish();
    assert_eq!(h.status(channel, write), 4);
    h.server.withdraw_lease(old.reference());
    assert_eq!(h.server.idle_commit(10 + crate::server::COMMIT_TICKS - 1), Ok(false));
    assert_eq!(records(&mut h.server), ["effect op=3 authority=12 event=accepted"]);
    assert_eq!(listing(&mut h.server, CONTROL).1.last(), Some(&(3, 12, State::Pending)));
    assert_eq!(committed_bytes(&disk, FILE), Some(Vec::new()));
    assert_eq!(h.server.idle_commit(10 + crate::server::COMMIT_TICKS), Ok(true));
    assert_eq!(records(&mut h.server), ["effect op=3 authority=12 event=committed"]);
    assert_eq!(committed_bytes(&disk, FILE), Some(b"late".to_vec()));
}

/// A failed commit after the requester's death leaves its ops UNKNOWN; it
/// never reports them committed.
#[test]
fn a_failed_settlement_commit_leaves_the_dead_requesters_ops_unknown() {
    let fail_next_write = Rc::new(Cell::new(false));
    let device = ReleaseWriteFailureDisk { disk: image(), fail_next_write: fail_next_write.clone(), failures: Rc::new(Cell::new(0)) };
    let mut server = Server::new(Fs::mount(device, true).unwrap(), 48, vec![Mount::new(b"/bin", false)]);
    server.enable_lease_mode().unwrap();
    server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease(&mut server, old, b"unknown-old");
    records(&mut server);
    let open = server.dispatch(channel, body(&Frame::request(op::OPEN).u32(2 | 8).bytes(FILE).finish()), &quiet, 1);
    let handle = Reader(body(&open)).i64().unwrap();
    assert!(handle > 0);
    server.dispatch(channel, body(&Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"x").finish()), &quiet, 1);
    server.withdraw_lease(old.reference());
    fail_next_write.set(true);
    assert!(server.fence_lease(old.reference()).is_err());
    assert!(server.fs.poisoned());
    let emitted = records(&mut server);
    assert_eq!(
        emitted,
        [
            "effect op=1 authority=12 event=accepted",
            "effect op=1 authority=12 event=committed",
            "effect op=2 authority=12 event=accepted",
            "effect op=2 authority=12 event=unknown"
        ]
    );
    assert!(!emitted.iter().any(|line| line == "effect op=2 authority=12 event=committed"));
    assert_eq!(listing(&mut server, CONTROL).1, [(1, 12, State::Committed), (2, 12, State::Unknown)]);
}

/// Accepted under live authority, then failed whole in the filesystem: the
/// owner knows it had no effect and records it aborted.
#[test]
fn an_accepted_op_that_fails_without_effect_is_aborted() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease(&mut h.server, lease_observation(0, 100, 11, 12, None), b"abort");
    records(&mut h.server);
    assert!(h.path_op(channel, op::RMDIR, b"/home/operator/absent") < 0);
    assert!(!h.server.fs.poisoned());
    assert_eq!(
        records(&mut h.server),
        ["effect op=1 authority=12 event=accepted", "effect op=1 authority=12 event=aborted"]
    );
    assert_eq!(listing(&mut h.server, channel).1, [(1, 12, State::Aborted)]);
}

/// The retired authority on the real lease registry's death transition
/// (diag-231's withdraw): refused at dispatch, recorded, and nothing applied.
#[test]
fn the_registry_death_transition_refuses_the_retired_authority_with_a_record() {
    let (_disk, mut server, mut registry, _facts) = lease_service_served();
    server.enable_effect_records(BOOT, 7);
    let make = |path: &[u8]| Frame::request(op::MKDIR).bytes(path).finish();
    let reply = server.dispatch(1, body(&make(b"/home/operator/live")), &quiet, 1);
    assert_eq!(Reader(body(&reply)).i64(), Some(0));
    registry.mark_dead(&mut server, 0);
    let reply = server.dispatch(1, body(&make(b"/home/operator/after-death")), &quiet, 1);
    assert_eq!(Reader(body(&reply)).i64(), Some(status::DENIED));
    assert_eq!(server.fs.stat(b"/home/operator/after-death"), Err(Error::NotFound));
    assert_eq!(
        records(&mut server),
        [
            "effect op=1 authority=12 event=accepted",
            "effect op=1 authority=12 event=committed",
            "effect op=2 authority=12 event=refused"
        ]
    );
    // Management fences and retires the row; the settled obligation outlives it.
    for _ in 0..48 {
        registry.management(&mut server).unwrap();
    }
    assert_eq!(listing(&mut server, CONTROL).1, [(1, 12, State::Committed)]);
}

#[test]
fn records_and_listing_are_off_unless_enabled() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease(&mut h.server, old, b"off");
    assert_eq!(h.path_op(channel, op::MKDIR, b"/home/operator/off"), 0);
    h.server.withdraw_lease(old.reference());
    assert_eq!(h.path_op(channel, op::MKDIR, b"/home/operator/off-late"), status::DENIED);
    assert!(records(&mut h.server).is_empty());
    assert_eq!(listing(&mut h.server, CONTROL).0, status::UNSUPPORTED);
}

#[test]
fn the_listing_is_refused_to_a_channel_that_is_not_served() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease(&mut h.server, old, b"unserved");
    h.server.withdraw_lease(old.reference());
    records(&mut h.server);
    assert_eq!(listing(&mut h.server, channel).0, status::DENIED);
    assert_eq!(records(&mut h.server), ["effect op=1 authority=12 event=refused"]);
}

#[test]
fn record_and_listing_text_are_exact() {
    let mut ledger = Ledger::new(4, crate::effects::Boot::new(BOOT), 7, 3);
    let op = ledger.accept(Authority { pid: 12, slot: 0, issue: 100 }, 5).unwrap();
    assert_eq!(
        op.to_string(),
        "effect op=7.1 authority=12 event=accepted boot=0123456789abcdef0123456789abcdef lease=0.100"
    );
    assert_eq!(op.short(), "effect op=1 authority=12 event=accepted");
    assert_eq!(ledger.refuse(auth(12)).short(), "effect op=2 authority=12 event=refused");
    let text = String::from_utf8(ledger.listing(5)).unwrap();
    assert_eq!(
        text,
        "effects v1 boot=0123456789abcdef0123456789abcdef fsd=7 since_seq=3 recovered=false sequence=5 evicted_settled=0\nop=7.1 authority=12 lease=0.100 state=pending reachable=-\n"
    );
    assert_eq!(crate::effects::parse_listing(text.as_bytes()), Some(vec![(1, 12, State::Pending)]));
    assert_eq!(crate::effects::parse_listing(b"op=7.1 authority=12 lease=0.100 state=pending reachable=-\n"), None, "header required");
    let wrong = text.replace("op=7.1", "op=6.1");
    assert_eq!(crate::effects::parse_listing(wrong.as_bytes()), None, "op generation must match the header");
    let bad = text.replace("state=pending", "state=done");
    assert_eq!(crate::effects::parse_listing(bad.as_bytes()), None);
    // A boot identity cannot inject fields.
    let forged = Ledger::new(1, crate::effects::Boot::new(b"ab cd\nevent=committed"), 1, 0).refuse(auth(1)).to_string();
    assert_eq!(forged, "effect op=1.1 authority=1 event=refused boot=abcdeventcommitted lease=0.100");
}

/// A request the server's own checks reject never reaches the filesystem:
/// it is not accepted, not an obligation and not recorded.
#[test]
fn a_request_the_server_rejects_is_not_accepted() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease(&mut h.server, lease_observation(0, 100, 11, 12, None), b"checks");
    records(&mut h.server);
    assert!(h.path_op(channel, op::MKDIR, b"/etc/outside") < 0, "outside the writable mounts");
    assert_eq!(h.status(channel, Frame::request(op::WRITE_AT).u64(99).u64(0).bytes(b"x").finish()), status::BAD_HANDLE);
    assert!(records(&mut h.server).is_empty());
    assert_eq!(listing(&mut h.server, CONTROL).1, []);
}

/// The listing header names the boot, this file server's generation and
/// the commit sequence recording began at: a restarted file server says it
/// has not recovered an earlier generation's obligations.
#[test]
fn the_listing_header_states_what_this_generation_cannot_account_for() {
    let disk = image();
    let mut server = lease_server(&disk);
    server.enable_lease_mode().unwrap();
    let since = server.fs.sequence();
    server.enable_effect_records(BOOT, 9);
    let reply = server.dispatch(CONTROL, body(&Frame::request(op::EFFECTS).finish()), &quiet, 1);
    let mut reader = Reader(body(&reply));
    assert_eq!(reader.i64(), Some(0));
    let text = core::str::from_utf8(reader.rest()).unwrap().to_string();
    assert!(
        text.starts_with(&format!("effects v1 boot=0123456789abcdef0123456789abcdef fsd=9 since_seq={since} recovered=false sequence=")),
        "{text}"
    );
}

/// Bounded: settled rows may be evicted (and counted), unsettled never; a
/// full ledger refuses new effects rather than lose an obligation.
#[test]
fn the_ledger_never_evicts_an_unsettled_obligation() {
    let mut ledger = Ledger::with_capacity(2);
    ledger.accept(auth(12), 1).unwrap();
    ledger.accept(auth(12), 1).unwrap();
    assert_eq!(ledger.accept(auth(12), 1).unwrap_err().short(), "effect op=3 authority=12 event=refused", "full of unsettled: refuse");
    let committed: Vec<String> = ledger.observe(2, false, |_| true).iter().map(|r| r.short()).collect();
    assert_eq!(committed, ["effect op=1 authority=12 event=committed", "effect op=2 authority=12 event=committed"]);
    let third = ledger.accept(auth(22), 2).unwrap();
    assert_eq!(third.short(), "effect op=4 authority=22 event=accepted", "op 3 was the refusal");
    let fourth = ledger.accept(auth(22), 2).unwrap();
    assert_eq!(fourth.op, 5);
    assert!(ledger.accept(auth(22), 2).is_err(), "the two rows left are unsettled");
    let text = String::from_utf8(ledger.listing(2)).unwrap();
    assert!(text.starts_with("effects v1 boot=test fsd=1 since_seq=0 recovered=false sequence=2 evicted_settled=2\n"), "{text}");
    assert_eq!(
        crate::effects::parse_listing(text.as_bytes()),
        Some(vec![(4, 22, State::Pending), (5, 22, State::Pending)])
    );
}

/// A commit sequence at or below the acceptance point settles nothing.
#[test]
fn only_a_later_commit_settles_an_op() {
    let mut ledger = Ledger::with_capacity(4);
    ledger.accept(auth(12), 7).unwrap();
    assert!(ledger.observe(7, false, |_| true).is_empty());
    assert_eq!(ledger.observe(8, false, |_| true).len(), 1);
    assert!(ledger.observe(9, false, |_| true).is_empty(), "settled once");
    ledger.accept(auth(12), 9).unwrap();
    let unknown: Vec<String> = ledger.observe(10, true, |_| true).iter().map(|r| r.short()).collect();
    assert_eq!(unknown, ["effect op=2 authority=12 event=unknown"], "a poisoned filesystem settles nothing");
    assert!(ledger.observe(11, false, |_| true).is_empty(), "unknown is not later turned into committed");
}

/// A commit made outside any request (here directly on the filesystem, as
/// lease preparation or scratch removal does) is seen before the next
/// request is answered: a listing never trails the durable state.
#[test]
fn a_listing_never_trails_a_commit_made_outside_a_request() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease_with(&mut h.server, lease_observation(0, 100, 11, 12, None), vec![Mount::new(b"/home/operator", true)]);
    let handle = h.open(channel, 2 | 8, FILE);
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"outside").finish();
    assert_eq!(h.status(channel, write), 7);
    records(&mut h.server);
    h.server.fs.sync().unwrap();
    assert_eq!(listing(&mut h.server, CONTROL).1, [(1, 12, State::Committed), (2, 12, State::Committed)]);
    assert_eq!(records(&mut h.server), ["effect op=2 authority=12 event=committed"]);
}

/// A blind replay would undo what happened after it: the predecessor's
/// create, removed by the successor, must stay removed. The owner records
/// each op once and the retired authority's second create is refused.
#[test]
fn a_successors_removal_is_not_undone_by_a_replay() {
    const ONCE: &[u8] = b"/home/operator/created-once";
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease(&mut h.server, old, b"replay-old");
    records(&mut h.server);
    let handle = h.open(channel, 2 | 16, ONCE);
    assert!(handle > 0);
    h.server.withdraw_lease(old.reference());
    let next = served_lease_with(&mut h.server, successor_observation(1), vec![Mount::new(b"/home/operator", true)]);
    assert_eq!(h.path_op(next, op::UNLINK, ONCE), 0);
    assert_eq!(h.open(channel, 2 | 16, ONCE), status::DENIED);
    assert_eq!(h.server.fence_lease(old.reference()), Ok(true));
    h.server.observe_effects();
    assert_eq!(
        records(&mut h.server),
        [
            "effect op=1 authority=12 event=accepted",
            "effect op=1 authority=12 event=committed",
            "effect op=2 authority=22 event=accepted",
            "effect op=2 authority=22 event=committed",
            "effect op=3 authority=12 event=refused"
        ]
    );
    assert_eq!(h.server.fs.stat(ONCE), Err(Error::NotFound), "not replayed");
    let fs = Fs::mount(disk.clone(), false).unwrap();
    assert_eq!(fs.stat(ONCE).err(), Some(Error::NotFound), "not replayed durably either");
    assert_eq!(listing(&mut h.server, CONTROL).1, [(1, 12, State::Committed), (2, 22, State::Committed)]);
}

/// An accepted op whose filesystem call fails with a device error poisons
/// the filesystem: its outcome is unknown, never aborted.
#[test]
fn an_op_that_poisons_the_filesystem_is_unknown_not_aborted() {
    let fail_next_write = Rc::new(Cell::new(false));
    let device = ReleaseWriteFailureDisk { disk: image(), fail_next_write: fail_next_write.clone(), failures: Rc::new(Cell::new(0)) };
    let mut server = Server::new(Fs::mount(device, true).unwrap(), 48, vec![Mount::new(b"/bin", false)]);
    server.enable_lease_mode().unwrap();
    server.enable_effect_records(BOOT, 7);
    let channel = served_lease(&mut server, lease_observation(0, 100, 11, 12, None), b"poison");
    records(&mut server);
    fail_next_write.set(true);
    let reply = server.dispatch(channel, body(&Frame::request(op::MKDIR).bytes(b"/home/operator/poisoned").finish()), &quiet, 1);
    assert!(Reader(body(&reply)).i64().unwrap() < 0);
    assert!(server.fs.poisoned());
    assert_eq!(
        records(&mut server),
        ["effect op=1 authority=12 event=accepted", "effect op=1 authority=12 event=unknown"]
    );
    assert_eq!(listing(&mut server, CONTROL).1, [(1, 12, State::Unknown)]);
}

/// Durability and reachability are separate facts. A write committed and
/// then unlinked stays `committed`; the unlink is its own `unreachable`
/// record and the row reads `reachable=no`.
#[test]
fn an_unlink_after_commit_is_reported_unreachable_and_leaves_committed() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease_with(&mut h.server, lease_observation(0, 100, 11, 12, None), vec![Mount::new(b"/home/operator", true)]);
    let handle = h.open(channel, 2 | 8, FILE);
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"kept").finish();
    assert_eq!(h.status(channel, write), 4);
    assert_eq!(h.status(channel, Frame::request(op::SYNC).u64(handle as u64).finish()), 0);
    records(&mut h.server);
    assert_eq!(h.path_op(channel, op::UNLINK, FILE), 0);
    assert_eq!(
        records(&mut h.server),
        [
            "effect op=3 authority=12 event=accepted",
            "effect op=2 authority=12 event=unreachable cause=unlink",
            "effect op=3 authority=12 event=committed"
        ]
    );
    assert_eq!(listing(&mut h.server, CONTROL).1, [(1, 12, State::Committed), (2, 12, State::Committed), (3, 12, State::Committed)]);
    let text = listing_text(&mut h.server);
    assert!(text.contains("op=7.2 authority=12 lease=0.100 state=committed reachable=no\n"), "{text}");
    assert!(text.contains("op=7.1 authority=12 lease=0.100 state=committed reachable=-\n"), "{text}");
    assert!(records(&mut h.server).is_empty(), "reported once");
}

/// A pending write whose file is unlinked before the commit: the
/// reachability record comes first, then the settlement, so `committed` is
/// never read as reachable content.
#[test]
fn an_unlink_before_commit_reports_unreachable_before_the_settlement() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease_with(&mut h.server, lease_observation(0, 100, 11, 12, None), vec![Mount::new(b"/home/operator", true)]);
    let handle = h.open(channel, 2 | 8, FILE);
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"gone").finish();
    assert_eq!(h.status(channel, write), 4);
    records(&mut h.server);
    assert_eq!(h.path_op(channel, op::UNLINK, FILE), 0);
    assert_eq!(
        records(&mut h.server),
        [
            "effect op=3 authority=12 event=accepted",
            "effect op=2 authority=12 event=unreachable cause=unlink",
            "effect op=2 authority=12 event=committed",
            "effect op=3 authority=12 event=committed"
        ]
    );
}

#[test]
fn reachability_is_reported_once_and_does_not_settle() {
    let mut ledger = Ledger::with_capacity(4);
    let op = ledger.accept(auth(12), 3).unwrap().op;
    ledger.target(op, 40);
    let seen: Vec<String> = ledger.observe(3, false, |_| false).iter().map(|r| r.short()).collect();
    assert_eq!(seen, ["effect op=1 authority=12 event=unreachable cause=unlink"], "not a settlement");
    let settled: Vec<String> = ledger.observe(4, false, |_| false).iter().map(|r| r.short()).collect();
    assert_eq!(settled, ["effect op=1 authority=12 event=committed"]);
}

/// An aborted write wrote nothing: a later unlink of its file reports no
/// reachability change for it, and its row reads `reachable=-`.
#[test]
fn an_aborted_write_gets_no_reachability_record() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let channel = served_lease_with(&mut h.server, lease_observation(0, 100, 11, 12, None), vec![Mount::new(b"/home/operator", true)]);
    let handle = h.open(channel, 2 | 8, FILE);
    // Growth past the filesystem's data blocks fails whole (NoSpace) after acceptance.
    let huge = Frame::request(op::SET_LEN).u64(handle as u64).u64(u64::MAX / 2).finish();
    assert!(h.status(channel, huge) < 0);
    assert!(!h.server.fs.poisoned());
    assert_eq!(records(&mut h.server)[1..], ["effect op=1 authority=12 event=committed", "effect op=2 authority=12 event=accepted", "effect op=2 authority=12 event=aborted"]);
    assert_eq!(h.path_op(channel, op::UNLINK, FILE), 0);
    assert_eq!(
        records(&mut h.server),
        ["effect op=3 authority=12 event=accepted", "effect op=3 authority=12 event=committed"],
        "no unreachable record for the aborted write"
    );
    assert!(listing_text(&mut h.server).contains("op=7.2 authority=12 lease=0.100 state=aborted reachable=-\n"));
}

#[test]
fn file_users_tracks_open_objects_not_reused_paths() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    let a = served_lease(&mut h.server, lease_observation(0, 100, 11, 12, None), b"holder");
    let b = served_lease(&mut h.server, successor_observation(1), b"observer");
    let query = |path: &[u8]| Frame::request(op::FILE_USERS).bytes(path).finish();
    assert!(h.open(a, 2 | 8, FILE) > 0);
    assert!(h.open(a, 1, FILE) > 0);
    let (status, bytes) = h.call(b, query(FILE));
    assert_eq!(status, 0);
    assert_eq!(bytes, [12u64.to_le_bytes(), 2u64.to_le_bytes()].concat());
    assert_eq!(h.status(b, query(b"/ssh")), -2);
    assert_eq!(h.status(b, query(b"relative")), -22);
    assert_eq!(h.status(CONTROL, query(FILE)), -13);
    assert_eq!(h.status(a, Frame::request(op::UNLINK).bytes(FILE).finish()), 0);
    assert_eq!(h.status(b, query(FILE)), -2);
    let handle = h.open(b, 2 | 8, FILE);
    assert!(handle > 0);
    assert_eq!(h.call(b, query(FILE)), (0, [22u64.to_le_bytes(), 1u64.to_le_bytes()].concat()));
    assert_eq!(h.status(b, Frame::request(op::CLOSE).u64(handle as u64).finish()), 0);
    assert_eq!(h.call(b, query(FILE)), (0, vec![]));
}

#[test]
fn personal_history_records_lease_publication_only_after_confirmation() {
    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/home/operator").unwrap();
    crate::personal_history::provision(&mut h.server.fs).unwrap();
    let path = b"/home/operator/Documents/test";
    put(&mut h.server.fs, path, b"initial");
    h.server.enable_lease_mode().unwrap();
    h.server.enable_effect_records(BOOT, 7);
    let old = lease_observation(0, 100, 11, 12, None);
    let channel = served_lease_with(&mut h.server, old, vec![Mount::new(b"/home/operator", true)]);
    let request = |args: &[&[u8]]| Frame::request(op::VERSIONS).bytes(&args.join(&0)).finish();
    assert_eq!(h.status(channel, request(&[b"save", b"first", path])), 0);
    assert_eq!(records(&mut h.server), [
        "effect op=1 authority=12 event=accepted",
        "effect op=1 authority=12 event=committed",
    ]);
    let report = String::from_utf8(h.call(channel, request(&[b"drop", b"first"])).1).unwrap();
    let token = report.lines().last().unwrap().as_bytes();
    assert!(records(&mut h.server).is_empty());
    assert_eq!(h.status(channel, request(&[b"drop", b"first", token])), 0);
    assert_eq!(records(&mut h.server), [
        "effect op=2 authority=12 event=accepted",
        "effect op=2 authority=12 event=committed",
    ]);
    let mut reopened = Fs::mount(disk, true).unwrap();
    assert!(crate::personal_history::versions(&mut reopened).is_empty());
}
