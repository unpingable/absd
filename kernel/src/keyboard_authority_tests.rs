//! Actual ProcessTable/HandleTable/Seat controls. No mock process registry.
use super::*;
use crate::handle::{MAX_HANDLES, RIGHT_READ, RIGHT_WRITE};
use crate::keyboard::{Error, Lease};
use crate::process::{CpuClaim, ProcessState, StopState};
use crate::usb_keyboard::Reports;

fn fixture() -> (std::boxed::Box<ProcessTable>, usize, usize) {
    let mut t = ProcessTable::boxed_for_test();
    // Non-PID1 trusted init; generic kernel-root construction confers nothing.
    let probe = t.claim(0, 0).unwrap();
    t.entries[probe].state = ProcessState::Runnable;
    let init = t.claim(0, 0).unwrap();
    let pid = t.entries[init].pid;
    t.register_keyboard_init(pid);
    t.entries[init].state = ProcessState::Running;
    t.entries[init].cpu_owner = Some(CpuClaim { cpu: 0, epoch: 1 });
    let child = t.claim(pid, 0).unwrap();
    t.entries[child].state = ProcessState::Runnable;
    (t, init, child)
}
fn open(t: &mut ProcessTable, init: usize) -> u64 {
    let result = call(t, init, 0, 0, 0);
    assert!(result > 0, "open admin: {result}");
    result as u64
}
fn designate(t: &mut ProcessTable, init: usize, admin: u64, child: usize) -> u64 {
    // Synthetic distinct-owner state exercises lifecycle/identity boundaries.
    // Public enrollment exposes SELF only; no child syscall is under test here.
    let owner = t.entries[child].pid;
    let pid = t.entries[init].pid;
    let a = t.keyboard.as_mut().unwrap();
    a.admin(&t.entries[init], admin).unwrap();
    let d = a.seat.prepare_designation(pid, owner).unwrap();
    install_designation(a, &mut t.entries[child].handles, pid, d).unwrap()
}

fn baseline(t: &mut ProcessTable) {
    let mut reports = Reports::new();
    let observed = reports.observe(&[0; 8]).unwrap();
    t.keyboard
        .as_mut()
        .unwrap()
        .seat
        .observe(observed, 17)
        .unwrap();
}
fn active(t: &mut ProcessTable, init: usize, admin: u64, child: usize) -> (u64, u64, Lease) {
    let view = designate(t, init, admin, child);
    baseline(t);
    let read = call(t, child, view, 3, 0);
    assert!(read > 0, "claim: {read}");
    let Object::KeyboardRead(lease) = t.entries[child].handles.lookup(read as u64).unwrap().object
    else {
        panic!()
    };
    (view, read as u64, lease)
}
fn duplicate(t: &mut ProcessTable, slot: usize, h: u64, rights: u32) -> Result<u64, i64> {
    let p = &mut t.entries[slot];
    t.keyboard
        .as_mut()
        .unwrap()
        .duplicate(p.pid, &mut p.handles, h, rights)
}
fn close(t: &mut ProcessTable, slot: usize, h: u64) {
    let h = t.entries[slot].handles.close(h).unwrap();
    t.keyboard.as_mut().unwrap().release(h.object, h.rights);
}

#[test]
fn keyboard_admin_is_exact_trusted_init_and_shapes_are_checked() {
    let (mut t, init, child) = fixture();
    assert_eq!(call(&mut t, child, 0, 0, 0), -1);
    assert_eq!(call(&mut t, 0, 0, 0, 0), -1);
    assert_eq!(call(&mut t, init, 1, 0, 0), -22);
    assert_eq!(call(&mut t, init, 0, 0, 1), -22);
    assert_eq!(call(&mut t, init, 0, 5, 0), -22);
    let admin = open(&mut t, init);
    assert_eq!(call(&mut t, init, admin, 1, 1), -22);
    assert_eq!(call(&mut t, init, admin, 4, 1), -22);
}
#[test]
fn keyboard_init_self_unknown_baseline_busy_and_current_view_duplicate() {
    let (mut t, init, _) = fixture();
    let admin = open(&mut t, init);
    let view = call(&mut t, init, admin, 1, 0);
    assert!(view > 0);
    assert_eq!(call(&mut t, init, view as u64, 3, 0), -11);
    baseline(&mut t);
    let read = call(&mut t, init, view as u64, 3, 0);
    assert!(read > 0);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    assert_eq!(call(&mut t, init, view as u64, 3, 0), -11);
    assert!(duplicate(&mut t, init, view as u64, RIGHT_READ).is_ok());
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}
#[test]
fn keyboard_child_has_no_view_before_enrollment_and_guessed_handle_refuses() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    assert_eq!(call(&mut t, child, admin, 3, 0), -9);
    assert_eq!(t.entries[child].handles.live_count(), 0);
    let (view, _, _) = active(&mut t, init, admin, child);
    assert_eq!(call(&mut t, init, view, 3, 0), -9);
    // Even a mistakenly inserted object with the child's full identity is invalid here.
    let object = t.entries[child].handles.lookup(view).unwrap().object;
    let foreign = t.entries[init].handles.insert(object, RIGHT_READ).unwrap();
    assert_eq!(call(&mut t, init, foreign, 3, 0), -9);
    assert_eq!(duplicate(&mut t, init, foreign, RIGHT_READ), Err(-9));
}
#[test]
fn self_designation_ap_and_stopped_caller_refused_unchanged() {
    let (mut t, init, _) = fixture();
    let admin = open(&mut t, init);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    for stop in [
        StopState::Requested,
        StopState::Observed,
        StopState::Departed,
    ] {
        t.entries[init].stop = stop;
        assert_eq!(
            call(&mut t, init, admin, KEYBOARD_DESIGNATE_SELF, 0),
            ERROR_AGAIN
        );
        assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
    }
    t.entries[init].stop = StopState::Active;
    t.entries[init].cpu_owner = Some(CpuClaim { cpu: 1, epoch: 2 });
    assert_eq!(
        call(&mut t, init, admin, KEYBOARD_DESIGNATE_SELF, 0),
        ERROR_AGAIN
    );
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}
#[test]
fn keyboard_table_full_preserves_old_owner_and_queue() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, _, _) = active(&mut t, init, admin, child);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    while t.entries[child].handles.has_free_slot() {
        t.entries[child].handles.insert(Object::Console, 0).unwrap();
    }
    let pid = t.entries[init].pid;
    let owner = t.entries[child].pid;
    let a = t.keyboard.as_mut().unwrap();
    let d = a.seat.prepare_designation(pid, owner).unwrap();
    assert_eq!(
        install_designation(a, &mut t.entries[child].handles, pid, d),
        Err(-24)
    );
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
    assert_eq!(duplicate(&mut t, child, view, RIGHT_READ), Err(-24));
    assert_eq!(t.entries[child].handles.live_count(), MAX_HANDLES);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}
#[test]
fn keyboard_read_zero_and_stale_close_never_keep_or_retire_successor() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, read, old) = active(&mut t, init, admin, child);
    let zero = duplicate(&mut t, child, read, 0).unwrap();
    close(&mut t, child, read);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), None);
    assert_eq!(duplicate(&mut t, child, zero, 0), Err(-9));
    assert_eq!(duplicate(&mut t, child, view, RIGHT_READ), Err(-9));
    assert_eq!(call(&mut t, child, view, 3, 0), -9);
    let (_, successor_read, successor) = active(&mut t, init, admin, child);
    assert_ne!(old, successor);
    close(&mut t, child, zero);
    assert_eq!(
        t.keyboard.as_ref().unwrap().seat.readiness().unwrap().lease,
        successor
    );
    let copy = duplicate(&mut t, child, successor_read, RIGHT_READ).unwrap();
    assert_eq!(call(&mut t, init, admin, 4, 0), 0);
    let (_, _, newest) = active(&mut t, init, admin, child);
    close(&mut t, child, copy);
    close(&mut t, child, successor_read);
    assert_eq!(
        t.keyboard.as_ref().unwrap().seat.readiness().unwrap().lease,
        newest
    );
}
#[test]
fn keyboard_final_write_admin_close_and_init_exit_retire_authority() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let admin_copy = duplicate(&mut t, init, admin, RIGHT_WRITE).unwrap();
    let zero = duplicate(&mut t, init, admin, 0).unwrap();
    let (view, _, _) = active(&mut t, init, admin, child);
    close(&mut t, init, admin);
    assert!(t.keyboard.as_ref().unwrap().seat.readiness().is_some());
    close(&mut t, init, admin_copy);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), None);
    assert_eq!(duplicate(&mut t, init, zero, 0), Err(-9));
    let admin = open(&mut t, init);
    assert_eq!(call(&mut t, child, view, 3, 0), -9);
    let (view, _, _) = active(&mut t, init, admin, child);
    t.entries[init].cpu_owner = None;
    t.entries[init].state = ProcessState::Exited;
    t.release(init);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), None);
    assert_eq!(call(&mut t, child, view, 3, 0), -9);
    let replacement = t.claim(0, 0).unwrap();
    t.entries[replacement].state = ProcessState::Runnable;
    assert_eq!(call(&mut t, replacement, 0, 0, 0), -1);
}
#[test]
fn created_child_abort_rewind_clears_keyboard_designation() {
    let (mut t, init, child) = fixture();
    t.entries[child].state = ProcessState::Created;
    let pid = t.entries[child].pid;
    let init_pid = t.entries[init].pid;
    // Deliberate tentative enrollment through the real Seat, even though public
    // public enrollment has no child operation. Rollback must retire it before PID reuse.
    let a = t.keyboard.as_mut().unwrap();
    let designation = a.seat.prepare_designation(init_pid, pid).unwrap();
    a.seat.commit_designation(init_pid, designation).unwrap();
    let view = t.entries[child]
        .handles
        .insert(
            Object::KeyboardControl(Control::Claim(designation)),
            RIGHT_READ,
        )
        .unwrap();
    assert_eq!(t.begin_created_abort(pid), child);
    assert_eq!(
        t.keyboard
            .as_ref()
            .unwrap()
            .seat
            .validate_designation(pid, designation),
        Err(Error::Stale),
        "abort retires before drain or unclaim"
    );
    while let Some(h) = t.entries[child].handles.take_any() {
        t.keyboard.as_mut().unwrap().release(h.object, h.rights);
    }
    t.unclaim(child);
    let reused = t.claim(init_pid, 0).unwrap();
    assert_eq!(t.entries[reused].pid, pid);
    assert_eq!(t.entries[reused].handles.live_count(), 0);
    assert!(t.entries[reused].handles.lookup(view).is_err());
    assert_eq!(
        t.keyboard
            .as_mut()
            .unwrap()
            .seat
            .prepare_claim(pid, designation),
        Err(Error::Stale)
    );
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), None);
}
#[test]
fn keyboard_owner_exit_without_read_clears_claim_eligibility() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let view = designate(&mut t, init, admin, child);
    let Object::KeyboardControl(Control::Claim(d)) =
        t.entries[child].handles.lookup(view).unwrap().object
    else {
        panic!()
    };
    t.entries[child].state = ProcessState::Exited;
    t.release(child);
    assert_eq!(
        t.keyboard
            .as_ref()
            .unwrap()
            .seat
            .validate_designation(d.owner, d),
        Err(Error::Stale)
    );
}

#[test]
fn keyboard_lease_noncopyable_through_all_spawn_paths() {
    use crate::handle::Transfer;
    use crate::object::PipeTable;
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, read, _) = active(&mut t, init, admin, child);
    let lease_before = t.keyboard.as_ref().unwrap().seat.readiness();
    let process_count = t.occupied_count();
    for (slot, value, rights) in [
        (init, admin, RIGHT_WRITE),
        (child, view, RIGHT_READ),
        (child, read, RIGHT_READ),
    ] {
        let zero = duplicate(&mut t, slot, value, 0).unwrap();
        let before = t.entries[slot].handles;
        // Legacy spawn transfers the complete source rights, including a
        // narrowed rights-zero source. Many-copy and image share the actual
        // post-copy descriptor validator used by both production entrypoints.
        for (source, requested) in [(value, rights), (value, 0), (zero, 0)] {
            assert_eq!(
                t.entries[slot].handles.legacy_spawn_transfer(source, false),
                Err(-9)
            );
            for path in ["spawn_many_copy", "spawn_image"] {
                let mut bytes = [0u8; 24];
                bytes[..8].copy_from_slice(&source.to_le_bytes());
                bytes[8..16].copy_from_slice(&u64::from(requested).to_le_bytes());
                let mut out = [Transfer::EMPTY];
                assert_eq!(
                    t.entries[slot]
                        .handles
                        .spawn_copy_transfers(&bytes, &mut out),
                    Err(-9),
                    "{path}"
                );
                assert_eq!(out, [Transfer::EMPTY]);
            }
        }
        assert_eq!(t.entries[slot].handles, before);
        assert_eq!(t.occupied_count(), process_count);
        assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), lease_before);
    }
    close(&mut t, child, read);
    assert_eq!(
        t.keyboard.as_ref().unwrap().seat.readiness(),
        None,
        "refused copies retained no READ references"
    );
    let mut pipes = PipeTable::boxed_for_test();
    let pipe = pipes.create(RIGHT_READ | RIGHT_WRITE).unwrap();
    let h = t.entries[init]
        .handles
        .insert(Object::Pipe(pipe), RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert_eq!(
        t.entries[init]
            .handles
            .legacy_spawn_transfer(h, false)
            .unwrap()
            .unwrap()
            .object,
        Object::Pipe(pipe)
    );
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&h.to_le_bytes());
    bytes[8..16].copy_from_slice(&u64::from(RIGHT_WRITE).to_le_bytes());
    let mut out = [Transfer::EMPTY];
    t.entries[init]
        .handles
        .spawn_copy_transfers(&bytes, &mut out)
        .unwrap();
    let target = t.claim(t.entries[init].pid, 0).unwrap();
    let mut installed = [0];
    t.entries[target]
        .handles
        .install_spawn_transfers(None, &[(out[0].object, out[0].rights)], &mut installed)
        .unwrap();
    pipes.retain(pipe, false, true).unwrap();
    t.entries[target].state = ProcessState::Runnable;
    assert_eq!(
        t.entries[target].handles.pipe(installed[0], RIGHT_WRITE),
        Ok(pipe)
    );
    assert_eq!(t.occupied_count(), process_count + 1);
    assert_eq!(pipes.status(pipe).unwrap().readers, 1);
    assert_eq!(pipes.status(pipe).unwrap().writers, 2);
    let closed = t.entries[target].handles.close(installed[0]).unwrap();
    pipes
        .release(
            pipe,
            closed.rights & RIGHT_READ != 0,
            closed.rights & RIGHT_WRITE != 0,
        )
        .unwrap();
    assert_eq!(pipes.status(pipe).unwrap().writers, 1);
}

#[test]
fn keyboard_repeated_same_pid_enrollment_and_revoke_stale_every_old_view() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (first, read, old) = active(&mut t, init, admin, child);
    let second = designate(&mut t, init, admin, child);
    assert_ne!(first, second);
    assert_eq!(call(&mut t, child, first, 3, 0), -9);
    assert_eq!(duplicate(&mut t, child, first, 0), Err(-9));
    assert_eq!(duplicate(&mut t, child, read, RIGHT_READ), Err(-9));
    let successor = call(&mut t, child, second, 3, 0);
    assert!(successor > 0);
    assert_ne!(
        t.keyboard.as_ref().unwrap().seat.readiness().unwrap().lease,
        old
    );
    assert_eq!(call(&mut t, init, admin, 4, 0), 0);
    assert_eq!(call(&mut t, child, second, 3, 0), -9);
    assert_eq!(duplicate(&mut t, child, second, RIGHT_READ), Err(-9));
}

#[test]
fn keyboard_missing_rights_are_permission_but_wrong_identity_is_bad_handle() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let narrow = duplicate(&mut t, init, admin, 0).unwrap();
    assert_eq!(call(&mut t, init, narrow, 1, 0), -1);
    assert_eq!(call(&mut t, init, narrow, 4, 0), -1);
    let view = designate(&mut t, init, admin, child);
    let narrow = duplicate(&mut t, child, view, 0).unwrap();
    assert_eq!(call(&mut t, child, narrow, 3, 0), -1);
    assert_eq!(duplicate(&mut t, child, narrow, RIGHT_READ), Err(-1));
    baseline(&mut t);
    let read = call(&mut t, child, view, 3, 0) as u64;
    let object = t.entries[child].handles.lookup(read).unwrap().object;
    let foreign = t.entries[init].handles.insert(object, RIGHT_READ).unwrap();
    assert_eq!(duplicate(&mut t, init, foreign, 0), Err(-9));
    assert_eq!(duplicate(&mut t, child, read, RIGHT_WRITE), Err(-1));
    for h in [admin, narrow, read] {
        assert_eq!(call(&mut t, child, h, 3, 1), -22);
    }
}

#[test]
fn keyboard_full_open_and_claim_do_not_consume_authority_or_baseline() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let view = designate(&mut t, init, admin, child);
    baseline(&mut t);
    while t.entries[child].handles.has_free_slot() {
        t.entries[child].handles.insert(Object::Console, 0).unwrap();
    }
    assert_eq!(call(&mut t, child, view, 3, 0), -24);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), None);
    let spare = t.entries[child].handles.take_any().unwrap();
    // First inserted handle was the view; reinstall its object in the now-free slot.
    assert!(matches!(
        spare.object,
        Object::KeyboardControl(Control::Claim(_))
    ));
    let other = t.entries[child].handles.take_any().unwrap();
    assert_eq!(other.object, Object::Console);
    let view = t.entries[child]
        .handles
        .insert(spare.object, spare.rights)
        .unwrap();
    assert!(call(&mut t, child, view, 3, 0) > 0);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    while t.entries[init].handles.has_free_slot() {
        t.entries[init].handles.insert(Object::Console, 0).unwrap();
    }
    assert_eq!(call(&mut t, init, 0, 0, 0), -24);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}

#[test]
fn keyboard_commit_refusal_removes_tentative_view_only() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, read, _) = active(&mut t, init, admin, child);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    let handles = t.entries[child].handles.live_count();
    let pid = t.entries[init].pid;
    let a = t.keyboard.as_mut().unwrap();
    let mut proposal = a
        .seat
        .prepare_designation(pid, t.entries[child].pid)
        .unwrap();
    proposal.generation += 1; // Not the currently prepared next generation.
    assert_eq!(
        install_designation(a, &mut t.entries[child].handles, pid, proposal),
        Err(-9)
    );
    assert_eq!(t.entries[child].handles.live_count(), handles);
    assert!(t.entries[child].handles.lookup(view).is_ok());
    assert!(t.entries[child].handles.lookup(read).is_ok());
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}

#[test]
fn keyboard_spawn_install_refusal_preserves_console_and_partial_batch() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, read, _) = active(&mut t, init, admin, child);
    let mut target = HandleTable::new(99);
    let console = target.insert(Object::Console, RIGHT_WRITE).unwrap();
    let before = target;
    for (slot, h) in [(init, admin), (child, view), (child, read)] {
        let object = t.entries[slot].handles.lookup(h).unwrap().object;
        for rights in [0, object.valid_rights()] {
            assert_eq!(
                target.install_spawn_transfers(
                    Some(console),
                    &[(Object::Console, RIGHT_WRITE), (object, rights)],
                    &mut [0; 2]
                ),
                Err(HandleError::Invalid)
            );
            assert_eq!(target, before);
        }
        let local = t.entries[slot].handles;
        assert!(local.has_bsp_authority());
        let mut zero = HandleTable::new(98);
        zero.insert(object, 0).unwrap();
        assert!(zero.has_bsp_authority());
    }
}

#[test]
fn keyboard_source_fence_does_not_renew_claim_or_admin_lifetime() {
    let (mut t, init, child) = fixture();
    let admin = open(&mut t, init);
    let (view, read, old) = active(&mut t, init, admin, child);
    t.keyboard
        .as_mut()
        .unwrap()
        .seat
        .source_fenced(crate::keyboard::LossReason::Unsupported);
    assert_eq!(call(&mut t, child, view, 3, 0), -9);
    assert_eq!(duplicate(&mut t, child, read, 0), Err(-9));
    assert_eq!(call(&mut t, init, admin, 1, 0), -11);
    t.keyboard
        .as_mut()
        .unwrap()
        .seat
        .recover_attachment()
        .unwrap();
    baseline(&mut t);
    assert_eq!(call(&mut t, child, view, 3, 0), -9);
    let (_, _, new) = active(&mut t, init, admin, child);
    assert_ne!(old, new);
    close(&mut t, child, read);
    assert_eq!(
        t.keyboard.as_ref().unwrap().seat.readiness().unwrap().lease,
        new
    );
}

#[test]
fn keyboard_unclaimed_created_direct_rewind_retires_tentative_identity() {
    let (mut t, init, child) = fixture();
    let pid = t.entries[child].pid;
    let init_pid = t.entries[init].pid;
    let a = t.keyboard.as_mut().unwrap();
    let d = a.seat.prepare_designation(init_pid, pid).unwrap();
    a.seat.commit_designation(init_pid, d).unwrap();
    // This exercises direct rewind as used by startup/exhaustion actors,
    // independently of the normal release/unclaim hook.
    t.entries[child] = Process::EMPTY;
    assert!(t.rewind_newest_pid(pid));
    let new = t.claim(init_pid, 0).unwrap();
    assert_eq!(t.entries[new].pid, pid);
    assert_eq!(
        t.keyboard
            .as_ref()
            .unwrap()
            .seat
            .validate_designation(pid, d),
        Err(Error::Stale)
    );
    assert_eq!(t.entries[new].handles.live_count(), 0);
}

#[test]
fn keyboard_noninit_ap_admin_open_reports_missing_authority() {
    let (mut t, _, child) = fixture();
    let claim = t.entries[child].claim_cpu(1);
    assert_eq!(call(&mut t, child, 0, 0, 0), -1);
    assert_eq!(t.entries[child].cpu_owner, Some(claim));
    assert_eq!(t.entries[child].handles.live_count(), 0);
}

#[test]
fn removed_child_opcode_is_invalid_without_mutating_authority() {
    let (mut t, init, _) = fixture();
    let admin = open(&mut t, init);
    let before = t.keyboard.as_ref().unwrap().seat.readiness();
    assert_eq!(call(&mut t, init, admin, 2, 0), ERROR_INVALID);
    assert_eq!(t.keyboard.as_ref().unwrap().seat.readiness(), before);
}

#[test]
fn installed_input_binds_activity_and_fences_reused_tags() {
    use crate::console_input::Source;
    let mut a = Authority::new(1);
    let mut reports = Reports::new();
    let usb = Source::usb(1, 3);
    let other = Source::usb(0, 0);
    let key = [0, 0, 4, 0, 0, 0, 0, 0];
    assert!(a.installed_report(other, Reports::new().observe(&[0; 8]), 1));
    let d = a.seat.prepare_designation(1, 2).unwrap();
    a.seat.commit_designation(1, d).unwrap();
    assert_eq!(a.seat.prepare_claim(2, d), Err(Error::NotReady));
    assert!(a.installed_report(usb, reports.observe(&key), 2));
    let lease = a.seat.prepare_claim(2, d).unwrap();
    a.seat.commit_claim(2, lease).unwrap();
    assert!(a.seat.read(2, lease).unwrap().is_some());
    for peer in [other, Source::Ps2] {
        assert!(!a.installed_report(peer, Reports::new().observe(&key), 3));
    }
    assert!(a.seat.read(2, lease).unwrap().is_none());
    assert!(!a.reconcile_installed(usb.usb_bit()));
    assert!(!a.installed_report(usb, reports.observe(&[0; 8]), 4));
    assert!(a.seat.read(2, lease).unwrap().is_some());
    assert!(a.reconcile_installed(other.usb_bit()));
    assert!(a.installed_report(usb, Reports::new().observe(&key), 5));
    assert!(a.seat.read(2, lease).is_err());
    assert!(a.seat.prepare_claim(2, d).is_err());
}

#[test]
fn installed_ps2_is_boot_scoped_and_peer_text_respects_focus() {
    use crate::console_input::Source;
    use crate::usb_keyboard::Error as Usb;
    let mut a = Authority::new(1);
    let usb = Source::usb(0, 0);
    let key = [0, 0, 5, 0, 0, 0, 0, 0];
    assert!(a.installed_report(usb, Err(Usb::ReportReserved), 1));
    assert!(!a.installed_report(usb, Err(Usb::ReportError), 2));
    assert!(a.installed_report(Source::Ps2, Reports::new().observe(&key), 3));
    assert!(a.installed_report(usb, Err(Usb::ReportReserved), 4));
    let d = a.seat.prepare_designation(1, 2).unwrap();
    a.seat.commit_designation(1, d).unwrap();
    let lease = a.seat.prepare_claim(2, d).unwrap();
    a.seat.commit_claim(2, lease).unwrap();
    assert!(!a.installed_report(usb, Err(Usb::ReportReserved), 5));
    assert!(!a.reconcile_installed(0));
    assert!(a.seat.read(2, lease).unwrap().is_some());
}
