//! READ and actual wait consumer controls; no alternate readiness oracle.
use super::*;
use crate::keyboard::{KeyboardReady, Lease, LossReason};
use crate::object::PipeTable;
use crate::readable_wait::{self, POLL, ReadWait};
use crate::usb_keyboard::Reports;

struct Fixture {
    table: std::boxed::Box<ProcessTable>,
    init: usize,
    owner: usize,
    admin: u64,
    view: u64,
    read: u64,
    reports: Reports,
}
impl Fixture {
    fn new(claim: bool) -> Self {
        let mut table = ProcessTable::boxed_for_test();
        let init = table.claim(0, 0).unwrap();
        let pid = table.entries[init].pid;
        table.register_keyboard_init(pid);
        table.entries[init].state = ProcessState::Running;
        let owner = table.claim(pid, 0).unwrap();
        table.entries[owner].state = ProcessState::Running;
        let admin = call(&mut table, init, 0, KEYBOARD_OPEN_ADMIN, 0) as u64;
        let a = table.keyboard.as_mut().unwrap();
        let d = a
            .seat
            .prepare_designation(pid, table.entries[owner].pid)
            .unwrap();
        let view = install_designation(a, &mut table.entries[owner].handles, pid, d).unwrap();
        let mut f = Self {
            table,
            init,
            owner,
            admin,
            view,
            read: 0,
            reports: Reports::new(),
        };
        if claim {
            f.report([0; 8]);
            f.claim();
        }
        f
    }
    fn pid(&self) -> u64 {
        self.table.entries[self.owner].pid
    }
    fn claim(&mut self) {
        let h = call(&mut self.table, self.owner, self.view, KEYBOARD_CLAIM, 0);
        assert!(h > 0, "{h}");
        self.read = h as u64;
    }
    fn report(&mut self, bytes: [u8; 8]) {
        let r = self.reports.observe(&bytes).unwrap();
        self.table
            .keyboard
            .as_mut()
            .unwrap()
            .seat
            .observe(r, 23)
            .unwrap();
    }
    fn ready(&self) -> KeyboardReady {
        self.table
            .keyboard
            .as_ref()
            .unwrap()
            .seat
            .readiness()
            .unwrap_or(KeyboardReady::NONE)
    }
    fn lease(&self) -> Lease {
        let Object::KeyboardRead(l) = self.table.entries[self.owner]
            .handles
            .lookup(self.read)
            .unwrap()
            .object
        else {
            panic!()
        };
        l
    }
    fn read(&mut self, length: u64) -> (i64, std::vec::Vec<u8>) {
        let mut bytes = std::vec::Vec::new();
        let pid = self.pid();
        let n = read_with(
            &mut self.table,
            pid,
            self.read,
            length,
            |_| Ok(()),
            |v| {
                bytes.extend_from_slice(v);
                Ok(())
            },
        );
        (n, bytes)
    }
    fn idle(&mut self) {
        assert_eq!(self.read(64).0, 64);
    }
    fn wait(&self, values: &[u64], timeout: u64) -> ReadWait {
        ReadWait::capture(values, timeout, 0).unwrap()
    }
    fn poll(&self, w: &ReadWait, pipes: &PipeTable) -> Result<Option<u64>, i64> {
        w.poll(
            &self.table.entries[self.owner].handles,
            pipes,
            false,
            self.pid(),
            &self.ready(),
        )
    }
    fn arm(&mut self) -> ReadWait {
        let w = self.wait(&[self.read], 0);
        let k = self.ready();
        assert_eq!(
            w.register(
                &mut self.table.entries[self.owner],
                &PipeTable::boxed_for_test(),
                false,
                &k
            ),
            Ok(None)
        );
        w
    }
}

// Break: consume-before-copy or truncated record copy.
#[test]
fn read_transaction_preserves_queue_on_range_or_copy_failure() {
    let mut f = Fixture::new(true);
    let pid = f.pid();
    assert_eq!(
        read_with(
            &mut f.table,
            pid,
            f.read,
            256,
            |n| {
                assert_eq!(n, 256);
                Err(-14)
            },
            |_| panic!("invalid range copied")
        ),
        -14
    );
    assert_eq!(f.ready().queued, 1);
    let mut touched = false;
    assert_eq!(
        read_with(
            &mut f.table,
            pid,
            f.read,
            64,
            |_| Ok(()),
            |bytes| {
                touched = !bytes.is_empty(); // A late copy failure may have written a prefix.
                Err(-14)
            }
        ),
        -14
    );
    assert!(touched);
    assert_eq!(f.ready().queued, 1);
    let (n, b) = f.read(256);
    assert_eq!(n, 64);
    assert_eq!(b.len(), 64);
    assert_eq!(f.ready().queued, 0);
    assert_eq!(f.read(64).0, -11);
}
#[test]
fn read_returns_one_through_four_whole_records() {
    for records in 1..=4 {
        let mut f = Fixture::new(true);
        f.report([0, 0, 4, 5, 6, 0, 0, 0]);
        let (n, b) = f.read(records * 64);
        assert_eq!(n, records as i64 * 64);
        assert_eq!(b.len(), records as usize * 64);
        for chunk in b.as_chunks::<64>().0 {
            assert!(absd_abi::keyboard::Record::from_bytes(*chunk).is_ok());
        }
        assert_eq!(f.ready().queued, 4 - records as usize);
    }
}
#[test]
fn read_checks_shape_full_identity_owner_and_rights() {
    let mut f = Fixture::new(true);
    let pid = f.pid();
    for n in [0, 1, 63, 65, 127, 255, 257, 320, u64::MAX] {
        assert_eq!(f.read(n).0, -22);
    }
    let read = f.read;
    assert_eq!(
        read_with(
            &mut f.table,
            pid,
            read + 0x100,
            64,
            |_| panic!(),
            |_| panic!()
        ),
        -9
    );
    let lease = f.lease();
    let wrong = f.table.entries[f.init]
        .handles
        .insert(Object::KeyboardRead(lease), RIGHT_READ)
        .unwrap();
    let init_pid = f.table.entries[f.init].pid;
    assert_eq!(
        read_with(
            &mut f.table,
            init_pid,
            wrong,
            64,
            |_| panic!(),
            |_| panic!()
        ),
        -9
    );
    let zero = f.table.entries[f.owner]
        .handles
        .insert(Object::KeyboardRead(lease), 0)
        .unwrap();
    assert_eq!(
        read_with(&mut f.table, pid, zero, 64, |_| panic!(), |_| panic!()),
        -1
    );
    assert_eq!(call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0), 0);
    assert_eq!(f.read(64).0, -9);
}
#[test]
fn keyboard_wait_ready_idle_duplicates_and_whole_set_validation() {
    let mut f = Fixture::new(true);
    let mut pipes = PipeTable::boxed_for_test();
    assert_eq!(
        f.poll(&f.wait(&[f.read, f.read], POLL), &pipes),
        Ok(Some(3))
    );
    f.idle();
    assert_eq!(f.poll(&f.wait(&[f.read], 0), &pipes), Ok(None));
    let id = pipes.create(RIGHT_WRITE).unwrap();
    pipes.retain(id, true, false).unwrap();
    pipes.write(id, b"p").unwrap();
    let ph = f.table.entries[f.owner]
        .handles
        .insert(Object::Pipe(id), RIGHT_READ)
        .unwrap();
    let no_read = f.table.entries[f.owner]
        .handles
        .insert(Object::KeyboardRead(f.lease()), 0)
        .unwrap();
    assert_eq!(f.poll(&f.wait(&[no_read], POLL), &pipes), Err(-1));
    assert_eq!(call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0), 0);
    for values in [[ph, f.read], [f.read, ph]] {
        assert_eq!(f.poll(&f.wait(&values, POLL), &pipes), Err(-9));
    }
}
#[test]
fn keyboard_wait_rechecks_report_and_revocation_across_registration() {
    for revoke in [false, true] {
        let mut f = Fixture::new(true);
        f.idle();
        let w = f.wait(&[f.read], 0);
        if revoke {
            assert_eq!(call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0), 0);
        } else {
            f.report([0, 0, 4, 0, 0, 0, 0, 0]);
        }
        let k = f.ready();
        assert_eq!(
            w.register(
                &mut f.table.entries[f.owner],
                &PipeTable::boxed_for_test(),
                false,
                &k
            ),
            if revoke { Err(-9) } else { Ok(Some(1)) }
        );
        assert_eq!(f.table.entries[f.owner].wait_readable, None);
    }
}
#[test]
fn armed_keyboard_wait_fence_close_revoke_and_stopped_completion() {
    for cut in 0..3 {
        let mut f = Fixture::new(true);
        f.idle();
        f.arm();
        match cut {
            0 => {
                f.table.entries[f.owner].handles.close(f.read).unwrap();
            }
            1 => {
                call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0);
            }
            _ => f
                .table
                .keyboard
                .as_mut()
                .unwrap()
                .seat
                .source_fenced(LossReason::Malformed),
        }
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &PipeTable::boxed_for_test(),
                false,
                &f.ready()
            ),
            Some(-9)
        );
        f.table.entries[f.owner].stop = StopState::Requested;
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &PipeTable::boxed_for_test(),
                false,
                &f.ready()
            ),
            None
        );
        f.table.entries[f.owner].stop = StopState::Active;
        f.table.entries[f.owner].clear_wait();
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &PipeTable::boxed_for_test(),
                false,
                &f.ready()
            ),
            None
        );
    }
}
#[test]
fn live_keyboard_indefinite_wait_keeps_boot_alive() {
    let mut f = Fixture::new(true);
    f.idle();
    let w = f.arm();
    assert!(w.has_live_input(&f.table.entries[f.owner].handles, f.pid(), &f.ready()));
    // A finite or poll wait has no indefinite input liveness claim.
    for timeout in [1, POLL] {
        assert!(!f.wait(&[f.read], timeout).has_live_input(
            &f.table.entries[f.owner].handles,
            f.pid(),
            &f.ready()
        ));
    }
}
#[test]
fn retired_or_unowned_keyboard_wait_does_not_keep_boot_alive() {
    let mut f = Fixture::new(true);
    f.idle();
    let w = f.arm();
    let k = f.ready();
    let failed_source = KeyboardReady {
        source_live: false,
        ..k
    };
    assert!(!w.has_live_input(&f.table.entries[f.owner].handles, f.pid(), &failed_source));
    assert!(!w.has_live_input(&f.table.entries[f.owner].handles, f.pid() + 1, &k));
    let zero = f.table.entries[f.owner]
        .handles
        .insert(Object::KeyboardRead(f.lease()), 0)
        .unwrap();
    assert!(
        !f.wait(&[zero], 0)
            .has_live_input(&f.table.entries[f.owner].handles, f.pid(), &k)
    );
    f.table
        .keyboard
        .as_mut()
        .unwrap()
        .seat
        .source_fenced(LossReason::Unsupported);
    assert_eq!(
        readable_wait::completion(
            &f.table.entries[f.owner],
            &PipeTable::boxed_for_test(),
            false,
            &f.ready()
        ),
        Some(-9)
    );
    assert!(!w.has_live_input(&f.table.entries[f.owner].handles, f.pid(), &f.ready()));
    f.table.entries[f.owner].handles.close(f.read).unwrap();
    assert!(!w.has_live_input(&f.table.entries[f.owner].handles, f.pid(), &k));
}
#[test]
fn silent_keyboard_claim_refuses_until_an_observed_report() {
    let mut f = Fixture::new(false);
    assert_eq!(call(&mut f.table, f.owner, f.view, KEYBOARD_CLAIM, 0), -11);
    f.report([0, 0, 4, 0, 0, 0, 0, 0]);
    f.claim();
    let (_, bytes) = f.read(64);
    let record = absd_abi::keyboard::Record::from_bytes(bytes.try_into().unwrap()).unwrap();
    let absd_abi::keyboard::Event::Sync(b) = record.event() else {
        panic!()
    };
    assert_eq!(b.keys[0], 4);
    f.report([0, 0, 4, 5, 0, 0, 0, 0]);
    let (n, bytes) = f.read(64);
    assert_eq!(n, 64);
    assert!(matches!(
        absd_abi::keyboard::Record::from_bytes(bytes.try_into().unwrap())
            .unwrap()
            .event(),
        absd_abi::keyboard::Event::Press { usage: 5, .. }
    ));
}

// Break: event focus still enqueues text, or bypasses physical/Caps updates.
#[test]
fn observed_reports_route_exclusively_and_keep_physical_caps_baseline() {
    let mut f = Fixture::new(false);
    let a = f.table.keyboard.as_mut().unwrap();
    assert!(a.observe(f.reports.observe(&[0; 8]), 0));
    f.claim();
    let a = f.table.keyboard.as_mut().unwrap();
    assert!(a.seat.take_text_purge());
    assert!(!a.seat.take_text_purge());
    assert!(!a.observe(f.reports.observe(&[0, 0, 0x39, 0, 0, 0, 0, 0]), 1));
    assert!(!a.observe(f.reports.observe(&[0; 8]), 2));
    assert!(!a.observe(f.reports.observe(&[0, 0, 4, 0, 0, 0, 0, 0]), 3));
    assert_eq!(a.seat.readiness().unwrap().queued, 4);
    assert_eq!(call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0), 0);
    let a = f.table.keyboard.as_mut().unwrap();
    assert!(a.seat.take_text_purge());
    let r = f.reports.observe(&[0, 0, 4, 5, 0, 0, 0, 0]).unwrap();
    assert_eq!(r.text.bytes(), b"B");
    assert!(a.observe(Ok(r), 4));
    assert!(!a.observe(f.reports.observe(&[0, 0, 1, 0, 0, 0, 0, 0]), 5));
}
#[test]
fn console_readiness_republished_after_keyboard_purge() {
    use crate::console_input::{Input, Source};
    use core::sync::atomic::{AtomicBool, Ordering};
    for serial_before in [false, true] {
        let mut f = Fixture::new(false);
        let mut input = Input::new();
        let level = AtomicBool::new(false);
        let console = f.table.entries[f.owner]
            .handles
            .insert(Object::Console, RIGHT_READ)
            .unwrap();
        let w = f.wait(&[console], 0);
        let pipes = PipeTable::boxed_for_test();
        let k = f.ready();
        assert_eq!(
            w.register(
                &mut f.table.entries[f.owner],
                &pipes,
                level.load(Ordering::Acquire),
                &k
            ),
            Ok(None)
        );
        input.push(Source::Keyboard, b'k');
        if serial_before {
            input.push(Source::Serial, b's');
        }
        level.store(true, Ordering::Release);
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &pipes,
                level.load(Ordering::Acquire),
                &f.ready()
            ),
            Some(1)
        );
        f.report([0; 8]);
        f.claim();
        if f.table.keyboard.as_mut().unwrap().seat.take_text_purge() {
            input.purge_keyboard_and_publish(&level);
        }
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &pipes,
                level.load(Ordering::Acquire),
                &f.ready()
            ),
            if serial_before { Some(1) } else { None }
        );
        if !serial_before {
            input.push(Source::Serial, b's');
            level.store(true, Ordering::Release);
        }
        assert_eq!(
            readable_wait::completion(
                &f.table.entries[f.owner],
                &pipes,
                level.load(Ordering::Acquire),
                &f.ready()
            ),
            Some(1)
        );
        let mut bytes = [0; 8];
        assert_eq!(input.take(&mut bytes), 1);
        assert_eq!(bytes[0], b's');
        // A delivered completion is retired, never recalled by another cut.
        f.table.entries[f.owner].clear_wait();
        f.table.entries[f.owner].state = ProcessState::Runnable;
        assert_eq!(call(&mut f.table, f.init, f.admin, KEYBOARD_REVOKE, 0), 0);
        assert_eq!(
            readable_wait::completion(&f.table.entries[f.owner], &pipes, false, &f.ready()),
            None
        );
    }
}
#[test]
fn terminal_source_and_recovery_never_restore_old_eligibility() {
    let mut f = Fixture::new(true);
    let old_read = f.read;
    f.table.keyboard.as_mut().unwrap().seat.take_text_purge();
    let a = f.table.keyboard.as_mut().unwrap();
    a.seat.source_fenced(LossReason::Unsupported);
    assert!(a.seat.take_text_purge());
    assert!(!a.observe(f.reports.observe(&[0, 0, 4, 0, 0, 0, 0, 0]), 1));
    a.seat.recover_attachment().unwrap();
    assert_eq!(call(&mut f.table, f.owner, f.view, KEYBOARD_CLAIM, 0), -9);
    assert_eq!(f.read(64).0, -9);
    let init_pid = f.table.entries[f.init].pid;
    let owner = f.pid();
    let a = f.table.keyboard.as_mut().unwrap();
    let d = a.seat.prepare_designation(init_pid, owner).unwrap();
    f.view = install_designation(a, &mut f.table.entries[f.owner].handles, init_pid, d).unwrap();
    assert_eq!(call(&mut f.table, f.owner, f.view, KEYBOARD_CLAIM, 0), -11);
    f.reports.fence();
    let r = f.reports.observe(&[0; 8]);
    assert!(f.table.keyboard.as_mut().unwrap().observe(r, 3));
    f.claim();
    assert!(f.table.keyboard.as_mut().unwrap().seat.take_text_purge());
    // Closing a retired alias after a successor claim cannot purge its text route.
    let old = f.table.entries[f.owner].handles.close(old_read).unwrap();
    f.table
        .keyboard
        .as_mut()
        .unwrap()
        .release(old.object, old.rights);
    assert!(!f.table.keyboard.as_mut().unwrap().seat.take_text_purge());
    assert_eq!(f.read(64).0, 64);
}

#[test]
fn keyboard_read_rejects_nonzero_timeout() {
    for timeout in [1, 10, u64::MAX] {
        assert_eq!(read_shape(64, timeout), Err(-22));
    }
    assert_eq!(read_shape(64, 0), Ok(()));
}

#[test]
fn revoke_without_designation_still_cuts_pending_keyboard_text() {
    let mut a = Authority::new(1);
    a.seat.retire(RetireReason::Revoke);
    assert!(a.seat.take_text_purge());
    assert!(!a.seat.take_text_purge());
}

#[test]
fn keyboard_liveness_mixed_set_preserves_console_and_pipe_rules() {
    let mut f = Fixture::new(true);
    f.idle();
    let mut pipes = PipeTable::boxed_for_test();
    let id = pipes.create(RIGHT_WRITE).unwrap();
    let pipe = f.table.entries[f.owner]
        .handles
        .insert(Object::Pipe(id), RIGHT_READ)
        .unwrap();
    let handles = &f.table.entries[f.owner].handles;
    assert!(
        !f.wait(&[pipe], 0)
            .has_live_input(handles, f.pid(), &f.ready())
    );
    assert!(
        f.wait(&[pipe, f.read], 0)
            .has_live_input(handles, f.pid(), &f.ready())
    );
    f.table
        .keyboard
        .as_mut()
        .unwrap()
        .seat
        .source_fenced(LossReason::Malformed);
    assert!(!f.wait(&[pipe, f.read], 0).has_live_input(
        &f.table.entries[f.owner].handles,
        f.pid(),
        &f.ready()
    ));
    let console = f.table.entries[f.owner]
        .handles
        .insert(Object::Console, RIGHT_READ)
        .unwrap();
    assert!(f.wait(&[pipe, f.read, console], 0).has_live_input(
        &f.table.entries[f.owner].handles,
        f.pid(),
        &f.ready()
    ));
}

#[test]
fn report_arrival_after_arming_and_cpu_departure_completes_once() {
    let mut f = Fixture::new(true);
    f.idle();
    f.arm();
    f.table.entries[f.owner].cpu_owner = Some(crate::process::CpuClaim { cpu: 0, epoch: 1 });
    f.report([0, 0, 4, 0, 0, 0, 0, 0]);
    assert_eq!(
        readable_wait::completion(
            &f.table.entries[f.owner],
            &PipeTable::boxed_for_test(),
            false,
            &f.ready()
        ),
        None
    );
    f.table.entries[f.owner].cpu_owner = None;
    assert_eq!(
        readable_wait::completion(
            &f.table.entries[f.owner],
            &PipeTable::boxed_for_test(),
            false,
            &f.ready()
        ),
        Some(1)
    );
    f.table.entries[f.owner].clear_wait();
    f.table.entries[f.owner].state = ProcessState::Runnable;
    assert_eq!(
        readable_wait::completion(
            &f.table.entries[f.owner],
            &PipeTable::boxed_for_test(),
            false,
            &f.ready()
        ),
        None
    );
    assert_eq!(f.read(64).0, 64);
}

#[test]
fn final_read_close_retires_armed_wait_and_requests_one_purge() {
    let mut f = Fixture::new(true);
    f.idle();
    let w = f.arm();
    f.table.keyboard.as_mut().unwrap().seat.take_text_purge();
    let h = f.table.entries[f.owner].handles.close(f.read).unwrap();
    f.table
        .keyboard
        .as_mut()
        .unwrap()
        .release(h.object, h.rights);
    assert!(f.table.keyboard.as_mut().unwrap().seat.take_text_purge());
    assert_eq!(
        readable_wait::completion(
            &f.table.entries[f.owner],
            &PipeTable::boxed_for_test(),
            false,
            &f.ready()
        ),
        Some(-9)
    );
    assert!(!w.has_live_input(&f.table.entries[f.owner].handles, f.pid(), &f.ready()));
    f.table
        .keyboard
        .as_mut()
        .unwrap()
        .release(h.object, h.rights);
    assert!(!f.table.keyboard.as_mut().unwrap().seat.take_text_purge());
}

#[test]
fn malformed_oem_reports_keep_stock_text_but_never_publish_event_edges() {
    use absd_abi::keyboard::{Event, Record};
    let reports = [
        ([0, 0x99, 4, 0, 0, 0, 0, 0], LossReason::Malformed),
        ([0, 0, 4, 0xa5, 0, 0, 0, 0], LossReason::Unsupported),
    ];
    for (bytes, reason) in reports {
        let mut stock = Fixture::new(false);
        let observation = stock.reports.observe(&bytes);
        assert!(observation.is_err());
        assert!(
            stock
                .table
                .keyboard
                .as_mut()
                .unwrap()
                .observe(observation, 1)
        );
        assert_eq!(stock.reports.translate(&bytes).unwrap().bytes(), b"a");
        assert_eq!(stock.reports.unmapped, u64::from(bytes[3] == 0xa5));
        let mut events = Fixture::new(true);
        events.idle();
        let observation = events.reports.observe(&bytes);
        assert!(observation.is_err());
        assert!(
            !events
                .table
                .keyboard
                .as_mut()
                .unwrap()
                .observe(observation, 1)
        );
        let (n, bytes) = events.read(256);
        assert_eq!(n, 64, "malformed report must only publish loss");
        assert!(
            matches!(Record::from_bytes(bytes.try_into().unwrap()).unwrap().event(),
                        Event::Lost { baseline: None, reason: r, .. } if r == reason)
        );
        // A fresh valid state is SYNC, never an inferred edge across the gap.
        events.report([0, 0, 5, 0, 0, 0, 0, 0]);
        let (n, bytes) = events.read(256);
        assert_eq!(n, 64);
        assert!(
            matches!(Record::from_bytes(bytes.try_into().unwrap()).unwrap().event(),
                        Event::Sync(b) if b.keys[0] == 5)
        );
    }
}
