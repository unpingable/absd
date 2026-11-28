use std::cell::{Cell, RefCell};
thread_local! {
    static EVENTS:RefCell<Vec<(char,u64)>>=const{RefCell::new(Vec::new())};
    static QUERY:Cell<i64>=const{Cell::new(0x4b494c4c0001)};
    static MODE:Cell<i64>=const{Cell::new(0)};
    static KILL:Cell<i64>=const{Cell::new(0)};
    static WAIT:Cell<i64>=const{Cell::new(1)};
}
fn event(kind: char, handle: u64) {
    EVENTS.with(|events| events.borrow_mut().push((kind, handle)));
}
unsafe fn syscall3(number: u64, handle: u64, mode: u64, reserved: u64) -> i64 {
    if number == 58 {
        assert_eq!((handle, mode, reserved), (0, 0, 0));
        return MODE.with(Cell::get);
    }
    assert_eq!((number, reserved), (20, 0));
    if handle == 0 {
        assert_eq!(mode, 2);
        event('Q', 0);
        QUERY.with(Cell::get)
    } else {
        assert!(mode <= 1);
        event(if mode == 1 { 'I' } else { 'S' }, handle);
        KILL.with(Cell::get)
    }
}
mod process {
    pub const IMAGE_CHILD: u64 = 1 << 63;
    pub(crate) fn wait(token: u64, nonblocking: bool, record: &mut [u64; 4]) -> i64 {
        assert!(nonblocking);
        super::event('W', token & !IMAGE_CHILD);
        *record = [91, 0, 0, 0];
        super::WAIT.with(super::Cell::get)
    }
}
#[path = "../runtime/src/construction.rs"]
mod construction;
fn reset() {
    construction::reset_for_test();
    EVENTS.with(|events| events.borrow_mut().clear());
    QUERY.with(|v| v.set(0x4b494c4c0001));
    MODE.with(|v| v.set(0));
    KILL.with(|v| v.set(0));
    WAIT.with(|v| v.set(1));
}
#[test]
fn first_refusal_stops_construction_without_an_rpc_or_hidden_child() {
    reset();
    let scope = construction::ConstructionScope::begin().unwrap();
    assert!(construction::admit().is_ok());
    construction::refused();
    assert!(construction::admit().is_err());
    assert!(scope.finish().is_none());
    assert!(construction::admit().is_ok());
    assert!(EVENTS.with(|e| e.borrow().is_empty()));
}
#[test]
fn published_failed_start_stays_owned_until_explicit_successful_reap() {
    reset();
    let scope = construction::ConstructionScope::begin().unwrap();
    assert!(construction::retain_failed_start(71, -110));
    let mut failed = scope.finish().unwrap();
    assert_eq!(failed.error(), -110);
    assert!(construction::admit().is_err());
    assert!(construction::ConstructionScope::begin().is_err());
    construction::with_end_intents(|| {
        assert_eq!(construction::kill_owned_image(61), 0);
        assert!(failed.request_end().is_ok());
        assert_eq!(construction::kill_owned_image(81), 0);
        assert!(failed.try_reap().is_err());
    })
    .unwrap();
    assert!(EVENTS.with(|e| e.borrow().iter().all(|event| event.0 != 'W')));
    WAIT.with(|v| v.set(0));
    assert_eq!(failed.try_reap(), Ok(None));
    WAIT.with(|v| v.set(-14));
    assert_eq!(failed.try_reap(), Err(-14));
    assert!(construction::pending_failed_start().is_some());
    WAIT.with(|v| v.set(1));
    assert_eq!(failed.try_reap(), Ok(Some([91, 0, 0, 0])));
    assert!(construction::pending_failed_start().is_none());
    assert!(construction::admit().is_ok());
    let events = EVENTS.with(|e| e.borrow().clone());
    assert_eq!(&events[..4], &[('Q', 0), ('I', 61), ('I', 71), ('I', 81)]);
}
#[test]
fn old_or_unbound_refusal_never_falls_through_to_synchronous_kill() {
    reset();
    for reply in [-38, 0, 1, 0x4b494c4c0002] {
        QUERY.with(|v| v.set(reply));
        assert!(construction::with_end_intents(|| panic!("unsupported intent body")).is_err());
    }
    assert!(EVENTS.with(|e| e.borrow().iter().all(|event| event.0 == 'Q')));
    QUERY.with(|v| v.set(0x4b494c4c0001));
    KILL.with(|v| v.set(-22));
    assert_eq!(
        construction::with_end_intents(|| construction::kill_owned_image(71)),
        Ok(-22)
    );
    assert!(EVENTS.with(|e| e.borrow().iter().all(|event| event.0 != 'S')));
}
#[test]
fn dropping_scope_preserves_failed_child_and_never_waits() {
    reset();
    {
        let _scope = construction::ConstructionScope::begin().unwrap();
        assert!(construction::retain_failed_start(71, -32));
    }
    assert!(EVENTS.with(|e| e.borrow().is_empty()));
    assert!(construction::admit().is_err());
    let mut failed = construction::pending_failed_start().unwrap();
    assert_eq!(failed.error(), -32);
    assert!(failed.try_reap().unwrap().is_some());
    assert!(construction::ConstructionScope::begin().is_ok());
}

#[test]
fn account_mode_distinguishes_legacy_from_closing_or_unexpected_results() {
    reset();
    for reply in [0, -38] {
        MODE.with(|v| v.set(reply));
        assert_eq!(construction::account_mode(), Ok(false));
    }
    MODE.with(|v| v.set(0x465344410001));
    assert_eq!(construction::account_mode(), Ok(true));
    for reply in [-116, -1, -22, 1, 0x465344410002] {
        MODE.with(|v| v.set(reply));
        assert!(construction::account_mode().is_err());
    }
}

#[test]
fn c_scope_and_failed_start_preserve_runtime_custody_and_nonblocking_cleanup() {
    reset();
    MODE.with(|v|v.set(0x465344410001));
    assert_eq!(construction::__absd_std_process_account_mode(),1);
    assert_eq!(construction::__absd_std_process_construction_begin(),0);
    assert_eq!(construction::__absd_std_process_construction_begin(),-11);
    assert!(construction::retain_failed_start(71,-110));
    assert_eq!(construction::__absd_std_process_construction_finish(),0);
    assert_eq!(construction::__absd_std_process_construction_finish(),-22);
    let mut failed=[0u64;2];
    assert_eq!(unsafe{construction::__absd_std_process_failed_start(&mut failed)},1);
    assert_eq!(failed,[process::IMAGE_CHILD|71,(-110i64) as u64]);
    assert_eq!(construction::__absd_std_process_construction_begin(),-11);
    assert_eq!(construction::__absd_std_process_failed_start_end(process::IMAGE_CHILD|72),-116);
    let mut stale_record=[0;4];
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|72,&mut stale_record)},-116);
    assert_eq!(construction::__absd_std_process_failed_start_end(process::IMAGE_CHILD|71),0);
    let mut outcome=[0u64;4];
    WAIT.with(|v|v.set(0));assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut outcome)},0);
    WAIT.with(|v|v.set(-14));assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut outcome)},-14);
    assert!(construction::pending_failed_start().is_some());
    WAIT.with(|v|v.set(1));assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,core::ptr::null_mut())},-22);
    assert!(construction::pending_failed_start().is_some());
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut outcome)},1);
    assert_eq!(outcome,[91,0,0,0]);
    assert_eq!(unsafe{construction::__absd_std_process_failed_start(&mut failed)},0);
    assert_eq!(failed,[0,0]);
    assert_eq!(construction::__absd_std_process_failed_start_end(process::IMAGE_CHILD|71),-116);
    assert_eq!(construction::__absd_std_process_construction_begin(),0);
    assert_eq!(construction::__absd_std_process_construction_finish(),0);
    let events=EVENTS.with(|v|v.borrow().clone());
    assert_eq!(&events[..2],&[('Q',0),('I',71)]);
    assert!(!events.iter().any(|e|e.0=='S'));
}

#[test]
fn c_finish_cannot_end_a_rust_owned_scope_or_reap_during_intent_submission() {
    reset();let scope=construction::ConstructionScope::begin().unwrap();
    assert_eq!(construction::__absd_std_process_construction_finish(),-22);
    assert!(construction::retain_failed_start(71,-32));let _=scope.finish();
    let mut record=[0;4];
    construction::with_end_intents(||{
        assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut record)},-22);
    }).unwrap();
    assert!(!EVENTS.with(|v|v.borrow().iter().any(|e|e.0=='W')));
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut record)},1);
}

#[test]
fn stale_c_failed_start_token_cannot_end_or_reap_a_successor() {
    reset();
    assert_eq!(construction::__absd_std_process_construction_begin(),0);
    assert!(construction::retain_failed_start(71,-110));
    assert_eq!(construction::__absd_std_process_construction_finish(),0);
    let mut record=[0;4];
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut record)},1);
    assert_eq!(construction::__absd_std_process_construction_begin(),0);
    assert!(construction::retain_failed_start(72,-32));
    assert_eq!(construction::__absd_std_process_construction_finish(),0);
    EVENTS.with(|v|v.borrow_mut().clear());
    assert_eq!(construction::__absd_std_process_failed_start_end(process::IMAGE_CHILD|71),-116);
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|71,&mut record)},-116);
    assert!(EVENTS.with(|v|v.borrow().is_empty()));
    assert_eq!(construction::pending_failed_start().unwrap().error(),-32);
    assert_eq!(construction::__absd_std_process_failed_start_end(process::IMAGE_CHILD|72),0);
    assert_eq!(unsafe{construction::__absd_std_process_failed_start_reap(process::IMAGE_CHILD|72,&mut record)},1);
}
