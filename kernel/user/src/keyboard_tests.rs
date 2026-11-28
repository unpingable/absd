//! Host boundary controls execute the production wrappers; only int80 is replaced.
extern crate absd_abi;
#[derive(Debug, PartialEq)]
pub enum Error {
    Invalid,
    Again,
    NotImplemented,
    Unknown(i64),
}
fn result(raw: i64) -> Result<u64, Error> {
    match raw {
        -38 => Err(Error::NotImplemented),
        -11 => Err(Error::Again),
        -22 => Err(Error::Invalid),
        n if n < 0 => Err(Error::Unknown(n)),
        n => Ok(n as u64),
    }
}
std::thread_local! {static REPLIES:std::cell::RefCell<std::collections::VecDeque<i64>>=std::cell::RefCell::new(std::collections::VecDeque::new()); static CALL:std::cell::RefCell<(i64,Vec<(u64,u64,u64,u64)>)>=std::cell::RefCell::new((0,vec![]));}
unsafe fn syscall3(n: u64, a: u64, b: u64, c: u64) -> i64 {
    CALL.with(|s| {
        let mut s = s.borrow_mut();
        s.1.push((n, a, b, c));
        REPLIES.with(|r| r.borrow_mut().pop_front()).unwrap_or(s.0)
    })
}
fn close(h: u64) -> Result<(), Error> {
    result(unsafe { syscall3(9, h, 0, 0) }).map(|_| ())
}
#[path = "keyboard.rs"]
mod keyboard;
use keyboard::*;
#[test]
fn actual_control_wrappers_preserve_arguments_and_old_kernel_refusal() {
    CALL.with(|s| s.borrow_mut().0 = 17);
    assert_eq!(keyboard_admin_open(), Ok(17));
    assert_eq!(keyboard_designate_self(8), Ok(17));
    assert_eq!(keyboard_claim(10).map(KeyboardReader::raw), Ok(17));
    CALL.with(|s| s.borrow_mut().0 = 0);
    assert_eq!(keyboard_revoke(8), Ok(()));
    CALL.with(|s| {
        assert_eq!(
            s.borrow().1,
            vec![
                (0x7fa9, 0, 0, 0),
                (0x7fa9, 8, 1, 0),
                (0x7fa9, 10, 3, 0),
                (0x7fa9, 8, 4, 0)
            ]
        )
    });
    CALL.with(|s| s.borrow_mut().0 = -38);
    assert_eq!(keyboard_admin_open(), Err(Error::NotImplemented));
    assert_eq!(
        keyboard_claim(10).map(KeyboardReader::raw),
        Err(Error::NotImplemented)
    );
    assert_eq!(keyboard_revoke(8), Err(Error::NotImplemented));
}
#[test]
fn record_reader_checks_whole_record_counts_and_bounds() {
    let r = KeyboardReader::from_raw(22);
    let mut out = [[0; 64]; 4];
    for (raw, want) in [
        (64, Ok(1)),
        (256, Ok(4)),
        (1, Err(Error::Invalid)),
        (0, Err(Error::Invalid)),
        (320, Err(Error::Invalid)),
        (-38, Err(Error::NotImplemented)),
    ] {
        CALL.with(|s| s.borrow_mut().0 = raw);
        assert_eq!(r.read_records(&mut out), want);
    }
    assert_eq!(r.read_records(&mut []), Err(Error::Invalid));
    assert_eq!(r.read_records(&mut [[0; 64]; 5]), Err(Error::Invalid));
    CALL.with(|s| {
        for &(n, h, _, len) in &s.borrow().1 {
            assert_eq!((n, h, len), (15, 22, 256));
        }
    });
}

#[test]
fn actual_init_self_enrollment_pending_claim_and_no_renewal_after_retire() {
    REPLIES.with(|r| r.borrow_mut().extend([10, 11, -11, 12, 0, 0, 0, 0]));
    let mut session = KeyboardSession::start().unwrap();
    assert!(session.reader().is_none());
    assert!(session.claim_pending());
    assert_eq!(session.try_initial_claim(), Ok(()));
    assert_eq!(session.reader().unwrap().raw(), 12);
    session.retire();
    assert!(!session.claim_pending());
    assert!(session.reader().is_none());
    assert_eq!(session.try_initial_claim(), Err(Error::Invalid));
    session.retire();
    CALL.with(|s| {
        assert_eq!(
            s.borrow().1,
            vec![
                (0x7fa9, 0, 0, 0),
                (0x7fa9, 10, 1, 0),
                (0x7fa9, 11, 3, 0),
                (0x7fa9, 11, 3, 0),
                (0x7fa9, 10, 4, 0),
                (9, 12, 0, 0),
                (9, 11, 0, 0),
                (9, 10, 0, 0)
            ]
        )
    });
}
#[test]
fn enrollment_failure_closes_only_its_acquired_handles() {
    REPLIES.with(|r| r.borrow_mut().extend([10, -38, 0]));
    assert!(matches!(
        KeyboardSession::start(),
        Err(Error::NotImplemented)
    ));
    CALL.with(|s| {
        assert_eq!(
            s.borrow().1,
            vec![(0x7fa9, 0, 0, 0), (0x7fa9, 10, 1, 0), (9, 10, 0, 0)]
        )
    });
}

#[test]
fn enrollment_scope_exit_retires_its_issued_lease() {
    REPLIES.with(|r| r.borrow_mut().extend([10, 11, 12, 0, 0, 0, 0]));
    {
        let session = KeyboardSession::start().unwrap();
        assert_eq!(session.reader().unwrap().raw(), 12);
    }
    CALL.with(|s| {
        assert_eq!(
            s.borrow().1,
            vec![
                (0x7fa9, 0, 0, 0),
                (0x7fa9, 10, 1, 0),
                (0x7fa9, 11, 3, 0),
                (0x7fa9, 10, 4, 0),
                (9, 12, 0, 0),
                (9, 11, 0, 0),
                (9, 10, 0, 0)
            ]
        )
    });
}
