//! Actual user startup codec, with an unused I/O shim only.
pub use absd_abi::syscall::{Outcome, SpawnHandleCopy};

#[derive(Debug)]
pub enum Error {
    Invalid,
    BrokenPipe,
}
#[derive(Clone, Copy)]
pub struct Pipe;
impl Pipe {
    pub fn from_raw(_: u64) -> Self {
        Self
    }
    pub fn read_once(self, _: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Invalid)
    }
    pub fn read_timeout(self, _: &mut [u8], _: u64) -> Result<usize, Error> {
        panic!("codec fixture does not perform pipe I/O");
    }
    pub fn write_all(self, _: &[u8]) -> Result<(), Error> {
        Err(Error::Invalid)
    }
}
fn timeout_before(_: u64) -> Result<u64, Error> {
    panic!("codec fixture does not wait on deadlines");
}
#[path = "../../user/src/broker.rs"]
mod broker;
#[test]
fn shared_keyboard_pair_encodes_and_parses() {
    assert_eq!(broker::ROLE_FOREGROUND_EVENTS, 23);
    assert_eq!(broker::ROLE_FOREGROUND_REQUESTS, 24);
    let expected = include_bytes!("../../tests/fixtures/keyboard-startup.bin");
    let mut out = [0; 128];
    let n = broker::startup_record(
        &mut out,
        &[(1, 1), (2, 2), (3, 3), (23, 4), (24, 5)],
        &[0, 0, 0, 0],
    )
    .unwrap();
    assert_eq!(&out[..n], expected);
    let parsed = broker::Startup::parse(&out[..n], 7).unwrap();
    assert_eq!(parsed.role(23, 0), Some(4));
    assert_eq!(parsed.role(24, 0), Some(5));
}
#[test]
fn partial_duplicate_aliased_unknown_pair_refuses() {
    for roles in [
        vec![(1, 1), (2, 2), (3, 3), (23, 4)],
        vec![(1, 1), (2, 2), (3, 3), (24, 4)],
        vec![(1, 1), (2, 2), (3, 3), (23, 4), (23, 5)],
        vec![(1, 1), (2, 2), (3, 3), (23, 4), (24, 4)],
        vec![(1, 1), (2, 2), (3, 3), (23, 4), (25, 5)],
    ] {
        let mut out = [0; 128];
        let n = broker::startup_record(&mut out, &roles, &[0, 0, 0, 0]).unwrap();
        assert!(
            broker::Startup::parse(&out[..n], roles.len() + 2).is_none(),
            "{roles:?}"
        );
    }
}
