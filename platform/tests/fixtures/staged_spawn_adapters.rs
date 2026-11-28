#![allow(dead_code)]
extern crate alloc;
use staged_image::{Reader, Staging};
use std::cell::RefCell;
// PRODUCTION_MODULE
#[derive(Default)]
struct State {
    remote: bool,
    fs: bool,
    open_result: i64,
    stat_result: i64,
    read_result: isize,
    kind: u32,
    size: u64,
    closes: usize,
    calls: Vec<(u64, u64, u64, u64, Vec<u64>)>,
    syscall_result: i64,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
mod fsd {
    pub struct EscrowSpawn;
    pub fn publish_loaded(_:u64,_:&EscrowSpawn)->Result<u64,i64>{panic!("legacy staging adapter has no escrow selection")}
    pub fn active() -> bool {
        super::STATE.with(|s| s.borrow().remote)
    }
}
mod storage {
    use super::STATE;
    #[derive(Default)]
    struct RawAttr {
        kind: u32,
        size: u64,
    }
    enum Backend {
        Fs(()),
        None,
    }
    fn backend() -> Backend {
        if STATE.with(|s| s.borrow().fs) {
            Backend::Fs(())
        } else {
            Backend::None
        }
    }
    unsafe fn __absd_std_fs_open(path: *const u8, length: usize, flags: u32) -> i64 {
        assert_eq!(
            unsafe { std::slice::from_raw_parts(path, length) },
            b"/bin/test"
        );
        assert_eq!(flags, 1);
        STATE.with(|s| s.borrow().open_result)
    }
    unsafe fn __absd_std_fs_fstat(handle: u64, out: *mut RawAttr) -> i64 {
        assert_eq!(handle, 17);
        STATE.with(|s| {
            let s = s.borrow();
            unsafe {
                *out = RawAttr {
                    kind: s.kind,
                    size: s.size,
                }
            };
            s.stat_result
        })
    }
    unsafe fn __absd_std_fs_read_at(
        handle: u64,
        offset: u64,
        out: *mut u8,
        length: usize,
    ) -> isize {
        assert_eq!(handle, 17);
        assert_eq!(offset, 123);
        assert_eq!(length, 11);
        unsafe { *out = 91 };
        STATE.with(|s| s.borrow().read_result)
    }
    fn __absd_std_fs_close(handle: u64) -> i64 {
        assert_eq!(handle, 17);
        STATE.with(|s| s.borrow_mut().closes += 1);
        0
    }
    // PRODUCTION_IMAGE_FILE
}
fn result(raw: i64) -> Result<u64, i64> {
    if raw < 0 { Err(raw) } else { Ok(raw as u64) }
}
unsafe fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let pointer_words = if number == 48 {
        5
    } else if number == 49 {
        3
    } else {
        0
    };
    let words = if pointer_words == 0 {
        Vec::new()
    } else {
        let pointer = if number == 48 { arg0 } else { arg1 };
        unsafe { std::slice::from_raw_parts(pointer as *const u64, pointer_words).to_vec() }
    };
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.calls.push((number, arg0, arg1, arg2, words));
        s.syscall_result
    })
}
// PRODUCTION_KERNEL_ADAPTER
fn setup(remote: bool) {
    STATE.with(|s| {
        *s.borrow_mut() = State {
            remote,
            fs: !remote,
            open_result: 17,
            kind: 1,
            size: 123456,
            read_result: 11,
            ..State::default()
        }
    });
}
#[test]
fn direct_and_fsd_files_hold_one_open_object_and_close_after_read() {
    for remote in [false, true] {
        setup(remote);
        let mut file = storage::ImageFile::open(b"/bin/test").unwrap();
        assert_eq!(file.length(), 123456);
        let mut out = [0; 11];
        assert_eq!(file.read_at(123, &mut out), Ok(11));
        assert_eq!(out[0], 91);
        assert_eq!(STATE.with(|s| s.borrow().closes), 0);
        drop(file);
        assert_eq!(STATE.with(|s| s.borrow().closes), 1);
    }
}
#[test]
fn metadata_refusals_close_the_open_file() {
    for case in [0, 1, 2] {
        setup(true);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            match case {
                0 => s.stat_result = -5,
                1 => s.kind = 2,
                _ => s.size = staged_image::MAX_IMAGE_BYTES + 1,
            }
        });
        assert_eq!(
            storage::ImageFile::open(b"/bin/test").err(),
            Some(match case {
                0 => -5,
                1 => -21,
                _ => -27,
            })
        );
        assert_eq!(STATE.with(|s| s.borrow().closes), 1);
    }
}
#[test]
fn open_refusal_does_not_close_an_unowned_handle() {
    setup(true);
    STATE.with(|s| s.borrow_mut().open_result = -9);
    assert_eq!(storage::ImageFile::open(b"/bin/test").err(), Some(-9));
    assert_eq!(STATE.with(|s| s.borrow().closes), 0);
}
#[test]
fn read_refusal_is_propagated_and_file_still_closes() {
    setup(false);
    STATE.with(|s| s.borrow_mut().read_result = -5);
    let mut file = storage::ImageFile::open(b"/bin/test").unwrap();
    assert_eq!(file.read_at(123, &mut [0; 11]), Err(-5));
    drop(file);
    assert_eq!(STATE.with(|s| s.borrow().closes), 1);
}
#[test]
fn actual_syscall_adapter_encodes_fixed_records() {
    setup(true);
    STATE.with(|s| s.borrow_mut().syscall_result = 99);
    let copies = [[7, 1, 0], [8, 2, 1]];
    let mut staging = KernelStaging {
        constructed: None,
        escrow:None,
        copies: &copies,
        flags: 1 << 33,

        label: 0,
    };
    let header = [1u8; 64];
    assert_eq!(staging.begin(&header, 123456), Ok(99));
    assert_eq!(staging.load(99, 64, &header), Ok(()));
    assert_eq!(staging.commit(99), Ok(99));
    staging.abort(99);
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.calls.len(), 4);
        assert_eq!(s.calls[0].0, 48);
        assert_eq!(s.calls[0].2, 1 << 33);
        assert_eq!(s.calls[0].3, 0);
        assert_eq!(
            s.calls[0].4,
            [
                header.as_ptr() as u64,
                64,
                123456,
                copies.as_ptr() as u64,
                2
            ]
        );
        assert_eq!(s.calls[1].0, 49);
        assert_eq!(s.calls[1].1, 99);
        assert_eq!(s.calls[1].3, 0);
        assert_eq!(s.calls[1].4, vec![64, header.as_ptr() as u64, 64]);
        assert_eq!(s.calls[2], (50, 99, 0, 0, vec![]));
        assert_eq!(s.calls[3], (51, 99, 0, 0, vec![]));
    });
}

#[test]
fn syscall_refusals_propagate_as_errors() {
    setup(true);
    STATE.with(|s| s.borrow_mut().syscall_result = -1);
    let mut staging = KernelStaging {
        constructed: None,
        escrow:None,
        copies: &[],
        flags: 0,

        label: 0,
    };
    assert_eq!(staging.begin(&[0; 64], 64), Err(-1));
    assert_eq!(staging.load(99, 0, &[0; 64]), Err(-1));
    assert_eq!(staging.commit(99), Err(-1));
}
