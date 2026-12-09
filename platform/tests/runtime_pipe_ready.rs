use std::cell::{Cell, RefCell};
thread_local! {
    static RESULT: Cell<Option<i64>> = const { Cell::new(None) };
    static QUERY: Cell<i64> = const { Cell::new(0x504f4c4c0001) };
    static CALLS: RefCell<Vec<(u64,usize,u64,u64)>> = const { RefCell::new(Vec::new()) };
}
unsafe fn syscall3(number: u64, handle: u64, record: u64, direction: u64) -> i64 {
    assert_eq!(number, 21);
    if direction == 4 {
        assert_eq!((handle, record), (0, 0));
        return QUERY.with(Cell::get);
    }
    assert!(direction == 2 || direction == 3);
    let request = unsafe { std::slice::from_raw_parts(record as *const u64, 3) };
    let count = request[1] as usize;
    assert!(count <= 1024 && count > 0);
    assert_eq!(request[2], 0);
    CALLS.with(|calls| {
        calls
            .borrow_mut()
            .push((handle, count, direction, request[2]))
    });
    let result = RESULT.with(Cell::get).unwrap_or(count as i64);
    if direction == 2 && result > 0 && result <= count as i64 {
        unsafe { std::slice::from_raw_parts_mut(request[0] as *mut u8, result as usize) }
            .fill(0xa5);
    }
    result
}
#[path = "../runtime/src/pipe_ready.rs"]
mod pipe_ready;
#[test]
fn exact_poll_negotiation_refuses_old_or_unexpected_kernel_reply() {
    assert_eq!(pipe_ready::require(), Ok(()));
    for reply in [-38, -14, 0, 1, 0x504f4c4c0002] {
        QUERY.with(|value| value.set(reply));
        assert!(pipe_ready::require().is_err());
    }
}
#[test]
fn transfers_are_one_zero_timeout_poll_of_at_most_1024_bytes() {
    for length in [1, 256, 1023, 1024, 1025, 4096] {
        let mut bytes = vec![0; length];
        let count = length.min(1024);
        assert_eq!(pipe_ready::read(71, &mut bytes), Ok(count));
        assert_eq!(&bytes[..count], vec![0xa5; count]);
        assert_eq!(&bytes[count..], vec![0; length - count]);
        assert_eq!(pipe_ready::write(72, &bytes), Ok(count));
    }
    assert_eq!(CALLS.with(|calls| calls.borrow().len()), 12);
}
#[test]
fn unready_and_gone_results_return_without_retry_and_invalid_counts_refuse() {
    let mut bytes = [0; 512];
    for result in [-11, -32, -9, 0, 1, 512, 513] {
        RESULT.with(|value| value.set(Some(result)));
        let expected = if result < 0 {
            Err(result)
        } else if result > 512 {
            Err(-5)
        } else {
            Ok(result as usize)
        };
        assert_eq!(pipe_ready::read(71, &mut bytes), expected);
        assert_eq!(pipe_ready::write(72, &bytes), expected);
    }
    assert_eq!(CALLS.with(|calls| calls.borrow().len()), 14);
    assert!(pipe_ready::read(71, &mut []).is_err());
    assert!(pipe_ready::write(72, &[]).is_err());
    assert_eq!(CALLS.with(|calls| calls.borrow().len()), 14);
}
