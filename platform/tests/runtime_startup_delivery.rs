use std::cell::RefCell;
use std::collections::VecDeque;
#[derive(Default)]
struct State {
    now: u64,
    advance: u64,
    replies: VecDeque<i64>,
    calls: Vec<(usize, u64)>,
    written: Vec<u8>,
}
thread_local! {static STATE:RefCell<State>=RefCell::new(State::default());}
fn ticks() -> u64 {
    STATE.with(|state| state.borrow().now)
}
unsafe fn syscall3(number: u64, handle: u64, record: u64, direction: u64) -> i64 {
    assert_eq!((number, handle, direction), (21, 71, 1));
    let record = unsafe { std::slice::from_raw_parts(record as *const u64, 3) };
    let count = record[1] as usize;
    assert!(count > 0 && count <= 256);
    assert!(record[2] > 0);
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.calls.push((count, record[2]));
        let result = state.replies.pop_front().unwrap_or(count as i64);
        if result > 0 && result <= count as i64 {
            state.written.extend_from_slice(unsafe {
                std::slice::from_raw_parts(record[0] as *const u8, result as usize)
            });
        }
        state.now = state.now.saturating_add(state.advance);
        result
    })
}
#[path = "../runtime/src/startup_delivery.rs"]
mod startup_delivery;
#[test]
fn positive_short_writes_preserve_the_record_and_share_one_deadline() {
    let bytes: Vec<u8> = (0..700).map(|n| (n % 251) as u8).collect();
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.advance = 100;
        state.replies = [17, 31].into();
    });
    assert_eq!(startup_delivery::write(71, &bytes), 0);
    STATE.with(|state| {
        let state = state.borrow();
        assert_eq!(state.written, bytes);
        assert_eq!(state.calls[0], (256, 5000));
        for (index, (_, budget)) in state.calls.iter().enumerate() {
            assert_eq!(*budget, 5000 - index as u64 * 100);
        }
    });
}
#[test]
fn trickle_progress_cannot_restart_delivery_budget() {
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        state.advance = 1000;
        state.replies = vec![1; 10].into();
    });
    assert_eq!(startup_delivery::write(71, &[0x55; 20]), -110);
    STATE.with(|state| {
        let state = state.borrow();
        assert_eq!(state.calls.len(), 5);
        assert_eq!(state.written.len(), 5);
    });
}
#[test]
fn zero_invalid_count_and_kernel_errors_refuse_without_retry() {
    for reply in [0, 257, -32, -110] {
        STATE.with(|state| {
            *state.borrow_mut() = State {
                replies: [reply].into(),
                ..Default::default()
            };
        });
        assert_eq!(
            startup_delivery::write(71, &[0x44; 256]),
            if reply < 0 { reply } else { -5 }
        );
        assert_eq!(STATE.with(|state| state.borrow().calls.len()), 1);
    }
}
#[test]
fn overflow_or_completion_after_deadline_never_reports_success() {
    STATE.with(|state| state.borrow_mut().now = u64::MAX - 1);
    assert_eq!(startup_delivery::write(71, &[1]), -110);
    assert!(STATE.with(|state| state.borrow().calls.is_empty()));
    STATE.with(|state| {
        *state.borrow_mut() = State {
            advance: 5001,
            ..Default::default()
        };
    });
    assert_eq!(startup_delivery::write(71, &[1]), -110);
    assert_eq!(STATE.with(|state| state.borrow().written.clone()), [1]);
}
