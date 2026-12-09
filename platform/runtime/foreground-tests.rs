//! Host controls execute the actual foreground runtime with syscall/pipe
//! substitutions. They do not establish native fencing or restoration.
#![allow(dead_code)]
use std::{collections::VecDeque, sync::Mutex};
#[path = "src/child_endpoints.rs"]
mod child_endpoints;
#[path = "src/foreground.rs"]
mod foreground;
#[path = "src/foreground_c.rs"]
mod foreground_c;
#[path = "src/keyboard_wire.rs"]
mod keyboard_wire;
use foreground::{Client, Error, TransportError};
use keyboard_wire::{
    DataIntent, Direction, Frame, InputKind, Kind, MAX_FRAME, Provenance, Refusal,
};
pub const RIGHT_READ: u64 = 1;
pub const RIGHT_WRITE: u64 = 2;
#[derive(Default)]
struct Io {
    next: u64,
    time: u64,
    closed: Vec<u64>,
    copies: Vec<(u64, u64, u64)>,
    pipes: usize,
    fail_pipe: usize,
    input: VecDeque<Result<u8, i64>>,
    written: Vec<u8>,
}
static IO: Mutex<Io> = Mutex::new(Io {
    next: 100,
    time: 0,
    closed: Vec::new(),
    copies: Vec::new(),
    pipes: 0,
    fail_pipe: 0,
    input: VecDeque::new(),
    written: Vec::new(),
});
pub unsafe fn syscall3(call: u64, _: u64, _: u64, _: u64) -> i64 {
    assert_eq!(call, 16);
    let mut io = IO.lock().unwrap();
    io.pipes += 1;
    if io.fail_pipe == io.pipes {
        return -12;
    }
    io.next += 1;
    io.next as i64
}
pub fn duplicate(source: u64, rights: u64) -> Result<u64, i64> {
    let mut io = IO.lock().unwrap();
    io.next += 1;
    let copy = io.next;
    io.copies.push((source, rights, copy));
    Ok(copy)
}
pub fn close(handle: u64) -> Result<(), i64> {
    IO.lock().unwrap().closed.push(handle);
    Ok(())
}
pub fn ticks() -> u64 {
    IO.lock().unwrap().time
}
pub fn read_within(_: u64, out: &mut [u8], timeout: u64) -> Result<usize, i64> {
    let mut io = IO.lock().unwrap();
    match io.input.pop_front() {
        Some(Ok(byte)) => {
            out[0] = byte;
            io.time += 1;
            Ok(1)
        }
        Some(Err(code)) => {
            io.time += timeout;
            Err(code)
        }
        None => Ok(0),
    }
}
pub fn write_within(_: u64, input: &[u8], _: u64) -> Result<usize, i64> {
    IO.lock().unwrap().written.push(input[0]);
    Ok(1)
}
fn reset() {
    foreground::cancel_next_child();
    foreground::forget_probe();
    foreground::install(0, 0);
    *IO.lock().unwrap() = Io {
        next: 100,
        ..Io::default()
    };
}
fn feed(kind: Kind, lease: u64, request: u64, payload: &[u8]) {
    let frame = Frame::new(kind, 77, lease, request, payload).unwrap();
    let mut bytes = [0; MAX_FRAME];
    let n = frame.encode(&mut bytes).unwrap();
    IO.lock()
        .unwrap()
        .input
        .extend(bytes[..n].iter().map(|b| Ok(*b)));
}
fn hello(stdin: InputKind, output: bool) {
    foreground::install(10, 11);
    feed(
        Kind::Hello,
        0,
        0,
        &Provenance {
            stdin,
            stdout_terminal: output,
            stderr_terminal: false,
        }
        .encode(),
    );
}
fn sent() -> Vec<Frame> {
    let mut decoder = keyboard_wire::Decoder::new(Direction::ChildToOwner);
    IO.lock()
        .unwrap()
        .written
        .iter()
        .filter_map(|byte| decoder.push(*byte).unwrap())
        .collect()
}
#[test]
fn fresh_pair_is_one_spawn_and_own_endpoint_is_never_inherited() {
    reset();
    foreground::install(10, 11);
    let parent1 = foreground::give_next_child().unwrap();
    let copies = IO.lock().unwrap().copies.clone();
    assert_eq!(
        copies.iter().map(|c| c.1).collect::<Vec<_>>(),
        vec![RIGHT_READ, RIGHT_WRITE, RIGHT_READ, RIGHT_WRITE]
    );
    let child1 = (copies[0].2, copies[3].2);
    let parent2 = foreground::give_next_child().unwrap();
    assert!(IO.lock().unwrap().closed.contains(&child1.0));
    assert!(IO.lock().unwrap().closed.contains(&child1.1));
    let child = foreground::take_next().unwrap();
    assert_ne!(child.events, 10);
    assert_ne!(child.requests, 11);
    let ends = (child.events, child.requests);
    drop(child);
    assert!(IO.lock().unwrap().closed.contains(&ends.0));
    assert!(IO.lock().unwrap().closed.contains(&ends.1));
    assert!(foreground::take_next().is_none());
    assert_eq!(foreground::channel(), Some((10, 11)));
    for handle in [parent1.0, parent1.1, parent2.0, parent2.1] {
        close(handle).unwrap();
    }
}
#[test]
fn failed_second_pipe_and_explicit_cancel_close_only_owned_ends() {
    reset();
    IO.lock().unwrap().fail_pipe = 2;
    assert_eq!(foreground::give_next_child(), Err(-12));
    assert!(foreground::take_next().is_none());
    let io = IO.lock().unwrap();
    for handle in [101, 102, 103] {
        assert!(io.closed.contains(&handle));
    }
    drop(io);
    reset();
    let parent = foreground::give_next_child().unwrap();
    foreground::cancel_next_child();
    assert!(foreground::take_next().is_none());
    assert!(!IO.lock().unwrap().closed.contains(&parent.0));
    assert!(!IO.lock().unwrap().closed.contains(&parent.1));
    close(parent.0).unwrap();
    close(parent.1).unwrap();
}
#[test]
fn stream_data_gets_independent_keys_and_matching_release() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    feed(Kind::Key, 9, 2, b" ");
    feed(Kind::Key, 9, 2, b"queued");
    feed(Kind::Restored, 9, 3, &[]);
    let mut client = Client::connect().unwrap();
    assert_eq!(client.provenance().stdin, InputKind::Stream);
    assert!(foreground::channel().is_none());
    client.acquire(DataIntent::Data).unwrap();
    assert_eq!(client.next_key().unwrap().unwrap().as_bytes(), b" ");
    client.release().unwrap();
    assert_eq!(client.lease(), None);
    assert_eq!(
        sent().iter().map(|f| f.kind).collect::<Vec<_>>(),
        vec![Kind::Declare, Kind::Acquire, Kind::Release]
    );
}
#[test]
fn known_refusal_is_distinct_from_lost_transport_and_can_retry() {
    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Refused, 0, 2, &[Refusal::PendingInput as u8]);
    feed(Kind::Ready, 9, 3, &[]);
    feed(Kind::Restored, 9, 4, &[]);
    let mut client = Client::connect().unwrap();
    assert_eq!(
        client.acquire(DataIntent::Unused),
        Err(Error::Refused(Refusal::PendingInput))
    );
    assert!(!IO.lock().unwrap().closed.contains(&10));
    client.acquire(DataIntent::Unused).unwrap();
    client.release().unwrap();
}
#[test]
fn terminal_data_and_nonterminal_output_refuse_before_acquire() {
    for (input, output, intent, reason) in [
        (
            InputKind::Terminal,
            true,
            DataIntent::Data,
            Refusal::DataInput,
        ),
        (
            InputKind::Stream,
            false,
            DataIntent::Data,
            Refusal::NonTerminal,
        ),
    ] {
        reset();
        hello(input, output);
        feed(Kind::Declared, 0, 1, &[]);
        let mut client = Client::connect().unwrap();
        assert_eq!(client.acquire(intent), Err(Error::Refused(reason)));
        assert_eq!(sent().len(), 1);
    }
}
#[test]
fn unused_declaration_cannot_be_reversed() {
    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    let mut client = Client::connect().unwrap();
    client.declare_input(DataIntent::Unused).unwrap();
    assert_eq!(
        client.declare_input(DataIntent::Data),
        Err(Error::Refused(Refusal::DataInput))
    );
    assert_eq!(sent().len(), 1);
}
#[test]
fn stale_lease_and_wrong_request_close_endpoint_as_unknown() {
    for (kind, lease, request) in [(Kind::Ready, 8, 2), (Kind::Ready, 10, 3)] {
        reset();
        hello(InputKind::Stream, true);
        feed(Kind::Declared, 0, 1, &[]);
        feed(Kind::Ready, 9, 2, &[]);
        feed(Kind::Restored, 9, 3, &[]);
        feed(kind, lease, request, &[]);
        let mut client = Client::connect().unwrap();
        client.acquire(DataIntent::Data).unwrap();
        client.release().unwrap();
        assert!(matches!(
            client.acquire(DataIntent::Data),
            Err(Error::Unknown(TransportError::Protocol(_)))
        ));
        assert!(IO.lock().unwrap().closed.contains(&10));
        assert!(IO.lock().unwrap().closed.contains(&11));
    }
}
#[test]
fn lost_acquire_reply_is_unknown_and_never_becomes_known_refusal() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    IO.lock().unwrap().input.push_back(Err(-110));
    let mut client = Client::connect().unwrap();
    assert_eq!(
        client.acquire(DataIntent::Data),
        Err(Error::Unknown(TransportError::Timeout))
    );
}
#[test]
fn healthy_key_wait_has_no_human_think_time_deadline() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    IO.lock().unwrap().input.extend([Err(-110), Err(-110)]);
    feed(Kind::Key, 9, 2, b"q");
    feed(Kind::Restored, 9, 3, &[]);
    let mut client = Client::connect().unwrap();
    client.acquire(DataIntent::Data).unwrap();
    assert_eq!(client.next_key().unwrap().unwrap().as_bytes(), b"q");
    client.release().unwrap();
}
#[test]
fn partial_key_frame_has_protocol_deadline_after_human_wait_ends() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    let key = Frame::new(Kind::Key, 77, 9, 2, b"q").unwrap();
    let mut bytes = [0; MAX_FRAME];
    let n = key.encode(&mut bytes).unwrap();
    IO.lock().unwrap().input.push_back(Ok(bytes[0]));
    IO.lock().unwrap().input.push_back(Err(-110));
    IO.lock()
        .unwrap()
        .input
        .extend(bytes[1..n].iter().map(|b| Ok(*b)));
    let mut client = Client::connect().unwrap();
    client.acquire(DataIntent::Data).unwrap();
    assert_eq!(
        client.next_key(),
        Err(Error::Unknown(TransportError::Timeout))
    );
}
#[test]
fn refusal_to_restore_is_unknown_mode_and_closes_endpoint() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    feed(Kind::Refused, 9, 3, &[Refusal::Stale as u8]);
    let mut client = Client::connect().unwrap();
    client.acquire(DataIntent::Data).unwrap();
    assert!(matches!(client.release(), Err(Error::Unknown(_))));
    assert!(IO.lock().unwrap().closed.contains(&10));
}
#[test]
fn delayed_ready_cannot_acknowledge_restoration() {
    reset();
    hello(InputKind::Stream, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    feed(Kind::Ready, 9, 3, &[]);
    let mut client = Client::connect().unwrap();
    client.acquire(DataIntent::Data).unwrap();
    assert!(matches!(
        client.release(),
        Err(Error::Unknown(TransportError::Protocol(_)))
    ));
}
#[test]
fn stdin_kind_without_an_endpoint_is_no_terminal_and_reads_nothing() {
    reset();
    assert_eq!(foreground::stdin_kind(), Ok(None));
    assert!(IO.lock().unwrap().closed.is_empty());
}
#[test]
fn stdin_kind_reads_the_attested_hello_once_and_connect_gets_that_client() {
    for kind in [InputKind::Terminal, InputKind::Stream] {
        reset();
        hello(kind, true);
        assert_eq!(foreground::stdin_kind(), Ok(Some(kind)));
        assert!(foreground::channel().is_none());
        // Asked again: the recorded Hello, no second read.
        assert_eq!(foreground::stdin_kind(), Ok(Some(kind)));
        // The program's own connection is the probe's: the endpoint was
        // not closed, and the conversation continues where it was.
        let client = Client::connect().unwrap();
        assert_eq!(client.provenance().stdin, kind);
        assert!(!IO.lock().unwrap().closed.contains(&10));
        // The probe itself sent the owner nothing.
        assert!(sent().is_empty());
        drop(client);
        assert!(matches!(Client::connect(), Err(Error::Unavailable)));
    }
}
#[test]
fn stdin_kind_after_the_program_connected_is_that_hello() {
    reset();
    hello(InputKind::Terminal, false);
    let client = Client::connect().unwrap();
    assert_eq!(foreground::stdin_kind(), Ok(Some(InputKind::Terminal)));
    drop(client);
}
#[test]
fn stdin_kind_with_a_broken_hello_is_an_error_not_a_stream() {
    reset();
    foreground::install(10, 11);
    feed(Kind::Declared, 0, 1, &[]);
    let first = foreground::stdin_kind();
    assert!(first.is_err());
    assert!(IO.lock().unwrap().closed.contains(&10));
    // The endpoint is gone, but a repeat ask is the same failure, never
    // the "no endpoint" answer.
    assert_eq!(foreground::stdin_kind(), first);
    assert_eq!(foreground::stdin_kind(), first);
}

#[test]
fn c_consumer_returns_actual_keys_and_requires_matching_restoration() {
    use foreground_c::{
        __absd_std_foreground_enter as enter, __absd_std_foreground_read as read,
        __absd_std_foreground_restore as restore,
    };
    reset();
    assert_eq!(enter(), -38);

    for (input, output) in [(InputKind::Stream, true), (InputKind::Terminal, false)] {
        reset();
        hello(input, output);
        assert_eq!(enter(), -95);
        assert!(sent().is_empty());
        assert_eq!(IO.lock().unwrap().closed, [10, 11]);
    }

    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Refused, 0, 2, &[Refusal::PendingInput as u8]);
    feed(Kind::Ready, 9, 3, &[]);
    feed(Kind::Key, 9, 3, b"\x1b[A");
    feed(Kind::Key, 9, 3, b"discarded");
    feed(Kind::Restored, 9, 4, &[]);
    feed(Kind::Ready, 10, 5, &[]);
    feed(Kind::Ready, 10, 6, &[]); // same correlation, wrong restoration kind
    assert_eq!(enter(), -16);
    assert_eq!(enter(), 0);
    assert_eq!(enter(), -16);
    let mut bytes = [0x55; 32];
    assert_eq!(unsafe { read(core::ptr::null_mut(), bytes.len()) }, -14);
    assert_eq!(unsafe { read(bytes.as_mut_ptr(), bytes.len() - 1) }, -22);
    assert_eq!(bytes, [0x55; 32]);
    assert_eq!(unsafe { read(bytes.as_mut_ptr(), bytes.len()) }, 3);
    assert_eq!(&bytes[..4], b"\x1b[AU");
    assert_eq!(restore(), 0);
    assert_eq!(unsafe { read(bytes.as_mut_ptr(), bytes.len()) }, -38);
    assert_eq!(enter(), 0);
    assert_eq!(restore(), -74);
    assert_eq!(restore(), -38);
    assert_eq!(IO.lock().unwrap().closed, [10, 11]);
    assert_eq!(
        sent().iter().map(|frame| frame.kind).collect::<Vec<_>>(),
        [
            Kind::Declare,
            Kind::Acquire,
            Kind::Acquire,
            Kind::Release,
            Kind::Acquire,
            Kind::Release
        ]
    );
    assert_eq!(sent()[0].payload(), &[DataIntent::Unused as u8]);

    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    feed(Kind::Ended, 9, 0, &[]);
    assert_eq!(enter(), 0);
    bytes.fill(0x55);
    assert_eq!(unsafe { read(bytes.as_mut_ptr(), bytes.len()) }, -32);
    assert_eq!(bytes, [0x55; 32]);
    assert_eq!(restore(), -38);
    assert_eq!(IO.lock().unwrap().closed, [10, 11]);
}
