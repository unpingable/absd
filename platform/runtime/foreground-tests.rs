//! Host controls execute the actual foreground runtime with syscall/pipe
//! substitutions. They do not establish native fencing or restoration.
#![allow(dead_code)]
extern crate alloc;
use std::{collections::VecDeque, sync::Mutex};
#[path = "src/child_endpoints.rs"]
mod child_endpoints;
#[path = "src/foreground.rs"]
mod foreground;
#[path = "src/foreground_c.rs"]
mod foreground_c;
#[path = "src/graphics.rs"]
mod graphics;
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
    display_info: i64,
    display_present: i64,
    events_eof: bool,
    pixels: Vec<u32>,
    pointer: Option<Result<[u8; 8], i64>>,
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
    display_info: 0,
    display_present: 0,
    events_eof: false,
    pixels: Vec::new(),
    pointer: None,
});
pub unsafe fn syscall3(call: u64, handle: u64, buffer: u64, data: u64) -> i64 {
    let mut io = IO.lock().unwrap();
    match call {
        0x7fd1 => {
            assert_eq!(handle, 701);
            if io.display_info == 0 {
                let mut info = [0u8; 48];
                info[..4].copy_from_slice(&800u32.to_le_bytes());
                info[4..8].copy_from_slice(&600u32.to_le_bytes());
                info[24..32].copy_from_slice(&1u64.to_le_bytes());
                unsafe { (buffer as *mut u8).copy_from_nonoverlapping(info.as_ptr(), info.len()) };
            }
            return io.display_info;
        }
        0x7fd2 => {
            assert_eq!(handle, 701);
            if io.display_present == 0 {
                let request = unsafe { core::slice::from_raw_parts(buffer as *const u8, 48) };
                let read = |at| u32::from_le_bytes(request[at..at + 4].try_into().unwrap()) as usize;
                let (x, y, w, h) = (read(8), read(12), read(16), read(20));
                assert!(x + w <= 800 && y + h <= 600 && w * h <= 16_384);
                if io.pixels.is_empty() {
                    io.pixels.resize(800 * 600, 0xff102040);
                }
                let tile = unsafe { core::slice::from_raw_parts(data as *const u32, w * h) };
                for row in 0..h {
                    let at = (y + row) * 800 + x;
                    io.pixels[at..at + w].copy_from_slice(&tile[row * w..(row + 1) * w]);
                }
            }
            return io.display_present;
        }
        0x7fd6 => {
            assert_eq!(handle, 701);
            return match io.pointer.take() {
                None => 0,
                Some(Err(status)) => status,
                Some(Ok(event)) => {
                    unsafe { (buffer as *mut u8).copy_from_nonoverlapping(event.as_ptr(), 8) };
                    1
                }
            };
        }
        16 => {}
        _ => panic!("unexpected syscall {call}"),
    }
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
mod fsd {
    pub fn pipe_info(_: u64) -> Result<[u64; 4], i64> {
        let io = super::IO.lock().unwrap();
        let queued = io.input.len() as u64;
        Ok([queued, 1024 - queued, 1, u64::from(!io.events_eof)])
    }
}
pub fn ticks() -> u64 {
    IO.lock().unwrap().time
}
pub const WAIT_READABLE_POLL: u64 = u64::MAX;
pub fn wait_readable(handles: &[u64], timeout: u64) -> Result<u64, i64> {
    assert_eq!(handles, &[10]);
    let mut io = IO.lock().unwrap();
    if matches!(io.input.front(), Some(Err(-110))) {
        io.input.pop_front();
        if timeout != WAIT_READABLE_POLL { io.time += timeout; }
        return if timeout == WAIT_READABLE_POLL { Ok(0) } else { Err(-110) };
    }
    Ok(1)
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

fn graphical_session() -> graphics::Session {
    reset();
    graphics::install(701, 0, 0);
    foreground::install(11, 12);
    feed(Kind::Hello, 0, 0, &Provenance {
        stdin: InputKind::Terminal, stdout_terminal: true, stderr_terminal: true,
    }.encode());
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 1, 2, &[]);
    graphics::Session::connect().unwrap()
}

#[test]
fn unavailable_graphics_fails_without_userspace_retries() {
    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Refused, 0, 2, &[Refusal::Unavailable as u8]);
    assert!(matches!(graphics::Session::connect(), Err(graphics::Stop::Failed)));
    assert_eq!(sent().iter().map(|frame| frame.kind).collect::<Vec<_>>(),
               vec![Kind::Declare, Kind::AcquireGraphics]);
}

#[test]
fn stale_present_requires_stale_grant_for_revocation_status() {
    let mut session = graphical_session();
    assert_eq!(session.size(), (800, 600));
    assert_eq!(session.present(0, 0, 1, 1, &[0]), Ok(()));
    IO.lock().unwrap().display_present = -116;
    assert_eq!(session.present(0, 0, 1, 1, &[0]).unwrap_err().status(), 2);
    IO.lock().unwrap().display_info = -116;
    assert_eq!(session.present(0, 0, 1, 1, &[0]).unwrap_err().status(), 130);
    // Preserve other present errors even when a later grant query is stale.
    IO.lock().unwrap().display_present = -22;
    assert_eq!(session.present(0, 0, 1, 1, &[0]).unwrap_err().status(), 2);
}

#[test]
fn closed_input_requires_stale_grant_for_revocation_status() {
    for (info, status) in [(0, 2), (-5, 2), (-116, 130)] {
        let mut session = graphical_session();
        assert_eq!(session.try_key(), Ok(None));
        {
            let mut io = IO.lock().unwrap();
            io.events_eof = true;
            io.display_info = info;
        }
        assert_eq!(session.try_key().unwrap_err().status(), status);
    }
}

#[test]
fn frame_scales_to_centred_integer_pixels() {
    let mut session = graphical_session();
    let logical: Vec<u32> = (1..=320 * 200).collect();
    assert_eq!(session.present_frame(320, 200, &logical), Ok(()));
    {
        let io = IO.lock().unwrap();
        for (index, &pixel) in io.pixels.iter().enumerate() {
            let (x, y) = (index % 800, index / 800);
            let expected = if (80..720).contains(&x) && (100..500).contains(&y) {
                logical[((y - 100) / 2) * 320 + (x - 80) / 2]
            } else {
                0
            };
            assert_eq!(pixel, expected, "physical pixel {x},{y}");
        }
    }
    session.set_scale_mode(graphics::ScaleMode::Native);
    assert_eq!(session.present_frame(320, 200, &logical), Ok(()));
    {
        let io = IO.lock().unwrap();
        assert_eq!(io.pixels[199 * 800 + 240], 0);
        assert_eq!(io.pixels[200 * 800 + 239], 0);
        assert_eq!(io.pixels[200 * 800 + 240], 1);
        assert_eq!(io.pixels[399 * 800 + 559], 64_000);
    }
    session.set_scale_mode(graphics::ScaleMode::IntegerFit);
    assert_eq!(session.present_frame(640, 480, &vec![7; 640 * 480]), Ok(()));
    assert_eq!(session.present_frame(801, 480, &[]), Err(graphics::Stop::Failed));
    assert_eq!(session.present_frame(320, 200, &[]), Err(graphics::Stop::Failed));
    let io = IO.lock().unwrap();
    assert_eq!(io.pixels[59 * 800 + 80], 0);
    assert_eq!(io.pixels[60 * 800 + 80], 7);
    assert_eq!(io.pixels[539 * 800 + 719], 7);
}

#[test]
fn pointer_event_and_revoked_session_use_the_same_grant() {
    let mut session = graphical_session();
    assert_eq!(session.try_pointer(), Ok(None));
    IO.lock().unwrap().pointer = Some(Ok([2, 0, 0xff, 0xff, 1, 0, 5, 0]));
    let event = session.try_pointer().unwrap().unwrap();
    assert_eq!((event.dx, event.dy, event.wheel, event.buttons), (2, -1, 1, 5));
    IO.lock().unwrap().pointer = Some(Err(-116));
    assert_eq!(session.try_pointer(), Err(graphics::Stop::Revoked));
}

#[test]
fn unavailable_pointer_does_not_stop_the_session() {
    let mut session = graphical_session();
    IO.lock().unwrap().pointer = Some(Err(2));
    assert_eq!(session.try_pointer(), Ok(None));
    IO.lock().unwrap().pointer = Some(Err(2));
    assert_eq!(
        session.poll_pointer(),
        Ok(graphics::PointerPoll::Unavailable)
    );
    IO.lock().unwrap().pointer = Some(Ok([3, 0, 2, 0, 1, 0, 0, 0]));
    let event = session.try_pointer().unwrap().unwrap();
    assert_eq!(
        (event.dx, event.dy, event.wheel, event.buttons),
        (3, 2, 1, 0)
    );
}

#[test]
fn terminal_poll_preserves_partial_frames_and_distinguishes_eof() {
    use foreground::TerminalInput::{End, Idle, Key};
    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    let mut client = Client::connect().unwrap();
    client.acquire_terminal(keyboard_wire::TerminalMode::decode(2).unwrap()).unwrap();
    assert_eq!(sent()[1].kind, Kind::AcquireTerminal);
    feed(Kind::Key, 9, 2, b"\x1bOP");
    IO.lock().unwrap().input.insert(5, Err(-110));
    assert!(matches!(client.terminal_key_within(WAIT_READABLE_POLL, |handle, ticks| wait_readable(&[handle], ticks)), Ok(Idle)));
    assert!(matches!(client.terminal_key_within(100, |handle, ticks| wait_readable(&[handle], ticks)), Ok(Key(key)) if key.as_bytes() == b"\x1bOP"));
    feed(Kind::Key, 9, 2, b"a");
    feed(Kind::TerminalModeSet, 9, 3, &[]);
    let mut kept = Vec::new();
    client.configure_terminal(keyboard_wire::TerminalMode::decode(0).unwrap(), |key| {
        kept.extend_from_slice(key.as_bytes());
        true
    }).unwrap();
    assert_eq!(kept, b"a");
    assert!(matches!(client.terminal_key_within(0, |handle, ticks| wait_readable(&[handle], ticks)), Ok(End)));
}

#[test]
fn idle_wait_preserves_the_acquired_key_lease() {
    reset();
    hello(InputKind::Terminal, true);
    feed(Kind::Declared, 0, 1, &[]);
    feed(Kind::Ready, 9, 2, &[]);
    let mut client = Client::connect().unwrap();
    client.acquire(DataIntent::Unused).unwrap();
    // C9 trial: the shared stub times out only on a queued -110 (terminal convention).
    IO.lock().unwrap().input.push_back(Err(-110));
    assert_eq!(client.wait_key_ready(1000), Ok(false));
    assert_eq!(client.lease(), Some(9));
    feed(Kind::Key, 9, 2, b"q");
    assert_eq!(client.wait_key_ready(1000), Ok(true));
    assert_eq!(client.next_key().unwrap().unwrap().as_bytes(), b"q");
}
