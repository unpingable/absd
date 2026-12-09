//! What the Linux backend must refuse and report the way the native calls
//! do. Run single-threaded: the model is one global table per process.
use crate::host::{self, Entry};
use crate::mwm_display::present_request;
use crate::mwm_input::{FocusRouter, InputReceiver, Kind};
use crate::*;
use absd_abi::keyboard::{Event, Record};
use std::os::fd::IntoRawFd;

/// The compositor loop init runs, unchanged, as in `main.rs`.
#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/mwm_session_guest.rs"]
mod session;

const EXITS: u64 = 100;
const FAULTS: u64 = 101;
const SLEEPS: u64 = 102;
const HOLDS: u64 = 103;
const SPAWNS: u64 = 104;
const OPENS: u64 = 105;
const LEAVES: u64 = 106;
const OPENS_WRONGLY: u64 = 107;

fn exits(start: Start) -> i32 {
    let _ = start.console.write_str("child\n");
    start.arg as i32
}

fn faults(_: Start) -> i32 {
    unsafe { core::ptr::write_volatile(0x10_0000 as *mut u64, 1) };
    98
}

fn sleeps(_: Start) -> i32 {
    sleep(3_600_000);
    0
}

fn holds(_: MultiStart<'_>) -> i32 {
    sleep(3_600_000);
    0
}

fn spawns(start: Start) -> i32 {
    match spawn_captured(EXITS, start.console.raw(), 0) {
        Err(Error::Rights) => 0,
        _ => 1,
    }
}

fn opens(_: Start) -> i32 {
    i32::from(unsafe { syscall3(0x7fd0, 0, 0, 0) } != Error::Rights.code())
}

/// Starts a child that writes to the given pipe and exits, then never makes
/// another call, so nothing here collects that child.
fn leaves(start: MultiStart<'_>) -> i32 {
    let started = spawn_captured(EXITS, start.handles[0], 0);
    let closed = close(start.handles[0]);
    if started.is_err() || closed.is_err() {
        return 1;
    }
    std::thread::sleep(std::time::Duration::from_secs(3_600));
    0
}

/// Asks for the display with arguments the call does not take, and for its
/// description and a frame with arguments that fail before any handle is
/// looked at. Each answer is the one the arguments alone decide.
fn opens_wrongly(_: Start) -> i32 {
    let open = unsafe { syscall3(0x7fd0, 1, 0, 0) };
    let info = unsafe { syscall3(0x7fd1, 99, 0, 1) };
    let frame = unsafe { syscall3(0x7fd2, 99, 0, 0) };
    i32::from(open != Error::Invalid.code())
        | i32::from(info != Error::Invalid.code()) << 1
        | i32::from(frame != Error::Fault.code()) << 2
}

fn catalog(slot: u64) -> Option<Entry> {
    match slot {
        EXITS => Some(Entry::Single(exits)),
        FAULTS => Some(Entry::Single(faults)),
        SLEEPS => Some(Entry::Single(sleeps)),
        HOLDS => Some(Entry::Multi(holds)),
        SPAWNS => Some(Entry::Single(spawns)),
        OPENS => Some(Entry::Single(opens)),
        LEAVES => Some(Entry::Multi(leaves)),
        OPENS_WRONGLY => Some(Entry::Single(opens_wrongly)),
        program::EXTERNAL_WORKLOAD => Some(Entry::Multi(listens)),
        _ => None,
    }
}

fn boot() -> Console {
    let path = std::env::temp_dir().join(format!("mwm-linux-test-{}", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    let console = host::boot(file.into_raw_fd(), None);
    host::set_catalog(catalog);
    console
}

/// A pipe split into its read end and its write end.
fn channel() -> (Pipe, Pipe) {
    let pipe = Pipe::create().unwrap();
    let reader = duplicate(pipe.raw(), RIGHT_READ).unwrap();
    let writer = duplicate(pipe.raw(), RIGHT_WRITE).unwrap();
    close(pipe.raw()).unwrap();
    (Pipe::from_raw(reader), Pipe::from_raw(writer))
}

fn request(sequence: u64, x: u32, generation: u64) -> [u8; 48] {
    present_request(sequence, x, 16, 64, 1, generation, 256).unwrap()
}

fn present(display: u64, request: &[u8; 48], pixels: &[u8]) -> i64 {
    unsafe {
        syscall3(
            0x7fd2,
            display,
            request.as_ptr() as u64,
            pixels.as_ptr() as u64,
        )
    }
}

#[test]
fn a_pipe_holds_what_a_native_pipe_holds_and_then_refuses_more() {
    boot();
    let (reader, writer) = channel();
    let mut sent = 0;
    while let Ok(count) = writer.write_timeout(&[7; 256], 5) {
        sent += count;
    }
    assert_eq!(sent, 1024);
    assert_eq!(writer.write_timeout(&[7; 1], 5), Err(Error::Timeout));
    let info = reader.info().unwrap();
    assert_eq!(
        (info.available, info.space, info.readers, info.writers),
        (1024, 0, 1, 1)
    );
    let mut bytes = [0; 256];
    assert_eq!(reader.read_once(&mut bytes), Ok(256));
    assert_eq!(writer.write_once(&[9; 300]), Ok(256));
}

#[test]
fn each_end_of_a_pipe_learns_that_the_other_is_gone() {
    boot();
    let (reader, writer) = channel();
    writer.write_all(b"last").unwrap();
    assert_eq!(
        wait_readable(&[reader.raw()], WAIT_READABLE_POLL).map(|_| ()),
        Ok(())
    );
    close(writer.raw()).unwrap();
    let mut bytes = [0; 8];
    assert_eq!(reader.read_once(&mut bytes), Ok(4));
    assert_eq!(reader.info().unwrap().writers, 0);
    assert!(wait_readable(&[reader.raw()], WAIT_READABLE_POLL).is_ok());
    assert_eq!(reader.read_once(&mut bytes), Ok(0));

    let (reader, writer) = channel();
    close(reader.raw()).unwrap();
    assert_eq!(writer.write_once(b"x"), Err(Error::BrokenPipe));
    assert_eq!(close(reader.raw()), Err(Error::BadHandle));
}

#[test]
fn a_handle_does_only_what_its_rights_say() {
    boot();
    let (reader, writer) = channel();
    assert_eq!(writer.read_once(&mut [0; 1]), Err(Error::Rights));
    assert_eq!(reader.write_once(b"x"), Err(Error::Rights));
    assert_eq!(
        duplicate(reader.raw(), RIGHT_READ | RIGHT_WRITE),
        Err(Error::Rights)
    );
    assert_eq!(
        wait_readable(&[writer.raw()], WAIT_READABLE_POLL),
        Err(Error::Rights)
    );
    assert_eq!(
        wait_readable(&[reader.raw()], WAIT_READABLE_POLL),
        Err(Error::Timeout)
    );
    assert_eq!(wait_readable(&[99], 1), Err(Error::BadHandle));
}

#[test]
fn the_display_refuses_stale_replayed_misplaced_and_read_only_frames() {
    boot();
    let display = unsafe { syscall3(0x7fd0, 0, 0, 0) };
    assert!(display > 0);
    let display = display as u64;
    assert_eq!(
        unsafe { syscall3(0x7fd0, 0, 0, 0) },
        Error::Again.code(),
        "one writer generation at a time"
    );
    let mut info = [0u8; 48];
    assert_eq!(
        unsafe { syscall3(0x7fd1, display, info.as_mut_ptr() as u64, 0) },
        0
    );
    let parsed = crate::mwm_protocol::parse_info(&info).unwrap();
    assert_eq!((parsed.generation, parsed.high_water), (1, 0));

    let red = [0, 0, 255, 0].repeat(64);
    let blue = [255, 0, 0, 0].repeat(64);
    assert_eq!(present(display, &request(1, 32, 1), &red), 0);
    assert_eq!(host::frame().unwrap().pixel(32, 16), [0, 0, 255, 0]);

    let stale = Error::Stale.code();
    assert_eq!(
        present(display, &request(1, 32, 1), &blue),
        stale,
        "replayed sequence"
    );
    assert_eq!(
        present(display, &request(2, 32, 2), &blue),
        stale,
        "generation never opened"
    );
    assert_eq!(
        present(display, &request(2, 1000, 1), &blue),
        Error::Invalid.code(),
        "rectangle leaves the frame"
    );
    let observer = duplicate(display, RIGHT_READ).unwrap();
    assert_eq!(
        present(observer, &request(2, 32, 1), &blue),
        Error::Rights.code()
    );
    assert_eq!(
        present(99, &request(2, 32, 1), &blue),
        Error::BadHandle.code()
    );
    assert_eq!(
        host::frame().unwrap().pixel(32, 16),
        [0, 0, 255, 0],
        "no refused frame reached the screen"
    );

    assert_eq!(unsafe { syscall3(0x7fd3, display, 1, 1) }, stale);
    assert_eq!(unsafe { syscall3(0x7fd3, display, 2, 1) }, 0);
    assert_eq!(host::frame().unwrap().pixel(32, 16), display::BACKGROUND);

    close(display).unwrap();
    let successor = unsafe { syscall3(0x7fd0, 0, 0, 0) } as u64;
    assert_eq!(
        unsafe { syscall3(0x7fd1, observer, info.as_mut_ptr() as u64, 0) },
        stale,
        "a handle from the old generation says nothing about the new one"
    );
    assert_eq!(present(successor, &request(1, 32, 1), &blue), stale);
    assert_eq!(present(successor, &request(1, 32, 2), &blue), 0);
    assert_eq!(unsafe { syscall3(0x7fd4, successor, 2, 2) }, -38);
}

#[test]
fn only_the_first_process_may_open_the_display() {
    let console = boot();
    let child = spawn_captured(OPENS, console.raw(), 0).unwrap();
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Exited(0)));
}

#[test]
fn bad_arguments_are_refused_before_the_caller_or_the_handle_is_considered() {
    let console = boot();
    let child = spawn_captured(OPENS_WRONGLY, console.raw(), 0).unwrap();
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Exited(0)));
    assert_eq!(unsafe { syscall3(0x7fd0, 0, 0, 1) }, Error::Invalid.code());
    assert_eq!(unsafe { syscall3(0x7fd1, 99, 0, 1) }, Error::Invalid.code());
    assert_eq!(unsafe { syscall3(0x7fd2, 99, 0, 0) }, Error::Fault.code());
}

#[test]
fn a_missing_payload_is_a_fault_only_for_a_request_that_would_have_been_shown() {
    boot();
    let display = unsafe { syscall3(0x7fd0, 0, 0, 0) } as u64;
    let red = [0, 0, 255, 0].repeat(64);
    let absent =
        |request: [u8; 48]| unsafe { syscall3(0x7fd2, display, request.as_ptr() as u64, 0) };
    assert_eq!(present(display, &request(1, 32, 1), &red), 0);
    assert_eq!(absent(request(1, 32, 1)), Error::Stale.code(), "replayed");
    assert_eq!(absent(request(2, 32, 2)), Error::Stale.code(), "generation");
    assert_eq!(
        absent(request(2, 1000, 1)),
        Error::Invalid.code(),
        "placement"
    );
    assert_eq!(absent(request(2, 32, 1)), Error::Fault.code());
    assert_eq!(
        present(display, &request(2, 32, 1), &red),
        0,
        "a faulted request used up no sequence number"
    );
}

#[test]
fn a_child_reports_its_own_status_and_closes_its_console_as_it_exits() {
    boot();
    let (reader, writer) = channel();
    let child = spawn_captured(EXITS, writer.raw(), 7).unwrap();
    close(writer.raw()).unwrap();
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Exited(7)));
    let mut bytes = [0; 16];
    assert_eq!(reader.read_once(&mut bytes), Ok(6));
    assert_eq!(&bytes[..6], b"child\n");
    assert_eq!(reader.read_once(&mut bytes), Ok(0));
    assert_eq!(wait_timeout(Some(child), 1), Err(Error::BadHandle));
    assert_eq!(wait_timeout(None, 1), Err(Error::NoChild));
}

#[test]
fn an_exit_closes_handles_at_once_and_not_when_the_parent_looks() {
    let console = boot();
    let (reader, writer) = channel();
    let parent = spawn_many_copy(
        LEAVES,
        &[
            SpawnHandleCopy::new(writer.raw(), RIGHT_WRITE),
            SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
        ],
    )
    .unwrap();
    close(writer.raw()).unwrap();
    let mut bytes = [0; 16];
    assert_eq!(reader.read_timeout(&mut bytes, 5_000), Ok(6));
    assert_eq!(
        reader.read_timeout(&mut bytes, 5_000),
        Ok(0),
        "the exited grandchild's write end is gone though its parent never waited"
    );
    kill(parent).unwrap();
    assert_eq!(wait_timeout(Some(parent), 5_000), Ok(Outcome::Killed));
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_faulting_child_is_reported_with_its_vector_and_address() {
    let console = boot();
    let child = spawn_captured(FAULTS, console.raw(), 0).unwrap();
    let Ok(Outcome::Faulted {
        vector, address, ..
    }) = wait_timeout(Some(child), 5_000)
    else {
        panic!("not a fault");
    };
    assert_eq!((vector, address), (14, 0x10_0000));
}

#[test]
fn a_killed_child_is_killed_and_its_handles_go_with_it() {
    let console = boot();
    let (reader, writer) = channel();
    let child = spawn_many_copy(
        HOLDS,
        &[
            SpawnHandleCopy::new(writer.raw(), RIGHT_WRITE),
            SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
        ],
    )
    .unwrap();
    close(writer.raw()).unwrap();
    assert_eq!(reader.info().unwrap().writers, 1);
    assert_eq!(wait_timeout(Some(child), 20), Err(Error::Timeout));
    assert_eq!(
        wait_readable(&[reader.raw()], 20),
        Err(Error::Timeout),
        "the child still holds the write end"
    );
    kill(child).unwrap();
    assert_eq!(reader.info().unwrap().writers, 0);
    assert!(wait_readable(&[reader.raw()], WAIT_READABLE_POLL).is_ok());
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Killed));
}

#[test]
fn spawn_refuses_what_the_parent_may_not_give_or_start() {
    let console = boot();
    assert_eq!(spawn_captured(999, console.raw(), 0), Err(Error::NotFound));
    let (reader, _writer) = channel();
    assert_eq!(
        spawn_many_copy(SLEEPS, &[SpawnHandleCopy::new(reader.raw(), RIGHT_WRITE)]),
        Err(Error::Rights),
        "a copy cannot carry a right its source lacks"
    );
    let child = spawn_captured(SPAWNS | SPAWN_NO_SPAWN, console.raw(), 0).unwrap();
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Exited(0)));
    let child = spawn_captured(SPAWNS, console.raw(), 0).unwrap();
    assert_eq!(wait_timeout(Some(child), 5_000), Ok(Outcome::Exited(1)));
}

#[test]
fn the_keyboard_stream_is_one_the_real_focus_router_accepts() {
    boot();
    host::tap(0xe1);
    sleep(40);
    let mut session = KeyboardSession::start().unwrap();
    assert!(!session.claim_pending());
    assert!(KeyboardSession::start().is_err(), "one lease at a time");
    let reader = session.reader().unwrap();
    host::tap(host::key_usage("h").unwrap());
    let mut records = [[0; 64]; 4];
    let mut count = 0;
    while count < 3 {
        wait_readable(&[reader.raw()], 1_000).unwrap();
        let read = reader.read_records(&mut records[count..count + 1]).unwrap();
        assert_eq!(read, 1, "edges arrive one report at a time");
        count += read;
    }
    assert_eq!(wait_readable(&[reader.raw()], 40), Err(Error::Timeout));
    assert_eq!(reader.read_records(&mut records[3..]), Err(Error::Again));
    let mut router = FocusRouter::new([17, 29]).unwrap();
    let mut kinds = Vec::new();
    for (index, bytes) in records[..3].iter().enumerate() {
        let record = Record::from_bytes(*bytes).unwrap();
        assert_eq!(record.sequence(), index as u64 + 1);
        kinds.push(match record.event() {
            Event::Sync(_) => 's',
            Event::Press { usage: 0x0b, .. } => 'p',
            Event::Release { usage: 0x0b, .. } => 'r',
            _ => '?',
        });
        router.accept(*bytes).unwrap();
    }
    assert_eq!(kinds, ['s', 'p', 'r']);
    assert_eq!(router.focus().map(|focus| focus.session), Some(17));
    session.retire();
    assert_eq!(reader.read_records(&mut records), Err(Error::BadHandle));
}

const A: u16 = 0x04;
const DONE: u16 = 0x14;

/// Stands in for a session client. The terminal role applies its input
/// channel with the real receiver and writes one console line per message;
/// the operator role leaves at once. After the first release of DONE the
/// terminal stops reading until its input pipe is full and the keys that
/// filled it have all been reported, then reads on to the second.
fn listens(start: MultiStart<'_>) -> i32 {
    let console = start.console;
    let config = Pipe::from_raw(start.handles[1]);
    let input = Pipe::from_raw(start.handles[2]);
    let mut words = [0u8; 40];
    let mut used = 0;
    while used < words.len() {
        match config.read_timeout(&mut words[used..], 2_000) {
            Ok(count) if count != 0 => used += count,
            _ => return 3,
        }
    }
    let word = |index: usize| u64::from_le_bytes(words[index * 8..][..8].try_into().unwrap());
    if word(2) != 1 {
        return 0;
    }
    let mut receiver = InputReceiver::new(word(0));
    let mut done = 0;
    loop {
        if wait_readable(&[input.raw()], 2_000).is_err() {
            let _ = console.write_str("LISTEN timeout\n");
            return 4;
        }
        let mut bytes = [0u8; 256];
        let count = match input.read_once(&mut bytes) {
            Ok(count) if count != 0 => count,
            _ => return 5,
        };
        let before = done;
        let applied = receiver.bytes_with(&bytes[..count], |applied| {
            let _ = match (applied.message.kind, applied.message.physical) {
                (Kind::ResetActive, _) => console.write_str("LISTEN reset-active\n"),
                (Kind::ResetInactive, _) => console.write_str("LISTEN reset-inactive\n"),
                (Kind::Sync, _) => {
                    let held = applied.held.unwrap();
                    console.line(format_args!(
                        "LISTEN sync {:02x?}\n",
                        &held.keys[..held.key_count as usize]
                    ))
                }
                (Kind::Edge, Some(record)) => match record.event() {
                    Event::Press { usage, .. } => {
                        console.line(format_args!("LISTEN press {usage:02x}\n"))
                    }
                    Event::Release { usage, .. } => {
                        done += usize::from(usage == DONE);
                        console.line(format_args!("LISTEN release {usage:02x}\n"))
                    }
                    _ => Ok(()),
                },
                (Kind::Edge, None) => Ok(()),
            };
        });
        if applied.is_err() {
            let _ = console.write_str("LISTEN invalid\n");
            return 6;
        }
        if done == 2 {
            return 0;
        }
        if done == 1 && before == 0 {
            let end = time() + 2_000;
            while input.info().map_or(0, |info| info.space) >= 96 {
                if time() >= end {
                    let _ = console.write_str("LISTEN never-full\n");
                    return 7;
                }
                sleep(1);
            }
            sleep(100);
        }
    }
}

/// absd-coord#164. A keyboard report can carry several key changes at one
/// tick, and the compositor reads up to four records a turn. Every edge must
/// reach the focused client as an edge while its pipe has room; the reset and
/// state sync that replace edges are for a pipe that is full.
#[test]
fn key_edges_reach_the_client_unless_its_pipe_is_full() {
    let path = std::env::temp_dir().join(format!("mwm-linux-keys-{}", std::process::id()));
    let file = std::fs::File::create(&path).unwrap();
    let console = host::boot(file.into_raw_fd(), None);
    host::set_catalog(catalog);
    // The session claims the keyboard as it starts. An unclaimed keyboard
    // publishes nothing, so let the claim happen first.
    for _ in 0..12 {
        host::report(&[]);
    }
    // Room: two keys down in one report, both up in the next.
    host::report(&[(A, true), (A + 1, true)]);
    host::report(&[(A + 1, false), (A, false)]);
    host::tap(DONE);
    // Full: the client has stopped reading. Its pipe holds ten messages and
    // the router one more; six keys down and six up are twelve edges.
    let keys = [A, A + 1, A + 2, A + 3, A + 4, A + 5];
    host::report(&keys.map(|key| (key, true)));
    host::report(&keys.map(|key| (key, false)));
    // Nothing wakes the compositor when a client makes room. The resync
    // leaves on the turn the next key starts, so that key's press is part of
    // the synced state and is not replayed.
    for _ in 0..40 {
        host::report(&[]);
    }
    host::tap(DONE);
    let result = session::run(console);
    let log = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(result, Ok(()), "{log}");
    let heard: Vec<&str> = log
        .lines()
        .filter_map(|line| line.strip_prefix("LISTEN "))
        .collect();
    let room = [
        "reset-active",
        "sync []",
        "press 04",
        "press 05",
        "release 05",
        "release 04",
        "press 14",
        "release 14",
    ];
    let full = [
        "press 04",
        "press 05",
        "press 06",
        "press 07",
        "press 08",
        "press 09",
        "release 04",
        "release 05",
        "release 06",
        "release 07",
        "reset-active",
        "sync [14]",
        "release 14",
    ];
    assert_eq!(heard, [room.as_slice(), full.as_slice()].concat(), "{log}");
}
