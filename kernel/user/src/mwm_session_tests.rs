extern crate absd_abi;
extern crate absd_fbcon;

#[path = "mwm_canvas.rs"]
mod mwm_canvas;
#[path = "mwm_decorations.rs"]
mod mwm_decorations;
#[path = "mwm_display.rs"]
mod mwm_display;
#[path = "mwm_session_policy.rs"]
mod mwm_session_policy;
#[path = "mwm_frame_record.rs"]
mod mwm_frame_record;
#[path = "mwm_jobs.rs"]
mod mwm_jobs;
#[allow(dead_code)]
#[path = "mwm_input.rs"]
mod mwm_input;
#[allow(dead_code)]
#[path = "mwm_successor.rs"]
mod mwm_successor;
#[path = "mwm_operator.rs"]
mod operator;
#[path = "mwm_terminal.rs"]
mod terminal;

use absd_abi::keyboard::{Baseline, Event, Identity, Record};
use absd_abi::program;
use absd_abi::syscall::Outcome;
use mwm_canvas::{Canvas, COLUMNS, ROWS};
use mwm_decorations::{CLIENT_X, DecorationOutput, Decorations, SURFACE_Y, TITLE_HEIGHT, TITLE_Y, strip_with_decoration};
use mwm_display::{bgrx, present_request};
use mwm_input::{FrameTail, InputError, Writable};
use mwm_jobs::{Job, JobEvent, JobIo, poll_job};
use mwm_session_policy::{client_spawn_flags, drain_pending_console, operator_frame_wait_ticks, pending_console_read, should_decorate, should_reap_orderly};
use mwm_successor::{Consumer, End, Pump, Sink, SinkError, Stream, ready_read};
use operator::Operator;
use terminal::{Command, Terminal};

fn press(usage: u16) -> Record {
    Record::new(
        Identity {
            seat: 1,
            attachment: 1,
            lease: 1,
        },
        1,
        1,
        Event::Press {
            usage,
            modifiers: 0,
        },
    )
    .unwrap()
}

fn text(t: &mut Terminal, bytes: &[u8]) {
    for &usage in bytes {
        t.press(u16::from(usage), 0);
    }
}

fn command(t: &mut Terminal, bytes: &[u8]) -> Option<Command> {
    for &byte in bytes {
        let usage = match byte {
            b'a'..=b'z' => byte - b'a' + 4,
            b'0'..=b'9' => {
                if byte == b'0' { 39 } else { byte - b'1' + 30 }
            }
            b'-' => 45,
            b' ' => 44,
            b'\n' => 40,
            _ => panic!("unsupported test key {byte}"),
        };
        let result = t.press(u16::from(usage), 0);
        if byte == b'\n' {
            return result;
        }
    }
    panic!("command lacked newline")
}

fn assert_text(c: &Canvas, expected: &[u8]) {
    for row in 0..ROWS {
        for column in 0..COLUMNS {
            if expected.iter().enumerate().all(|(offset, byte)| {
                column + offset < COLUMNS
                    && c.cell_matches(column + offset, row, *byte, 0xe0, 0x10)
            }) {
                return;
            }
        }
    }
    panic!("missing text {:?}", core::str::from_utf8(expected));
}

struct FakePipe {
    space: usize,
    readers: usize,
    bytes: Vec<u8>,
    closed: bool,
}

impl Writable for FakePipe {
    fn state(&mut self) -> Result<(usize, bool), InputError> {
        Ok((self.space, self.readers != 0))
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, InputError> {
        let count = bytes.len().min(self.space);
        self.bytes.extend_from_slice(&bytes[..count]);
        self.space -= count;
        Ok(count)
    }

    fn close(&mut self) {
        self.closed = true;
    }
}

#[test]
fn full_frame_pipe_preserves_the_tail_without_blocking() {
    let mut pipe = FakePipe {
        space: 0,
        readers: 1,
        bytes: Vec::new(),
        closed: false,
    };
    let mut tail = FrameTail::new();
    tail.enqueue(&[7; 256]).unwrap();
    assert!(!tail.turn(&mut pipe).unwrap());
    assert!(tail.pending());
    assert!(pipe.bytes.is_empty());
    pipe.space = 256;
    assert!(tail.turn(&mut pipe).unwrap());
    assert!(!tail.pending());
    assert_eq!(pipe.bytes, vec![7; 256]);
    pipe.close();
    assert!(pipe.closed);
}

#[test]
fn present_request_preserves_bgrx_payload_and_layout() {
    let request = present_request(7, 32, 48, 320, 40, 1, 51_200).unwrap();
    assert_eq!(&request[..8], &7u64.to_le_bytes());
    assert_eq!(&request[8..12], &32u32.to_le_bytes());
    assert_eq!(&request[12..16], &48u32.to_le_bytes());
    assert_eq!(&request[24..28], &1_280u32.to_le_bytes());
    assert_eq!(&request[32..40], &51_200u64.to_le_bytes());
    assert_eq!(&request[40..48], &1u64.to_le_bytes());
    assert!(present_request(7, 32, 48, 320, 40, 1, 12_800).is_none());
    assert_eq!(bgrx(0xe0), [0, 0, 0xe0, 0]);
    assert_eq!(bgrx(0x03), [0xc0, 0, 0, 0]);
}

#[test]
fn retired_client_never_gets_a_title() {
    assert!(should_decorate(false));
    assert!(!should_decorate(true));
}

#[test]
fn expired_operator_frame_deadline_still_has_a_bounded_wait() {
    assert_eq!(operator_frame_wait_ticks(100, 90), 10);
    assert_eq!(operator_frame_wait_ticks(100, 99), 1);
    assert_eq!(operator_frame_wait_ticks(100, 100), 1);
    assert_eq!(operator_frame_wait_ticks(100, 101), 1);
}

#[test]
fn decoration_titles_focus_and_failure_order_are_bounded() {
    assert_eq!(CLIENT_X, [32, 400]);
    assert_eq!(TITLE_Y, 32);
    assert_eq!(SURFACE_Y, 48);
    let mut title = Canvas::new_const();
    Decorations::draw(&mut title, 0, true);
    assert!(title.cell_matches(1, 0, b't', 0xe0, 0x18));
    assert_eq!(title.pixel(0, TITLE_HEIGHT - 1), 0xff);
    Decorations::draw(&mut title, 1, false);
    assert!(title.cell_matches(1, 0, b'o', 0xa0, 0x18));

    let mut output = MockDecorated::new(true);
    let pixels = [0; 40];
    assert!(strip_with_decoration(&mut output, 0, true, 0, &title, &pixels).is_err());
    assert_eq!(output.strip_calls, 0);
}

struct MockDecorated {
    fail_decoration: bool,
    strip_calls: usize,
}

impl MockDecorated {
    fn new(fail_decoration: bool) -> Self {
        Self {
            fail_decoration,
            strip_calls: 0,
        }
    }
}

impl DecorationOutput<SinkError> for MockDecorated {
    fn decoration(&mut self, _client: usize, _focused: bool, _title: &Canvas) -> Result<(), SinkError> {
        if self.fail_decoration { Err(SinkError) } else { Ok(()) }
    }

    fn strip(&mut self, _row: usize, _pixels: &[u8]) -> Result<(), SinkError> {
        self.strip_calls += 1;
        Ok(())
    }
}

#[test]
fn pending_console_read_requires_actual_readiness() {
    let mut read_calls = 0;
    assert_eq!(pending_console_read(
        || Some(0),
        |_| {
            read_calls += 1;
            Some(1)
        },
    ), None);
    assert_eq!(read_calls, 0);
    assert_eq!(pending_console_read(|| Some(1), |bytes| {
        read_calls += 1;
        bytes[0] = b'x';
        Some(1)
    }), Some(1));
    assert_eq!(read_calls, 1);
}

#[test]
fn pending_console_is_drained_boundedly_without_periodic_retry() {
    let chunks = std::collections::VecDeque::from([Some(200), Some(56), Some(0)]);
    let mut chunks = chunks;
    let mut calls = 0;
    let drained = drain_pending_console(|bytes| {
        calls += 1;
        let count = chunks.pop_front().flatten()?;
        bytes[..count].fill(b'x');
        Some(count)
    });
    assert_eq!(drained, 256);
    assert_eq!(calls, 2);
    let mut empty_calls = 0;
    assert_eq!(drain_pending_console(|_| {
        empty_calls += 1;
        None
    }), 0);
    assert_eq!(empty_calls, 1);

    let mut first = true;
    let mut calls = 0;
    assert_eq!(drain_pending_console(|_| {
        calls += 1;
        if std::mem::take(&mut first) { Some(128) } else { None }
    }), 128);
    assert_eq!(calls, 2);
}

#[test]
fn orderly_reaping_requires_drained_live_client() {
    assert_eq!(client_spawn_flags(1), 0);
    assert_eq!(client_spawn_flags(2), absd_abi::syscall::SPAWN_NO_SPAWN);
    assert!(should_reap_orderly(Some(End::Orderly), 0, false));
    assert!(!should_reap_orderly(Some(End::UnexpectedEof), 0, false));
    assert!(!should_reap_orderly(Some(End::Orderly), 1, false));
    assert!(!should_reap_orderly(Some(End::Orderly), 0, true));
    assert_eq!(ready_read(0, 1, 256), None);
}

struct FrameSource {
    records: std::collections::VecDeque<[u8; 256]>,
    used: usize,
}

impl FrameSource {
    fn new(session: u64, count: u64) -> Self {
        let payload = [session as u8; mwm_successor::FRAME];
        let mut records = std::collections::VecDeque::new();
        for sequence in 1..=count {
            records.push_back(mwm_successor::header(session, 1, sequence, &payload));
            for index in 1..mwm_successor::CHUNKS {
                records.push_back(mwm_successor::chunk(session, 1, sequence, index, &payload));
            }
            records.push_back(mwm_successor::trailer(session, 1, sequence, 1));
        }
        Self { records, used: 0 }
    }
}

impl Stream for FrameSource {
    fn poll(&mut self, consumer: &mut Consumer) -> Result<(), End> {
        let Some(record) = self.records.front() else {
            return Err(End::UnexpectedEof);
        };
        self.used += consumer
            .bytes(&record[self.used..])
            .map_err(|_| End::Malformed)?;
        if self.used == 256 {
            self.used = 0;
            self.records.pop_front();
        }
        Ok(())
    }
}

struct SelectedDisplay {
    selected: usize,
    draws: Vec<usize>,
    masks: usize,
}

impl Sink for SelectedDisplay {
    fn select(&mut self, client: usize) {
        self.selected = client;
    }

    fn strip(&mut self, _sequence: u64, _row: usize, _pixels: &[u8]) -> Result<(), SinkError> {
        self.draws.push(self.selected);
        Ok(())
    }

    fn mask(&mut self) -> Result<(), SinkError> {
        self.masks += 1;
        Ok(())
    }
}

#[test]
fn terminal_fault_never_returns_and_operator_keeps_presenting() {
    let mut clients = [Consumer::new_const(), Consumer::new_const()];
    clients[0].grant(17, 1).unwrap();
    clients[1].grant(29, 1).unwrap();
    let mut sources = [FrameSource::new(17, 1), FrameSource::new(29, 3)];
    let mut display = SelectedDisplay {
        selected: 0,
        draws: Vec::new(),
        masks: 0,
    };
    let mut pump = Pump::new();
    let mut retirement_draws = None;
    for _ in 0..2000 {
        pump.turn(&mut clients, &mut sources, &mut display).unwrap();
        if pump.retired[0] && retirement_draws.is_none() {
            retirement_draws = Some(display.draws.len());
        }
        if pump.retired[0] && clients[1].end_reason().is_some() {
            break;
        }
    }
    assert!(pump.retired[0]);
    assert_eq!(clients[0].end_reason(), Some(End::UnexpectedEof));
    assert_eq!(clients[0].last_presented(), None);
    assert!(clients[1].ledger.presented >= 2);
    assert!(display.masks >= 1);
    let survivor_draws = retirement_draws.expect("terminal retirement was not observed");
    assert!(display.draws[survivor_draws..].iter().all(|client| *client == 1));
}

#[test]
fn glyph_and_clipping_are_exact() {
    let mut c = Canvas::new_const();
    c.clear(0x10);
    c.text_at(0, 0, b"A", 0xe0, 0x10);
    assert!(c.cell_matches(0, 0, b'A', 0xe0, 0x10));
    assert!(!c.cell_matches(0, 0, b'B', 0xe0, 0x10));
    c.fill_rect(319, 199, 20, 20, 0xff);
    assert_eq!(c.pixel(319, 199), 0xff);
    c.fill_rect(320, 200, 1, 1, 0x00);
    assert_eq!(c.pixels().len(), 64_000);
    c.set_colors(0xe0, 0x10);
    c.move_to(1, 0);
    c.write_byte(b'Z');
    assert!(c.cell_matches(1, 0, b'Z', 0xe0, 0x10));
}

#[test]
fn canvas_wraps_scrolls_and_sanitizes() {
    let mut c = Canvas::new_const();
    c.clear(0x10);
    for _ in 0..COLUMNS {
        c.write_byte(b'x');
    }
    c.write_byte(b'y');
    assert!(c.cell_matches(0, 1, b'y', 0xe0, 0x10));
    for _ in 0..ROWS * 2 {
        c.write_byte(b'\n');
    }
    let (column, row) = c.position();
    c.write_byte(0xff);
    assert!(c.cell_matches(column, row, b'?', 0xe0, 0x10));
}

#[test]
fn backspace_clears_only_the_previous_cell() {
    let mut c = Canvas::new_const();
    c.clear(0x10);
    c.write_byte(b'a');
    c.write_byte(b'b');
    c.backspace();
    assert!(c.cell_matches(0, 0, b'a', 0xe0, 0x10));
    assert!(c.cell_matches(1, 0, b' ', 0xe0, 0x10));
    c.backspace();
    c.backspace();
    c.write_byte(b'z');
    assert!(c.cell_matches(0, 0, b'z', 0xe0, 0x10));
}

#[test]
fn start_and_unknown_command_are_visible() {
    let mut t = Terminal::new_const();
    t.start();
    assert_text(t.canvas(), b"ABSD native terminal");
    t.unknown_command();
    assert_text(t.canvas(), b"unknown or invalid");
    let (column, row) = t.canvas().position();
    t.canvas_mut().write_byte(b'!');
    assert!(t.canvas().cell_matches(column, row, b'!', 0xe0, 0x10));
}

#[test]
fn first_output_byte_can_precede_the_complete_job_result() {
    let mut t = Terminal::new_const();
    t.start();
    assert!(command(&mut t, b"hello-b\n").is_some());
    let job = t.job_started(program::HELLO_B).unwrap();
    t.job_output(b"u");
    let (column, row) = t.canvas().position();
    assert_eq!(column, 1);
    assert!(t.canvas().cell_matches(0, row, b'u', 0xe0, 0x10));
    assert!(t.canvas().cell_matches(1, row, b' ', 0xe0, 0x10));
    t.job_output(b"ser-B: hello from ELF userspace\n");
    assert!(t.job_finished(job, Outcome::Exited(0)));
    assert_text(t.canvas(), b"user-B: hello from ELF userspace");
    assert_text(t.canvas(), b"Exited(0)");
}

#[test]
fn parses_real_supported_commands() {
    let mut t = Terminal::new_const();
    assert_eq!(
        command(&mut t, b"hello-b\n"),
        Some(Command::Spawn {
            program: program::HELLO_B,
            argument: 0,
        })
    );
    assert_eq!(
        command(&mut t, b"exit7\n"),
        Some(Command::Spawn {
            program: program::EXIT7,
            argument: 0,
        })
    );
    assert_eq!(
        command(&mut t, b"fault\n"),
        Some(Command::Spawn {
            program: program::FAULT,
            argument: 0,
        })
    );
    assert_eq!(
        command(&mut t, b"sleeper 100\n"),
        Some(Command::Spawn {
            program: program::SLEEPER,
            argument: 100,
        })
    );
    assert_eq!(command(&mut t, b"jobs\n"), Some(Command::Jobs));
    assert_eq!(command(&mut t, b"wait\n"), Some(Command::Wait));
    assert_eq!(command(&mut t, b"kill 2\n"), Some(Command::Kill(2)));
    assert_eq!(command(&mut t, b"quit\n"), Some(Command::Quit));
    assert_eq!(command(&mut t, b"crash-window\n"), Some(Command::CrashWindow));
    assert_eq!(command(&mut t, b"hello-a\n"), Some(Command::Unknown));
    assert_eq!(command(&mut t, b"kill 0\n"), Some(Command::Unknown));
}

#[test]
fn shifted_input_and_backspace_preserve_command_text() {
    let mut t = Terminal::new_const();
    assert_eq!(t.press(11, 0x02), None); // H, but not a command by itself
    let mut t = Terminal::new_const();
    text(&mut t, &[11, 8, 15, 15, 18, 45, 5, 27]);
    assert_eq!(t.press(42, 0), None);
    assert_eq!(
        t.press(40, 0),
        Some(Command::Spawn {
            program: program::HELLO_B,
            argument: 0,
        })
    );
    let mut t = Terminal::new_const();
    t.press(30, 0x02); // !
    assert_eq!(t.press(40, 0), Some(Command::Unknown));
}

#[test]
fn line_overflow_never_executes_a_suffix() {
    let mut t = Terminal::new_const();
    text(&mut t, &[11, 8, 15, 15, 18, 45, 5]);
    for _ in 7..96 {
        assert_eq!(t.press(44, 0), None);
    }
    assert_eq!(t.press(27, 0), None); // x beyond capacity is not echoed/accepted
    assert_eq!(t.press(40, 0), Some(Command::Unknown));
}

#[test]
fn job_output_and_outcomes_remain_nonblocking_and_distinct() {
    let mut t = Terminal::new_const();
    let first = t.job_started(program::HELLO_B).unwrap();
    let second = t.job_started(program::FAULT).unwrap();
    assert_ne!(first, second);
    assert_eq!(t.active_jobs(), 2);
    t.job_output(b"user-B: hello from ELF userspace\n");
    assert_text(t.canvas(), b"user-B: hello from ELF userspace");
    t.job_finished(second, Outcome::Faulted {
        vector: 6,
        address: 123,
        error: 0,
    });
    assert_eq!(t.active_jobs(), 1);
    assert_text(t.canvas(), b"Faulted");
    t.job_finished(first, Outcome::Exited(0));
    assert_eq!(t.active_jobs(), 0);
    assert_text(t.canvas(), b"Exited(0)");
}

#[test]
fn job_table_is_bounded_and_reuses_only_inactive_slots() {
    let mut t = Terminal::new_const();
    let mut numbers = [0; 8];
    for slot in &mut numbers {
        *slot = t.job_started(program::SLEEPER).unwrap();
    }
    assert_eq!(t.job_started(program::SLEEPER), None);
    t.job_finished(numbers[2], Outcome::Exited(0));
    assert!(t.job_started(program::SLEEPER).is_some());
    assert_eq!(t.active_jobs(), 8);
}

#[test]
fn jobs_wait_and_kill_report_without_waiting_or_fabricating_outcomes() {
    let mut t = Terminal::new_const();
    t.show_wait();
    assert_text(t.canvas(), b"no jobs");
    let number = t.job_started(program::SLEEPER).unwrap();
    t.show_jobs();
    t.show_wait();
    assert_text(t.canvas(), b"still running");
    assert!(t.kill_request(number));
    assert_eq!(t.active_jobs(), 1);
    assert!(!t.kill_request(999));
    t.job_finished(number, Outcome::Killed);
    assert_text(t.canvas(), b"Killed");
    assert_eq!(t.active_jobs(), 0);
}

#[test]
fn quit_and_crash_refuse_live_jobs() {
    let mut t = Terminal::new_const();
    let number = t.job_started(program::SLEEPER).unwrap();
    assert!(t.refuse_if_busy("quit"));
    assert!(t.refuse_if_busy("crash-window"));
    assert_text(t.canvas(), b"still running");
    t.job_finished(number, Outcome::Exited(0));
    assert!(!t.refuse_if_busy("quit"));
}

#[derive(Default)]
struct FakeJobIo {
    reads: std::collections::VecDeque<Result<Option<usize>, i64>>,
    outcomes: std::collections::VecDeque<Result<Option<Outcome>, i64>>,
    wait_ticks: Vec<u64>,
    closed_pipes: usize,
    kills: usize,
}

impl JobIo for FakeJobIo {
    type Child = u64;
    type Pipe = u64;

    fn read(&mut self, _pipe: u64, _bytes: &mut [u8]) -> Result<Option<usize>, i64> {
        self.reads.pop_front().unwrap_or(Ok(None))
    }

    fn wait(&mut self, _child: u64, ticks: u64) -> Result<Option<Outcome>, i64> {
        self.wait_ticks.push(ticks);
        self.outcomes.pop_front().unwrap_or(Ok(None))
    }

    fn kill(&mut self, _child: u64) {
        self.kills += 1;
    }

    fn close_pipe(&mut self, _pipe: u64) {
        self.closed_pipes += 1;
    }

}

fn job() -> Job<u64, u64> {
    Job::new(1, 10, 20)
}

#[test]
fn job_wait_is_bounded_and_output_eof_closes_pipe() {
    let mut io = FakeJobIo::default();
    io.reads.push_back(Ok(Some(5)));
    io.reads.push_back(Ok(Some(0)));
    io.outcomes.push_back(Ok(None));
    io.outcomes.push_back(Ok(Some(Outcome::Exited(0))));
    let mut job = job();
    assert_eq!(job.number, 1);
    let mut outputs = Vec::new();
    assert_eq!(poll_job(&mut job, &mut io, |bytes| outputs.extend_from_slice(bytes)), JobEvent::Progress);
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::Finished(Outcome::Exited(0)));
    assert_eq!(io.wait_ticks, vec![1, 1]);
    assert_eq!(io.closed_pipes, 1);
    assert_eq!(outputs.len(), 5);
}

#[test]
fn output_failure_keeps_capture_until_exact_reap() {
    let mut io = FakeJobIo::default();
    io.reads.push_back(Err(-5));
    io.outcomes.extend([Ok(None), Ok(Some(Outcome::Killed))]);
    let mut job = job();
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::OutputFailed(-5));
    assert_eq!(job.output, Some(20), "output failure discarded an unreaped job's capture");
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::Progress);
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::Finished(Outcome::Killed));
    assert_eq!(io.closed_pipes, 1);
}

#[test]
fn wait_failure_leaves_job_and_capture_pending_until_exact_reap() {
    let mut io = FakeJobIo::default();
    io.outcomes.extend([Err(-9), Ok(None), Ok(Some(Outcome::Killed))]);
    let mut job = job();
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::WaitFailed(-9));
    assert_eq!(job.outcome, None);
    assert_eq!(job.output, Some(20), "wait failure discarded an unreaped job's capture");
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::Progress);
    assert_eq!(poll_job(&mut job, &mut io, |_| {}), JobEvent::Finished(Outcome::Killed));
    assert_eq!(io.closed_pipes, 1);

    let mut setup_io = FakeJobIo::default();
    let mut setup_job = Job::new(2, 30, 40);
    setup_job.stop_after_setup_failure(41);
    setup_io.outcomes.extend([Ok(None), Ok(Some(Outcome::Killed))]);
    assert_eq!(poll_job(&mut setup_job, &mut setup_io, |_| {}), JobEvent::Progress);
    assert_eq!(setup_io.closed_pipes, 0);
    assert_eq!(poll_job(&mut setup_job, &mut setup_io, |_| {}), JobEvent::Finished(Outcome::Killed));
    assert_eq!(setup_io.closed_pipes, 2);
}

#[test]
fn pending_wait_failure_keeps_terminal_busy() {
    let mut t = Terminal::new_const();
    let number = t.job_started(program::SLEEPER).unwrap();
    t.job_note(number, "output failed", -5);
    t.job_wait_failed(number, -9);
    assert_eq!(t.active_jobs(), 1, "terminal forgot the unreaped job");
    assert!(t.refuse_if_busy("quit"));
    assert!(t.refuse_if_busy("crash-window"));
    t.job_finished(number, Outcome::Killed);
    assert_eq!(t.active_jobs(), 0);
}

#[test]
fn spawn_refusal_frees_the_reserved_job() {
    let mut t = Terminal::new_const();
    let number = t.job_started(program::FAULT).unwrap();
    t.job_start_failed(number, -2);
    assert_eq!(t.active_jobs(), 0);
    assert_text(t.canvas(), b"spawn failed");
    assert!(t.job_started(program::FAULT).is_some());
}

#[test]
fn operator_changes_only_for_focused_printable_presses() {
    let mut o = Operator::new_const();
    assert!(!o.press(false, true, press(4)));
    assert!(o.press(true, true, press(4)));
    assert!(!o.press(true, false, press(5)));
    assert!(!o.press(true, true, press(0x3f)));
    assert_eq!(o.redraws(), 1);
}

#[test]
fn operator_render_shows_real_epoch_tick_redraw_and_held_state() {
    let mut o = Operator::new_const();
    assert!(o.press(true, true, press(4)));
    let mut c = Canvas::new_const();
    let held = Baseline {
        modifiers: 0,
        keys: [4, 0, 0, 0, 0, 0],
        key_count: 1,
    };
    o.render(&mut c, 1234, 7, Some(held));
    assert!(c.cell_matches(0, 0, b'A', 0xe0, 0x10));
    let mut found_tick = false;
    for column in 0..COLUMNS - 3 {
        found_tick |= c.cell_matches(column, 2, b'1', 0xe0, 0x10)
            && c.cell_matches(column + 1, 2, b'2', 0xe0, 0x10)
            && c.cell_matches(column + 2, 2, b'3', 0xe0, 0x10)
            && c.cell_matches(column + 3, 2, b'4', 0xe0, 0x10);
    }
    assert!(found_tick);
}

struct DrawnOperator {
    operator: Operator,
    epoch: u64,
    canvas: Canvas,
}

impl mwm_frame_record::FrameClient for DrawnOperator {
    fn operator_state(&self) -> Option<mwm_frame_record::OperatorState> {
        Some(mwm_frame_record::OperatorState {
            redraws: self.operator.redraws(),
            epoch: self.epoch,
        })
    }

    fn render(&mut self, tick: u64, state: Option<mwm_frame_record::OperatorState>) -> u64 {
        let state = state.unwrap();
        assert_eq!(state.redraws, self.operator.redraws());
        self.operator.render(&mut self.canvas, tick, state.epoch, None);
        mwm_successor::fnv(self.canvas.pixels())
    }
}

fn row_text(c: &Canvas, row: usize, bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .all(|(column, &byte)| c.cell_matches(column, row, byte, 0xe0, 0x10))
}

#[test]
fn input_during_frame_send_belongs_to_the_next_frame() {
    // native-06: frame 10 is drawn at tick 4875 with focus epoch 1 and no
    // redraws; input records 19-22 (F6 press/release, x press/release) are
    // applied while frame 10 is still being sent, and the send ends at 5192.
    let mut client = DrawnOperator {
        operator: Operator::new_const(),
        epoch: 1,
        canvas: Canvas::new_const(),
    };
    let time = core::cell::Cell::new(4875u64);
    // Every clock read advances time, so a post-draw read is distinguishable.
    let tick_now = || {
        let tick = time.get();
        time.set(tick + 1);
        tick
    };
    let mut records = Vec::new();
    let mut drawn_hash = 0;
    mwm_frame_record::present(
        &mut client,
        29,
        10,
        &tick_now,
        |c: &mut DrawnOperator, tick| {
            assert_eq!(tick, 4875);
            drawn_hash = mwm_successor::fnv(c.canvas.pixels());
            assert!(row_text(&c.canvas, 4, b"local redraws: 0"));
            c.epoch = 2;
            assert!(!c.operator.press(true, true, press(0x3f)));
            assert!(c.operator.press(true, true, press(0x1b)));
            time.set(5192);
            Ok::<(), ()>(())
        },
        |record| {
            records.push(record.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        records,
        [
            format!("MWM SESSION FRAME session=29 sequence=10 hash={drawn_hash} tick=4875\n"),
            "MWM SESSION OPERATOR sequence=10 redraw=0 epoch=1\n".to_string(),
        ]
    );

    records.clear();
    time.set(5484);
    mwm_frame_record::present(
        &mut client,
        29,
        11,
        &tick_now,
        |c: &mut DrawnOperator, tick| {
            assert_eq!(tick, 5484);
            drawn_hash = mwm_successor::fnv(c.canvas.pixels());
            assert!(row_text(&c.canvas, 3, b"focus epoch: 2"));
            assert!(row_text(&c.canvas, 4, b"local redraws: 1"));
            time.set(5800);
            Ok::<(), ()>(())
        },
        |record| {
            records.push(record.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        records,
        [
            format!("MWM SESSION FRAME session=29 sequence=11 hash={drawn_hash} tick=5484\n"),
            "MWM SESSION OPERATOR sequence=11 redraw=1 epoch=2\n".to_string(),
        ]
    );
}
