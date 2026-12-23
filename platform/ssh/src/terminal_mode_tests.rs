//! A program that selects a terminal mode keeps its SSH session: the real
//! Connection control dispatcher, keyboard producer and line discipline.
use super::*;
use crate::keyboard_wire::{
    Decoder, Direction, Frame, InputKind, Kind, MAX_FRAME, Provenance, Refusal,
};
use std::cell::Cell;

const ECHO: u8 = 1;
const ISIG: u8 = 2;
const ICRNL: u8 = 4;
const ONLCR: u8 = 8;

struct Child {
    request: Option<ControlRequest>,
    replies: Vec<(u8, String)>,
    events: Vec<Frame>,
    interrupts: u32,
    retired: Rc<Cell<bool>>,
}
impl SessionChild for Child {
    fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { Ok(Some(bytes.len())) }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
    fn terminate(&mut self) { self.retired.set(true); }
    fn has_input_controller(&self) -> bool { true }
    fn interrupt(&mut self) -> bool { self.interrupts += 1; true }
    fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> { Ok(self.request.take()) }
    fn control_reply(&mut self, status: u8, text: &str) { self.replies.push((status, text.into())); }
    fn foreground_provenance(&self) -> Provenance {
        Provenance { stdin: InputKind::Terminal, stdout_terminal: true, stderr_terminal: true }
    }
    fn terminal_fifo_empty(&self) -> io::Result<bool> { Ok(true) }
    fn foreground_outstanding(&self) -> io::Result<(usize, usize)> { Ok((0, 4096)) }
    fn foreground_event(&mut self, bytes: &[u8], _: bool) -> io::Result<bool> {
        let mut decoder = Decoder::new(Direction::ProducerToOwner);
        for &byte in bytes {
            if let Some(frame) = decoder.push(byte).unwrap() { self.events.push(frame); }
        }
        Ok(true)
    }
}
struct NoSpawn;
impl Spawner for NoSpawn {
    type Child = Child;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!() }
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> { panic!() }
}
struct Session {
    conn: Connection<Child>,
    retired: Rc<Cell<bool>>,
    request: u64,
}
impl Session {
    fn new() -> Self {
        let retired = Rc::new(Cell::new(false));
        let mut conn = Connection::new(7, Instant::now());
        conn.session.child = Some(Child {
            request: None, replies: Vec::new(), events: Vec::new(), interrupts: 0, retired: retired.clone(),
        });
        conn.session.tty = Some(LineDiscipline::new());
        let mut session = Self { conn, retired, request: 0 };
        // The shell runs a command: its prompt, then command input mode.
        session.mode(1);
        session.mode(0);
        session.conn.session.echo.clear();
        session
    }
    fn child(&mut self) -> &mut Child { self.conn.session.child.as_mut().unwrap() }
    fn dispatch(&mut self, request: ControlRequest) {
        self.child().request = Some(request);
        assert!(self.conn.control(&mut NoSpawn, Instant::now()));
        assert!(!self.retired.get() && self.conn.session.exit.is_none(), "the session ended");
    }
    fn mode(&mut self, mode: u8) { self.dispatch(ControlRequest::InputMode(mode, Vec::new())); }
    /// One shell operation; the producer's answer.
    fn operation(&mut self, kind: Kind, payload: &[u8]) -> Frame {
        self.request += 1;
        let mut bytes = [0; MAX_FRAME];
        let count = Frame::new(kind, 1, 1, self.request, payload).unwrap().encode(&mut bytes).unwrap();
        self.dispatch(ControlRequest::Foreground(bytes[..count].to_vec()));
        self.child().events.pop().expect("an answer")
    }
    fn acquire(&mut self, flags: u8) {
        let role = self.child().foreground_provenance().encode();
        let prepared = self.operation(Kind::PrepareTerminal, &[role[0], role[1], role[2], flags]);
        assert_eq!(prepared.kind, Kind::Prepared);
        assert_eq!(self.operation(Kind::Commit, &[]).kind, Kind::Ready);
    }
    fn type_keys(&mut self, bytes: &[u8]) {
        let prefix = self.conn.log_prefix.clone();
        self.conn.session.terminal_input(Some(bytes), &prefix, crate::foreground::boot_ticks(Instant::now()));
    }
    fn keys(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.child().events).iter()
            .inspect(|frame| assert_eq!(frame.kind, Kind::Key))
            .flat_map(|frame| frame.payload().to_vec()).collect()
    }
    fn echo(&mut self) -> Vec<u8> { std::mem::take(&mut self.conn.session.echo) }
    fn assert_line_editing(&mut self) {
        self.mode(0);
        self.mode(1);
        self.conn.session.stdin.clear();
        self.echo();
        self.type_keys(b"echp\x7fo ok\r");
        assert_eq!(self.conn.session.stdin, b"echo ok\n");
        assert!(self.echo().starts_with(b"echp"));
    }
}

#[test]
fn a_raw_program_reads_single_keys_changes_mode_and_exits() {
    let mut session = Session::new();
    session.acquire(0);
    session.type_keys(b"a\r\x03\x1b");
    assert_eq!(session.keys(), b"a\r\x03\x1b", "raw keys arrive unchanged, ^C included");
    assert!(session.echo().is_empty(), "raw mode does not echo");
    assert_eq!(session.child().interrupts, 0);

    assert_eq!(session.operation(Kind::TerminalMode, &[ECHO | ISIG | ICRNL | ONLCR]).kind, Kind::TerminalModeSet);
    session.type_keys(b"b\r");
    assert_eq!(session.keys(), b"b\n");
    assert_eq!(session.echo(), b"b\r\n");

    assert_eq!(session.operation(Kind::Retire, &[]).kind, Kind::Restored);
    assert!(session.conn.session.foreground.cooked());
    session.assert_line_editing();
}

#[test]
fn ctrl_c_interrupts_a_program_that_kept_interrupt_keys() {
    let mut session = Session::new();
    session.acquire(ISIG);
    session.type_keys(b"x\x03");
    assert_eq!(session.child().interrupts, 1);
    assert_eq!(session.operation(Kind::Retire, &[]).kind, Kind::Restored);
    session.assert_line_editing();
}

#[test]
fn a_late_mode_change_is_refused_without_ending_the_session() {
    let mut session = Session::new();
    session.acquire(0);
    assert_eq!(session.operation(Kind::Retire, &[]).kind, Kind::Restored);
    let answer = session.operation(Kind::TerminalMode, &[ECHO]);
    assert_eq!((answer.kind, answer.payload()), (Kind::Refused, &[Refusal::Stale as u8][..]));
    session.assert_line_editing();
}

#[test]
fn output_processing_follows_the_selected_mode() {
    let mut session = Session::new();
    let shown = |session: &Session| {
        let mut out = Vec::new();
        session.conn.session.foreground.output(b"a\nb", &mut out);
        out
    };
    assert_eq!(shown(&session), b"a\r\nb");
    session.acquire(0);
    assert_eq!(shown(&session), b"a\nb");
    session.operation(Kind::TerminalMode, &[ONLCR]);
    assert_eq!(shown(&session), b"a\r\nb");
    session.operation(Kind::TerminalMode, &[0]);
    session.operation(Kind::Retire, &[]);
    assert_eq!(shown(&session), b"a\r\nb");
}
