use super::*;
use crate::conn::{Exit, MachineRequest};
use std::cell::RefCell;
use std::io;
use std::rc::Rc;
#[test]
fn switching_back_after_large_output_preserves_session_identity() {
    let mut m: Manager<Child> = Manager::new(true);
    m.output.clear();
    m.remember(0, &vec![b'x'; HISTORY]);
    m.output.clear();
    m.redraw();
    let mut displayed = Vec::new();
    while !m.output.is_empty() {
        m.output(|bytes| {
            displayed.extend_from_slice(bytes);
            bytes.len()
        });
    }
    let text = String::from_utf8(displayed).unwrap();
    assert!(text.contains("Console 1."));
    assert!(text.contains("history replay truncated"));
}
#[derive(Default)]
struct State {
    input: Vec<u8>,
    stdin_limit: usize,
    interrupted: usize,
    closed: bool,
    ended: bool,
    killed: bool,
    control_closed: bool,
    requests: std::collections::VecDeque<ControlRequest>,
    path_queries: Vec<crate::tty::completion::Query>,
    replies: Vec<(u8, String)>,
    foreground_events: Vec<crate::keyboard_wire::Frame>,
    fifo_pending: bool,
    stdout_query_fails: bool,
    stdout_never_idles: bool,
    stdout_closed: bool,
    key_outstanding: usize,
    /// The child's stdout pipe as sshd sees it (empty: nothing to read).
    stdout: std::collections::VecDeque<u8>,
    output_reads: [usize; 2],
    descendant_holds_stdout: bool,
    /// try_wait's cadence has not come due: it reports no exit yet, while
    /// final_wait (undeferred) sees the real state.
    wait_deferred: bool,
}
struct Child(Rc<RefCell<State>>);
impl SessionChild for Child {
    fn queued_stdout(&self) -> Option<usize> {
        let state = self.0.borrow();
        (!state.stdout_query_fails && !state.stdout_closed).then_some(state.stdout.len())
    }
    fn read_stdout(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let mut state = self.0.borrow_mut();
        state.output_reads[0] += 1;
        if state.stdout_closed {
            return Ok(Some(0));
        }
        if state.stdout.is_empty() && state.stdout_never_idles {
            state.stdout.extend(vec![b'x'; PIPE]);
        }
        if state.stdout.is_empty() {
            return Ok((state.ended && !state.descendant_holds_stdout).then_some(0));
        }
        let n = buf.len().min(state.stdout.len());
        for (slot, byte) in buf.iter_mut().zip(state.stdout.drain(..n)) {
            *slot = byte;
        }
        Ok(Some(n))
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        let mut state = self.0.borrow_mut();
        state.output_reads[1] += 1;
        Ok(state.ended.then_some(0))
    }
    fn write_stdin(&mut self, b: &[u8]) -> io::Result<Option<usize>> {
        let mut state = self.0.borrow_mut();
        let n = if state.stdin_limit == 0 { b.len() } else { b.len().min(state.stdin_limit) };
        state.input.extend_from_slice(&b[..n]);
        Ok(Some(n))
    }
    fn close_stdin(&mut self) {
        self.0.borrow_mut().closed = true;
    }
    fn try_wait(&mut self) -> io::Result<Option<Exit>> {
        let state = self.0.borrow();
        Ok((state.ended && !state.wait_deferred).then_some(Exit::Abnormal))
    }
    fn final_wait(&mut self) -> io::Result<Option<Exit>> {
        Ok(self.0.borrow().ended.then_some(Exit::Abnormal))
    }
    fn terminate(&mut self) {
        self.0.borrow_mut().killed = true;
    }
    fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> {
        if self.0.borrow().control_closed {
            Err("closed".into())
        } else {
            Ok(self.0.borrow_mut().requests.pop_front())
        }
    }
    fn control_reply(&mut self, status: u8, text: &str) {
        self.0.borrow_mut().replies.push((status, text.into()));
    }
    fn path_query(&mut self, query: &crate::tty::completion::Query) -> bool {
        self.0.borrow_mut().path_queries.push(query.clone());
        true
    }
    fn foreground_provenance(&self) -> crate::keyboard_wire::Provenance {
        crate::keyboard_wire::Provenance { stdin: crate::keyboard_wire::InputKind::Terminal, stdout_terminal: true, stderr_terminal: true }
    }
    fn terminal_fifo_empty(&self) -> io::Result<bool> { Ok(!self.0.borrow().fifo_pending) }
    fn foreground_outstanding(&self) -> io::Result<(usize,usize)> { Ok((self.0.borrow().key_outstanding,4096)) }
    fn foreground_event(&mut self, bytes:&[u8], _:bool) -> io::Result<bool> {
        let mut decoder=crate::keyboard_wire::Decoder::new(crate::keyboard_wire::Direction::ProducerToOwner);
        for &b in bytes { if let Some(frame)=decoder.push(b).unwrap() {self.0.borrow_mut().foreground_events.push(frame);} }
        Ok(true)
    }
    fn interrupt(&mut self) -> bool {
        self.0.borrow_mut().interrupted += 1;
        true
    }
}
#[derive(Default)]
struct Spawn {
    children: Vec<Rc<RefCell<State>>>,
    exhausted: bool,
    /// spawn_local answers StartBusy this many more times (#288 R2-2).
    busy: usize,
    /// cancel_local_start calls (#288 review F2).
    local_cancels: usize,
    local_requests: usize,
    clock_requests: Vec<String>,
    configuration_origins: Vec<crate::config_owner::Origin>,
}
impl Spawner for Spawn {
    type Child = Child;
    fn spawn(&mut self, _: &Command, _: Option<&crate::tty::Terminal>) -> io::Result<Child> {
        if self.exhausted {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        let state = Rc::new(RefCell::new(State::default()));
        self.children.push(state.clone());
        Ok(Child(state))
    }
    fn spawn_local(
        &mut self,
        command: &Command,
        terminal: Option<&crate::tty::Terminal>,
    ) -> io::Result<Child> {
        self.local_requests += 1;
        if self.busy > 0 {
            self.busy -= 1;
            return Err(io::Error::new(io::ErrorKind::WouldBlock, StartBusy));
        }
        self.spawn(command, terminal)
    }
    fn cancel_local_start(&mut self) { self.local_cancels += 1; }
    fn clock_request(&mut self, words: &str) -> Result<String, String> {
        self.clock_requests.push(words.into());
        if words == "status" {
            Ok("clock source=rtc-unverified\n".into())
        } else {
            Err("clock: provider disabled\n".into())
        }
    }
    fn configuration_request(&mut self, origin: crate::config_owner::Origin, bytes: &[u8]) -> Result<String, String> {
        assert_eq!(crate::config_request::Request::decode(bytes)?, crate::config_request::Request::Show(None));
        self.configuration_origins.push(origin);
        Ok("configuration observed\n".into())
    }
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
        Ok("requested".into())
    }
}
fn send(m: &mut Manager<Child>, s: &mut Spawn, b: &[u8], t: Instant) {
    m.input(b, t, |token| token == b"enrolled-token", s);
}
#[test]
fn exclusive_retained_sessions_and_unenrolled_refusal() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(false);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    assert!(
        shown.ends_with(
            b"Local sign-in has not been set up.\r\nPress Ctrl-] then k to view system information.\r\n"
        ),
        "{}",
        String::from_utf8_lossy(&shown)
    );
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert!(s.children.is_empty());
    let mut m = Manager::new(true);
    send(
        &mut m,
        &mut s,
        b"enrolled-token\rfirst\r\x1d2enrolled-token\rsecond\r",
        t,
    );
    m.poll(t, &mut s, true);
    assert_eq!(s.children.len(), 2);
    assert_eq!(s.children[0].borrow().input, b"first\n");
    assert_eq!(s.children[1].borrow().input, b"second\n");
    send(&mut m, &mut s, b"\x1d1back\r", t);
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().input, b"first\nback\n");
    assert!(s.children[1].borrow().input == b"second\n");
}
#[test]
fn failures_back_off_globally_and_exhaustion_does_not_loop() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"wrong\r\x1d2enrolled-token\r", t);
    assert!(s.children.is_empty());
    send(
        &mut m,
        &mut s,
        b"enrolled-token\r",
        t + Duration::from_secs(3),
    );
    assert_eq!(s.children.len(), 1);
    send(&mut m, &mut s, b"\x1d1", t);
    s.exhausted = true;
    send(
        &mut m,
        &mut s,
        b"enrolled-token\r",
        t + Duration::from_secs(3),
    );
    assert!(m.sessions[0].next_login > t + Duration::from_secs(3));
    assert!(m.sessions[0].child.is_none());
    send(
        &mut m,
        &mut s,
        b"enrolled-token\r",
        t + Duration::from_secs(4),
    );
    assert!(m.sessions[0].token.is_empty());
}
#[test]
fn editing_interrupt_eof_and_logout_revoke_input() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(
        &mut m,
        &mut s,
        b"enrolled-token\rab\x7fc\r",
        t,
    );
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().input, b"ac\n");
    // The accepted paste rule cancels producer-owned queued lines and the
    // same-batch tail. Previously delivered input is not retracted.
    send(&mut m, &mut s, b"discard\x03\x04", t);
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().interrupted, 1);
    assert_eq!(s.children[0].borrow().input, b"ac\n");
    assert!(!s.children[0].borrow().closed, "same-batch EOF must be discarded");
    for mode in [0, 1] {
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
        m.poll(t, &mut s, true);
    }
    // A physical newline ends the discarded same-batch tail before a new EOF.
    send(&mut m, &mut s, b"\r\x04", t);
    m.poll(t, &mut s, true);
    assert!(s.children[0].borrow().closed);
    send(&mut m, &mut s, b"\x1dl\rstale\r", t);
    assert!(s.children[0].borrow().killed);
    assert!(m.sessions[0].input.is_empty());
    assert!(m.sessions[0].token.is_empty());
    send(
        &mut m,
        &mut s,
        b"enrolled-token\rnew\r",
        t + Duration::from_secs(2),
    );
    m.poll(t + Duration::from_secs(2), &mut s, true);
    assert_eq!(s.children[1].borrow().input, b"new\n");
}

#[test]
fn composition_local_prompt_declares_record_support_unavailable() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().replies.last(), Some(&(0, crate::plain_input::CAPABILITY.into())));
}

fn local_completion_replays_typeahead(switch: bool, repeat_primary: bool) {
    use crate::tty::completion::{Answer, Matches};

    let now = Instant::now() + Duration::from_secs(1);
    let mut manager = Manager::new(true);
    let mut spawner = Spawn::default();
    send(&mut manager, &mut spawner, b"enrolled-token\r", now);
    let first = Rc::clone(&spawner.children[0]);
    first
        .borrow_mut()
        .requests
        .push_back(ControlRequest::InputMode(1, Vec::new()));
    manager.poll(now, &mut spawner, true);
    send(&mut manager, &mut spawner, b"ifc\t --help\r", now);
    let id = {
        let state = first.borrow();
        assert_eq!(state.path_queries.len(), 1);
        assert_eq!(state.path_queries[0].prefix, "ifc");
        assert!(state.input.is_empty());
        state.path_queries[0].id
    };

    if switch {
        send(&mut manager, &mut spawner, b"\x1d2enrolled-token\r", now);
        assert_eq!(manager.active, 1);
    }
    if repeat_primary {
        first
            .borrow_mut()
            .requests
            .push_back(ControlRequest::InputMode(1, Vec::new()));
        manager.poll(now, &mut spawner, true);
        assert_eq!(first.borrow().replies.len(), 2);
    }
    assert!(first.borrow().input.is_empty());
    first
        .borrow_mut()
        .requests
        .push_back(ControlRequest::PathAnswer(Answer {
            id,
            matches: Matches::Unique {
                start: 0,
                word: "ifconfig".into(),
            },
        }));
    // The first poll consumes the answer. The next writes the queued line.
    manager.poll(now, &mut spawner, true);
    manager.poll(now, &mut spawner, true);
    assert_eq!(first.borrow().input, b"ifconfig --help\n");
    if switch {
        assert_eq!(manager.active, 1);
        assert!(spawner.children[1].borrow().input.is_empty());
    }
}

#[test]
fn local_path_answer_replays_typeahead_in_its_own_session() {
    local_completion_replays_typeahead(false, false);
    local_completion_replays_typeahead(true, false);
}

#[test]
fn local_path_answer_replays_typeahead_after_repeated_primary_mode() {
    local_completion_replays_typeahead(true, true);
}

#[test]
fn composition_local_cancel_discards_source_still_owned_by_the_producer() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"queued\r", t);
    assert!(s.children[0].borrow().input.is_empty());
    send(&mut m, &mut s, b"discard\x03", t);
    m.poll(t, &mut s, true);
    let state = s.children[0].borrow();
    assert_eq!(state.interrupted, 1);
    assert!(!state.input.windows(b"queued\n".len()).any(|part| part == b"queued\n"),
        "cancelled producer-owned source was delivered: {:?}", state.input);
}

#[test]
fn composition_local_cancel_never_claims_a_producer_pause() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"discard\x03", t);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(0, Vec::new()));
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().replies.last(),
        Some(&(0, crate::plain_input::CAPABILITY.into())));
}
#[test]
fn shell_death_requires_fresh_authentication_and_discards_history() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\rsecret partial", t);
    s.children[0].borrow_mut().ended = true;
    m.poll(t, &mut s, true);
    assert!(m.sessions[0].child.is_none());
    assert!(m.sessions[0].history.is_empty());
    assert!(m.sessions[0].input.is_empty());
    m.poll(t + Duration::from_secs(100), &mut s, true);
    assert_eq!(s.children.len(), 1);
    send(
        &mut m,
        &mut s,
        b"enrolled-token\r",
        t + Duration::from_secs(2),
    );
    assert_eq!(s.children.len(), 2);
}
#[test]
fn retained_output_is_bounded_and_reports_loss() {
    let mut m = Manager::<Child>::new(true);
    m.remember(0, &vec![b'x'; HISTORY + 12]);
    assert_eq!(m.sessions[0].history.len(), HISTORY);
    assert_eq!(m.sessions[0].lost, 12);
    assert!(m.output.len() <= QUEUE + SLACK);
    let mut output = Vec::new();
    m.output(|bytes| {
        output.extend_from_slice(bytes);
        bytes.len()
    });
    assert!(String::from_utf8_lossy(&output).contains("terminal output lost"));
}

#[test]
fn losing_shell_control_ends_the_session_instead_of_running_without_interrupts() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    s.children[0].borrow_mut().control_closed = true;
    m.poll(t, &mut s, true);
    assert!(s.children[0].borrow().killed);
    assert!(m.sessions[0].child.is_none());
}

#[test]
fn middle_paste_does_not_overflow_local_echo_or_drop_accepted_input() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    send(&mut m, &mut s, &vec![b'a'; 2000], t);
    send(&mut m, &mut s, b"\x1b[H", t);
    m.output.clear();
    m.output_lost = 0;
    send(&mut m, &mut s, &vec![b'b'; 2000], t);
    assert_eq!(m.output_lost, 0);
    assert!(m.output.len() <= 2 * crate::tty::MAX_LINE);
    send(&mut m, &mut s, b"\r", t);
    m.poll(t, &mut s, true);
    assert_eq!(
        s.children[0].borrow().input,
        [vec![b'b'; 2000], vec![b'a'; 2000], vec![b'\n']].concat()
    );
}

#[test]
fn local_authentication_uses_the_reserved_origin_entrypoint() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert_eq!(s.local_requests, 1);
}

#[test]
fn enrolled_clock_requests_use_the_existing_owner_and_return_its_status() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert_eq!(s.children.len(), 1);
    s.children[0]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Clock("status".into()));
    m.poll(t, &mut s, true);
    s.children[0]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Clock("sync".into()));
    m.poll(t, &mut s, true);
    assert_eq!(s.clock_requests, ["status", "sync"]);
    assert_eq!(
        s.children[0].borrow().replies,
        [
            (0, "clock source=rtc-unverified\n".into()),
            (1, "clock: provider disabled\n".into())
        ]
    );
    assert_eq!(s.children.len(), 1);
}

#[test]
fn composition_local_pasted_bursts_are_plain_lines_without_record_waits() {
    let t = Instant::now() + Duration::from_secs(1);
    for marked in [false, true] {
        for chunk in [1, 7, 4096] {
            let mut s = Spawn::default();
            let mut m = Manager::new(true);
            send(&mut m, &mut s, b"enrolled-token\r", t);
            s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
            m.poll(t, &mut s, true);
            let body = b"first\rsecond\r";
            let bytes = if marked {
                [b"\x1b[200~".as_slice(), body, b"\x1b[201~"].concat()
            } else { body.to_vec() };
            for part in bytes.chunks(chunk) {
                send(&mut m, &mut s, part, t);
                m.poll(t, &mut s, true);
            }
            assert_eq!(s.children[0].borrow().input, b"first\nsecond\n", "marked={marked} chunk={chunk}");
            assert!(!m.sessions[0].terminal.input_refused());
            assert!(m.sessions[0].input.is_empty());
        }
    }
}

#[test]
fn composition_local_refusal_has_a_working_logout_and_fresh_login() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    send(&mut m, &mut s, b"\xff\r", t);
    assert!(m.sessions[0].terminal.input_refused());
    let text: Vec<_> = m.sessions[0].history.iter().copied().collect();
    assert!(String::from_utf8_lossy(&text).contains("press Ctrl-C to recover"));
    send(&mut m, &mut s, b"\x03", t);
    for mode in [0, 1] {
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
        m.poll(t, &mut s, true);
    }
    send(&mut m, &mut s, b"\x1dl\r", t);
    assert!(s.children[0].borrow().killed);
    assert!(!m.sessions[0].terminal.input_refused());
    send(&mut m, &mut s, b"enrolled-token\rfresh\r", t + Duration::from_secs(2));
    m.poll(t + Duration::from_secs(2), &mut s, true);
    assert_eq!(s.children[1].borrow().input, b"fresh\n");
}

#[test]
fn composition_local_marked_paste_cancel_keeps_ordinary_line_recovery() {
    let t = Instant::now() + Duration::from_secs(1);
    for delivered in [false, true] {
        let mut s = Spawn::default();
        let mut m = Manager::new(true);
        send(&mut m, &mut s, b"enrolled-token\r", t);
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
        m.poll(t, &mut s, true);
        send(&mut m, &mut s, b"\x1b[200~first\r", t);
        if delivered { m.poll(t, &mut s, true); }
        send(&mut m, &mut s, b"discard\x03\x1b[201~\r", t);
        m.poll(t, &mut s, true);
        assert!(!m.sessions[0].terminal.input_refused(),
            "ordinary local lines entered record recovery after Ctrl-C");
        assert_eq!(s.children[0].borrow().interrupted, 1);
        for mode in [0, 1] {
            s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
            m.poll(t, &mut s, true);
        }
        send(&mut m, &mut s, b"fresh\r", t);
        m.poll(t, &mut s, true);
        let state = s.children[0].borrow();
        assert_eq!(state.input.starts_with(b"first\n"), delivered);
        assert!(state.input.ends_with(b"fresh\n"));
        assert!(!state.input.windows(b"discard".len()).any(|p| p == b"discard"));
    }
}

// Minimal sequences from the steward's contract pilot, exercised through the
// actual Manager/LineDiscipline and existing session child substitute.
#[test]
fn pilot_abandoned_prefix_preserves_the_command_and_never_logs_out() {
    let t = Instant::now() + Duration::from_secs(1);
    for command in [b"echo hi\r".as_slice(), b"ls -l\r"] {
        for chunk in [1, 2, 4096] {
            let mut s = Spawn::default();
            let mut m = Manager::new(true);
            send(&mut m, &mut s, b"enrolled-token\r", t);
            let bytes = [b"\x1d".as_slice(), command].concat();
            for part in bytes.chunks(chunk) {
                send(&mut m, &mut s, part, t);
                m.poll(t, &mut s, true);
            }
            m.poll(t, &mut s, true);
            let state = s.children[0].borrow();
            assert!(!state.killed && !state.closed, "chunk={chunk} command={command:?}");
            let expected = [b"\x1d".as_slice(), &command[..command.len()-1], b"\n"].concat();
            assert_eq!(state.input, expected, "chunk={chunk}");
        }
    }
}

#[test]
fn abandoned_prefix_expires_before_redraw_and_ordinary_command() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    send(&mut m, &mut s, b"\x1d", t);
    m.output.clear();
    send(&mut m, &mut s, b"\x1dr", t + Duration::from_secs(1));
    let shown: Vec<_> = m.output.iter().copied().collect();
    assert!(String::from_utf8_lossy(&shown).contains("Console 1."));
    m.poll(t + Duration::from_secs(1), &mut s, true);
    assert!(s.children[0].borrow().input.is_empty());

    send(&mut m, &mut s, b"\x1d", t);
    send(&mut m, &mut s, b"echo ok\r", t + Duration::from_secs(1));
    m.poll(t + Duration::from_secs(1), &mut s, true);
    assert_eq!(s.children[0].borrow().input, b"echo ok\n");

    m.output.clear();
    send(&mut m, &mut s, b"\x1d", t);
    send(&mut m, &mut s, b"r", t + Duration::from_millis(999));
    let shown: Vec<_> = m.output.iter().copied().collect();
    assert!(String::from_utf8_lossy(&shown).contains("Console 1."));
    assert_eq!(s.children[0].borrow().input, b"echo ok\n");
}

#[test]
fn stale_prefix_cannot_cross_a_session_switch() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\rfirst\r", t);
    send(&mut m, &mut s, b"\x1d", t);
    m.output.clear();
    send(&mut m, &mut s, b"\x1d2enrolled-token\rsecond\r", t + Duration::from_secs(1));
    m.poll(t + Duration::from_secs(1), &mut s, true);
    assert_eq!(m.active, 1);
    assert_eq!(s.children[0].borrow().input, b"first\n");
    assert_eq!(s.children[1].borrow().input, b"second\n");
    let shown: Vec<_> = m.output.iter().copied().collect();
    assert!(String::from_utf8_lossy(&shown).contains("Console 2."));
}

#[test]
fn pilot_logout_requires_an_explicit_enter_confirmation() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    send(&mut m, &mut s, b"\x1dl", t);
    assert!(!s.children[0].borrow().killed);
    let shown: Vec<_> = m.output.iter().copied().collect();
    assert!(String::from_utf8_lossy(&shown).contains("Enter confirms logout"));
    send(&mut m, &mut s, b"\r", t);
    assert!(s.children[0].borrow().killed);
    assert!(s.children[0].borrow().closed);
    assert!(m.sessions[0].input.is_empty());
}

#[test]
fn pilot_cancel_clears_producer_owned_complete_lines_and_the_same_batch_tail() {
    let t = Instant::now() + Duration::from_secs(1);
    for bytes in [b"echo A\recho B\r\x03".as_slice(), b"echo A\r\x03echo B\r"] {
        let mut s = Spawn::default();
        let mut m = Manager::new(true);
        send(&mut m, &mut s, b"enrolled-token\r", t);
        send(&mut m, &mut s, bytes, t);
        m.poll(t, &mut s, true);
        let state = s.children[0].borrow();
        assert!(state.input.is_empty());
        assert_eq!(state.interrupted, 1);
        assert!(!state.killed);
    }
}

#[test]
fn pilot_ctrl_c_cancels_pending_console_commands_without_logout() {
    let t = Instant::now() + Duration::from_secs(1);
    for pending in [b"\x1d".as_slice(), b"\x1dl"] {
        let mut s = Spawn::default();
        let mut m = Manager::new(true);
        send(&mut m, &mut s, b"enrolled-token\r", t);
        send(&mut m, &mut s, pending, t);
        send(&mut m, &mut s, b"\x03\r", t);
        m.poll(t, &mut s, true);
        let state = s.children[0].borrow();
        assert!(!state.killed && !state.closed);
        assert_eq!(state.interrupted, 1);
        assert!(state.input.is_empty());
        assert!(m.escape.is_none() && !m.logout_pending);
    }
}

#[test]
fn pilot_later_input_survives_ctrl_c_after_the_shell_rearms_its_prompt() {
    let t = Instant::now() + Duration::from_secs(1);
    for pending in [b"".as_slice(), b"\x1d", b"\x1dl"] {
        let mut s = Spawn::default();
        let mut m = Manager::new(true);
        send(&mut m, &mut s, b"enrolled-token\r", t);
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
        m.poll(t, &mut s, true);
        send(&mut m, &mut s, pending, t);
        send(&mut m, &mut s, b"\x03", t);
        m.poll(t, &mut s, true);
        // Native sh observes the interrupt, asks mode 0 while discarding,
        // then mode 1 for its new prompt (sh_host::discard_pending_input).
        for mode in [0, 1] {
            s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
            m.poll(t, &mut s, true);
        }
        send(&mut m, &mut s, b"echo ok\r", t);
        m.poll(t, &mut s, true);
        let state = s.children[0].borrow();
        assert_eq!(state.input, b"\necho ok\n", "pending={pending:?}");
        assert_eq!(state.interrupted, 1);
        assert!(!state.killed && !state.closed);
        assert!(m.escape.is_none() && !m.logout_pending);
    }
}

// #179 contract-first controls. Exercise only Manager's public input/poll/end
// calls and the existing fake child's observable writes, replies and lifecycle.
// #fg-ticks: one producer, one clock. The manager is seconds old and the host has been up far longer, so an
// interval from any instant the manager holds is far behind `boot_ticks`: a call site on the wrong clock sets
// or checks a deadline that is off by the host's uptime.
fn boot_clock_acquiring(leave: &[u8]) -> (Instant, Spawn, Manager<Child>) {
    let (now, mut s, mut m) = plain179_login();
    foreground_request(&mut m, &mut s, 0, crate::keyboard_wire::Kind::Prepare, 1, now);
    assert_eq!(m.sessions[0].foreground.producer.phase(), crate::keyboard::Phase::Acquiring);
    send(&mut m, &mut s, leave, now);
    (now, s, m)
}
fn boot_clock_alive_one_tick_before_the_deadline(leave: &[u8], phase: crate::keyboard::Phase) {
    let (now, mut s, mut m) = boot_clock_acquiring(leave);
    assert_eq!(m.sessions[0].foreground.producer.phase(), phase);
    m.poll(now + Duration::from_millis(59_999), &mut s, true);
    assert!(m.sessions[0].child.is_some() && !s.children[0].borrow().killed, "a deadline set on an interval clock expired at once on the boot clock");
    assert_eq!(m.sessions[0].foreground.producer.phase(), phase);
}
#[test] fn local_poll_request_sets_its_deadline_on_the_boot_clock() { boot_clock_alive_one_tick_before_the_deadline(b"", crate::keyboard::Phase::Acquiring); }
#[test] fn local_session_switch_sets_its_deadline_on_the_boot_clock() { boot_clock_alive_one_tick_before_the_deadline(b"\x1d2", crate::keyboard::Phase::Restoring); }
#[test] fn local_maintenance_sets_its_deadline_on_the_boot_clock() { boot_clock_alive_one_tick_before_the_deadline(b"\x1dk", crate::keyboard::Phase::Restoring); }
#[test] fn local_input_sets_its_deadline_on_the_boot_clock() { boot_clock_alive_one_tick_before_the_deadline(b"\x03", crate::keyboard::Phase::Restoring); }
#[test] fn local_poll_tick_checks_the_deadline_on_the_boot_clock() {
    let (now, mut s, mut m) = boot_clock_acquiring(b"");
    m.poll(now + Duration::from_millis(60_000), &mut s, true);
    assert!(m.sessions[0].child.is_none() && s.children[0].borrow().killed, "a deadline set on the boot clock never expired on an interval clock");
}

fn plain179_login() -> (Instant, Spawn, Manager<Child>) {
    let now = Instant::now() + Duration::from_secs(1);
    let mut spawner = Spawn::default();
    let mut manager = Manager::new(true);
    send(&mut manager, &mut spawner, b"enrolled-token\r", now);
    assert_eq!(spawner.children.len(), 1);
    (now, spawner, manager)
}

fn plain179_mode(manager: &mut Manager<Child>, spawner: &mut Spawn, now: Instant, mode: u8) -> (u8, String) {
    spawner.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
    manager.poll(now, spawner, true);
    spawner.children[0].borrow().replies.last().expect("control reply").clone()
}

fn plain179_alive(state: &State) {
    assert!(!state.closed, "refusal must not close the child input");
    assert!(!state.killed, "refusal must not terminate the child");
    assert!(!state.ended, "the fake child is still running");
}

#[test]
fn plain179_mode4_acknowledges_pause_and_clears_only_undelivered_queue() {
    let (now, mut spawner, mut manager) = plain179_login();
    send(&mut manager, &mut spawner, b"already delivered\r", now);
    manager.poll(now, &mut spawner, true);
    send(&mut manager, &mut spawner, b"echo queued > /must-not-run\r", now);
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 4),
               (crate::control::INPUT_PAUSED, "plain-discard-v1".into()));
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    assert_eq!(state.input, b"already delivered\n", "producer-owned bytes were not fenced before acknowledgement");
    assert_eq!(state.interrupted, 0, "mode 4 is refusal, not the operator's cancellation");
    plain179_alive(&state);
}

#[test]
fn plain179_quarantine_discards_multiline_heredoc_suffix_and_console_logout() {
    for suffix in [
        b"quote body\r' > /refused\recho bad > /suffix\r".as_slice(),
        b"heredoc body\rEOF\recho bad > /suffix\r",
        b"\r\r\x1dl\recho bad > /suffix\r",
    ] {
        let (now, mut spawner, mut manager) = plain179_login();
        plain179_mode(&mut manager, &mut spawner, now, 4);
        send(&mut manager, &mut spawner, suffix, now);
        manager.poll(now, &mut spawner, true);
        assert_eq!(spawner.children.len(), 1);
        let state = spawner.children[0].borrow();
        assert!(state.input.is_empty(), "quarantined suffix reached the child: {suffix:?}");
        assert_eq!(state.interrupted, 0);
        plain179_alive(&state);
    }
}

#[test]
fn plain179_modes1_and2_cannot_reopen_before_explicit_cancel() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 4);
    for mode in [1, 2, 1, 2] {
        let reply = plain179_mode(&mut manager, &mut spawner, now, mode);
        assert_eq!(reply.1, "plain-discard-v1");
        send(&mut manager, &mut spawner, b"echo early > /suffix\r", now);
        manager.poll(now, &mut spawner, true);
    }
    let state = spawner.children[0].borrow();
    assert!(state.input.is_empty());
    assert_eq!(state.interrupted, 0);
    plain179_alive(&state);
}

#[test]
fn plain179_ctrl_c_discards_whole_batch_and_repetition_never_unpauses() {
    for batches in [
        vec![b"old\x03echo same-batch > /suffix\r".as_slice()],
        vec![b"old".as_slice(), b"\x03", b"echo later-but-still-paused > /suffix\r"],
    ] {
        let (now, mut spawner, mut manager) = plain179_login();
        plain179_mode(&mut manager, &mut spawner, now, 4);
        for batch in batches { send(&mut manager, &mut spawner, batch, now); }
        manager.poll(now, &mut spawner, true);
        for _ in 0..3 {
            send(&mut manager, &mut spawner, b"\x03\x1dl\recho again > /suffix\r", now);
            manager.poll(now, &mut spawner, true);
        }
        let state = spawner.children[0].borrow();
        assert!(state.input.is_empty());
        assert_eq!(state.interrupted, 1, "only the first explicit cancellation transitions the refusal");
        plain179_alive(&state);
    }
}

#[test]
fn plain179_mode0_pause_precedes_rearm_and_only_separate_fresh_line_reaches_child() {
    let (now, mut spawner, mut manager) = plain179_login();
    // Pending console selectors from the rejected source must not turn the
    // fresh line's Enter into logout after recovery.
    send(&mut manager, &mut spawner, b"\x1dl", now);
    plain179_mode(&mut manager, &mut spawner, now, 4);
    send(&mut manager, &mut spawner, b"\x03echo same-batch > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    for mode in [1, 2] {
        plain179_mode(&mut manager, &mut spawner, now, mode);
        send(&mut manager, &mut spawner, b"echo before-drain > /suffix\r", now);
        manager.poll(now, &mut spawner, true);
        assert!(spawner.children[0].borrow().input.is_empty());
    }
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 0),
               (crate::control::INPUT_PAUSED, "plain-discard-v1".into()));
    send(&mut manager, &mut spawner, b"echo while-draining > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    assert!(spawner.children[0].borrow().input.is_empty());
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 1), (0, "plain-discard-v1".into()));
    send(&mut manager, &mut spawner, b"echo deliberately fresh\r", now);
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    assert_eq!(state.input, b"echo deliberately fresh\n");
    assert_eq!(state.interrupted, 1);
    plain179_alive(&state);
}

#[test]
fn plain179_rearm_waits_for_upstream_to_drain() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 4);
    send(&mut manager, &mut spawner, b"\x03echo same-batch > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 0),
               (crate::control::INPUT_PAUSED, "plain-discard-v1".into()));
    // Upstream still holds bytes from the refused source: a rearm request
    // must not reopen input yet.
    spawner.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    manager.poll(now, &mut spawner, false);
    assert_eq!(spawner.children[0].borrow().replies.last().unwrap().0, crate::control::INPUT_REFUSED);
    send(&mut manager, &mut spawner, b"echo undrained > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    assert!(spawner.children[0].borrow().input.is_empty());
    // Drained: the same request reopens, and only a fresh line arrives.
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 1), (0, "plain-discard-v1".into()));
    send(&mut manager, &mut spawner, b"echo fresh\r", now);
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    assert_eq!(state.input, b"echo fresh\n");
    plain179_alive(&state);
}

#[test]
fn plain179_child_end_and_control_disconnect_retire_quarantine_before_new_login() {
    for disconnect in [false, true] {
        let (now, mut spawner, mut manager) = plain179_login();
        plain179_mode(&mut manager, &mut spawner, now, 4);
        send(&mut manager, &mut spawner, b"\x1dl\rdiscarded\r", now);
        if disconnect { spawner.children[0].borrow_mut().control_closed = true; }
        else { spawner.children[0].borrow_mut().ended = true; }
        manager.poll(now, &mut spawner, true);
        assert!(spawner.children[0].borrow().closed);
        assert!(spawner.children[0].borrow().killed);
        let later = now + Duration::from_secs(2);
        send(&mut manager, &mut spawner, b"enrolled-token\recho new session\r", later);
        manager.poll(later, &mut spawner, true);
        assert_eq!(spawner.children.len(), 2);
        let fresh = spawner.children[1].borrow();
        assert_eq!(fresh.input, b"echo new session\n");
        assert_eq!(fresh.interrupted, 0);
        plain179_alive(&fresh);
    }
}

#[test]
fn plain179_end_all_retires_paused_session_and_never_reauthenticates() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 4);
    send(&mut manager, &mut spawner, b"\x1dl\rdiscarded\r", now);
    manager.end_all(now);
    send(&mut manager, &mut spawner, b"enrolled-token\recho after end\r", now + Duration::from_secs(2));
    manager.poll(now + Duration::from_secs(2), &mut spawner, true);
    assert_eq!(spawner.children.len(), 1);
    let retired = spawner.children[0].borrow();
    assert!(retired.input.is_empty());
    assert!(retired.closed && retired.killed);
}

#[test]
fn plain179_pause_ack_before_cancel_cannot_authorize_rearm_after_cancel() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 4);
    // In this new plain capability, mode 0 before cancellation reports
    // refusal; it cannot vouch that a recovery boundary already arrived.
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 0),
               (crate::control::INPUT_REFUSED, "plain-discard-v1".into()));
    send(&mut manager, &mut spawner, b"\x03echo cancelled-batch > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    plain179_mode(&mut manager, &mut spawner, now, 1);
    send(&mut manager, &mut spawner, b"echo stale-pause-ack > /suffix\r", now);
    manager.poll(now, &mut spawner, true);
    assert!(spawner.children[0].borrow().input.is_empty());
    // Mode 0 acknowledges a writer pause. The native client must drain
    // after that acknowledgement before it deliberately asks mode 1.
    assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 0),
               (crate::control::INPUT_PAUSED, "plain-discard-v1".into()));
    plain179_mode(&mut manager, &mut spawner, now, 1);
    send(&mut manager, &mut spawner, b"echo separate after fresh pause\r", now);
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    assert_eq!(state.input, b"echo separate after fresh pause\n");
    assert_eq!(state.interrupted, 1);
    plain179_alive(&state);
}

#[test]
fn plain179_terminal_line_guard_enters_the_same_cancel_recovery() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 1);
    send(&mut manager, &mut spawner, &vec![b'x'; crate::tty::MAX_LINE + 1], now);
    manager.poll(now, &mut spawner, true);
    let reply = plain179_mode(&mut manager, &mut spawner, now, 3);
    assert_eq!(reply, (crate::control::INPUT_REFUSED, "plain-discard-v1".into()));
    plain179_mode(&mut manager, &mut spawner, now, 0);
    plain179_mode(&mut manager, &mut spawner, now, 1);
    send(&mut manager, &mut spawner, b"echo stale > /victim\r", now);
    manager.poll(now, &mut spawner, true);
    assert_eq!(spawner.children[0].borrow().input, b"\n");
    send(&mut manager, &mut spawner, b"\x03echo same-batch > /victim\r", now);
    plain179_mode(&mut manager, &mut spawner, now, 0);
    plain179_mode(&mut manager, &mut spawner, now, 1);
    send(&mut manager, &mut spawner, b"echo fresh\r", now);
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    assert_eq!(state.input, b"\necho fresh\n");
    assert_eq!(state.interrupted, 1); // only the explicit operator cancellation
    plain179_alive(&state);
}

#[test]
fn review179_same_batch_selector_after_terminal_refusal_cannot_log_out() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 1);
    let mut batch = vec![b'x'; crate::tty::MAX_LINE + 1];
    batch.extend_from_slice(b"\x1dl\r");
    send(&mut manager, &mut spawner, &batch, now);
    manager.poll(now, &mut spawner, true);
    let state = spawner.children[0].borrow();
    plain179_alive(&state);
    assert!(!state.killed && !state.closed, "pasted selector in the refusal batch ended the session");
}

#[test]
fn review179_128_byte_chunks_selector_after_terminal_refusal_cannot_log_out() {
    let (now, mut spawner, mut manager) = plain179_login();
    plain179_mode(&mut manager, &mut spawner, now, 1);
    let mut batch = vec![b'x'; crate::tty::MAX_LINE + 1];
    batch.extend_from_slice(b"\x1dl\r");
    for chunk in batch.chunks(128) { send(&mut manager, &mut spawner, chunk, now); manager.poll(now, &mut spawner, true); }
    let state = spawner.children[0].borrow();
    assert!(!state.killed && !state.closed, "pasted selector after refusal ended the session");
}

#[test]
fn review179_refusal_tail_cancellation_preserves_a_separate_fresh_command() {
    for chunk_size in [128, crate::tty::MAX_LINE + 128] {
        let (now, mut spawner, mut manager) = plain179_login();
        plain179_mode(&mut manager, &mut spawner, now, 1);
        let mut batch = vec![b'x'; crate::tty::MAX_LINE + 1];
        batch.extend_from_slice(b"\x1dl\r\x03echo forbidden > /suffix\r");
        for chunk in batch.chunks(chunk_size) {
            send(&mut manager, &mut spawner, chunk, now);
            manager.poll(now, &mut spawner, true);
        }
        {
            let state = spawner.children[0].borrow();
            plain179_alive(&state);
            assert_eq!(state.interrupted, 1);
            assert_eq!(state.input, b"\n"); // only the existing pre-ack read wake
        }
        assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 0),
                   (crate::control::INPUT_PAUSED, "plain-discard-v1".into()));
        assert_eq!(plain179_mode(&mut manager, &mut spawner, now, 1),
                   (0, "plain-discard-v1".into()));
        send(&mut manager, &mut spawner, b"echo separate fresh command\r", now);
        manager.poll(now, &mut spawner, true);
        let state = spawner.children[0].borrow();
        plain179_alive(&state);
        assert_eq!(state.input, b"\necho separate fresh command\n");
    }
}

#[test]
fn configuration_control_uses_actual_enrolled_local_session_basis() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut spawn = Spawn::default();
    let mut manager = Manager::new(true);
    send(&mut manager, &mut spawn, b"enrolled-token\r\x1d2enrolled-token\r", t);
    for child in &spawn.children {
        child.borrow_mut().requests.push_back(ControlRequest::Configuration(
            crate::config_request::Request::Show(None).encode()));
    }
    manager.poll(t, &mut spawn, true);
    assert_eq!(spawn.configuration_origins, [
        crate::config_owner::Origin { session: 1, generation: 0, local: true },
        crate::config_owner::Origin { session: 2, generation: 0, local: true },
    ]);
    for child in &spawn.children { assert_eq!(child.borrow().replies.last().unwrap().0, 0); }
}

fn foreground_request(m:&mut Manager<Child>,s:&mut Spawn,id:usize,kind:crate::keyboard_wire::Kind,request:u64,t:Instant) {
    use crate::keyboard_wire::{Frame,Kind,Provenance,InputKind,MAX_FRAME};
    let provenance=Provenance{stdin:InputKind::Terminal,stdout_terminal:true,stderr_terminal:true}.encode();
    let frame=Frame::new(kind,id as u64+1,1,request,if kind==Kind::Prepare{&provenance}else{&[]}).unwrap();
    let mut bytes=[0;MAX_FRAME];let n=frame.encode(&mut bytes).unwrap();
    s.children[id].borrow_mut().requests.push_back(ControlRequest::Foreground(bytes[..n].to_vec()));m.poll(t,s,true);
}
#[test]
fn foreground_local_selector_batch_routes_keys_to_current_session_and_hidden_exit_is_local() {
    use crate::keyboard_wire::Kind;
    let t=Instant::now()+Duration::from_secs(1);let mut s=Spawn::default();let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\r\x1d2enrolled-token\r",t);
    foreground_request(&mut m,&mut s,1,Kind::Prepare,1,t);foreground_request(&mut m,&mut s,1,Kind::Commit,2,t);
    send(&mut m,&mut s,b"\x1d1first\r\x1d2q",t);
    assert_eq!(m.sessions[0].input,b"first\n");assert!(m.sessions[1].input.is_empty());
    assert_eq!(s.children[1].borrow().foreground_events.last().unwrap().payload(),b"q");
    send(&mut m,&mut s,b"\x1d1",t);s.children[1].borrow_mut().ended=true;m.poll(t,&mut s,true);
    assert!(m.sessions[0].child.is_some());assert!(m.sessions[1].child.is_none());assert_eq!(m.active,0);
}
#[test]
fn foreground_local_pending_fifo_and_focus_loss_refuse_without_consuming_input() {
    use crate::keyboard_wire::{Kind,Refusal};
    let t=Instant::now()+Duration::from_secs(1);let mut s=Spawn::default();let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\r",t);
    foreground_request(&mut m,&mut s,0,Kind::Prepare,1,t);
    s.children[0].borrow_mut().fifo_pending=true;
    foreground_request(&mut m,&mut s,0,Kind::Commit,2,t);
    assert_eq!(s.children[0].borrow().foreground_events.last().unwrap().payload(),&[Refusal::PendingInput as u8]);
    assert!(s.children[0].borrow().fifo_pending);assert!(m.sessions[0].foreground.cooked());
    s.children[0].borrow_mut().fifo_pending=false;
    // Same child needs a fresh generation; use a fresh conversation here.
    m.sessions[0].foreground=crate::foreground::Foreground::default();
    foreground_request(&mut m,&mut s,0,Kind::Prepare,3,t);
    send(&mut m,&mut s,b"\x1d2",t);
    assert_eq!(m.sessions[0].foreground.producer.phase(),crate::keyboard::Phase::Restoring);
    assert!(!m.sessions[0].foreground.producer.keys_enabled());
    foreground_request(&mut m,&mut s,0,Kind::Retire,4,t);
    assert!(m.sessions[0].foreground.cooked());assert_eq!(m.active,1);
}
#[test]
fn foreground_maintenance_notifications_suspend_and_resume_only_selected_view() {
    use crate::keyboard_wire::Kind;
    let t=Instant::now()+Duration::from_secs(1);let mut s=Spawn::default();let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\r",t);
    foreground_request(&mut m,&mut s,0,Kind::Prepare,1,t);foreground_request(&mut m,&mut s,0,Kind::Commit,2,t);
    send(&mut m,&mut s,b"\x1dkmaintenance bytes",t);
    assert!(!m.sessions[0].foreground.producer.keys_enabled());
    assert!(!s.children[0].borrow().foreground_events.iter().any(|f|f.kind==Kind::Key));
    send(&mut m,&mut s,b"\x1drq",t);
    assert!(m.sessions[0].foreground.producer.keys_enabled());
    assert_eq!(s.children[0].borrow().foreground_events.last().unwrap().payload(),b"q");
    assert!(m.sessions[0].input.is_empty());
}
#[test]
fn foreground_kernel_notifications_cross_quarantine_in_split_batches_only() {
    let t=Instant::now()+Duration::from_secs(1);let mut s=Spawn::default();let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\r",t);
    m.sessions[0].recovery.pause();
    send(&mut m,&mut s,b"\x1d",t);send(&mut m,&mut s,b"k",t);assert!(m.maintenance);
    send(&mut m,&mut s,b"\x1d",t);send(&mut m,&mut s,b"r\x1d2\x1dl\recho stale\r",t);
    assert!(!m.maintenance);assert_eq!(m.active,0);assert!(m.sessions[0].child.is_some());
    assert!(m.sessions[0].input.is_empty());assert!(s.children[0].borrow().input.is_empty());
}

fn terminal_request(m: &mut Manager<Child>, s: &mut Spawn, kind: crate::keyboard_wire::Kind, request: u64, payload: &[u8], t: Instant) -> crate::keyboard_wire::Frame {
    use crate::keyboard_wire::{Frame, MAX_FRAME};
    let mut bytes = [0; MAX_FRAME];
    let count = Frame::new(kind, 1, 1, request, payload).unwrap().encode(&mut bytes).unwrap();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::Foreground(bytes[..count].to_vec()));
    m.poll(t, s, true);
    assert!(m.sessions[0].child.is_some() && !s.children[0].borrow().killed, "{kind:?} ended the console session");
    s.children[0].borrow_mut().foreground_events.pop().expect("an answer")
}

fn shown(m: &mut Manager<Child>) -> Vec<u8> {
    let mut out = Vec::new();
    while !m.output.is_empty() { m.output(|bytes| { out.extend_from_slice(bytes); bytes.len() }); }
    out
}

#[test]
fn a_raw_program_keeps_the_console_session_and_restores_its_line_discipline() {
    use crate::keyboard_wire::{InputKind, Kind, Provenance};
    let t = Instant::now() + Duration::from_secs(1);
    let (mut s, mut m) = (Spawn::default(), Manager::new(true));
    send(&mut m, &mut s, b"enrolled-token\r", t);
    for mode in [1, 0] {
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
        m.poll(t, &mut s, true);
    }
    shown(&mut m);
    let role = Provenance { stdin: InputKind::Terminal, stdout_terminal: true, stderr_terminal: true }.encode();
    // Raw: no echo, interrupt key, input or output translation.
    assert_eq!(terminal_request(&mut m, &mut s, Kind::PrepareTerminal, 1, &[role[0], role[1], role[2], 0], t).kind, Kind::Prepared);
    assert_eq!(terminal_request(&mut m, &mut s, Kind::Commit, 2, &[], t).kind, Kind::Ready);
    send(&mut m, &mut s, b"q\r\x03", t);
    assert_eq!(s.children[0].borrow_mut().foreground_events.pop().unwrap().payload(), b"q\r\x03");
    assert_eq!(s.children[0].borrow().interrupted, 0);
    s.children[0].borrow_mut().stdout.extend(b"RAW\nRAW");
    m.poll(t, &mut s, true);
    assert_eq!(shown(&mut m), b"RAW\nRAW", "no echo and no added carriage return");
    assert!(!String::from_utf8_lossy(m.sessions[0].history.make_contiguous()).contains("RAW"),
        "a full-screen program's output is not replayed as console history");
    // Echo, interrupt key, CR to LF, LF to CRLF.
    assert_eq!(terminal_request(&mut m, &mut s, Kind::TerminalMode, 3, &[15], t).kind, Kind::TerminalModeSet);
    send(&mut m, &mut s, b"w\r", t);
    assert_eq!(s.children[0].borrow_mut().foreground_events.pop().unwrap().payload(), b"w\n");
    s.children[0].borrow_mut().stdout.extend(b"C\nD");
    m.poll(t, &mut s, true);
    assert_eq!(shown(&mut m), b"w\r\nC\r\nD");
    send(&mut m, &mut s, b"\x03", t);
    assert_eq!(s.children[0].borrow().interrupted, 1);
    assert_eq!(terminal_request(&mut m, &mut s, Kind::Retire, 4, &[], t).kind, Kind::Restored);
    assert!(m.sessions[0].foreground.cooked());
    for mode in [0, 1] {
        s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
        m.poll(t, &mut s, true);
    }
    let prompt = m.sessions[0].terminal.prompt_bytes().to_vec();
    s.children[0].borrow_mut().stdout.extend(prompt);
    m.poll(t, &mut s, true);
    shown(&mut m);
    s.children[0].borrow_mut().input.clear();
    send(&mut m, &mut s, b"echp\x7fo ok\r", t);
    m.poll(t, &mut s, true);
    assert_eq!(s.children[0].borrow().input, b"echo ok\n");
    assert!(shown(&mut m).starts_with(b"echp"));
}

#[test]
fn terminal_foreground_death_and_focus_cut_restore_the_presenter() {
    use crate::keyboard_wire::{Frame, InputKind, Kind, MAX_FRAME, Provenance};

    for focus_cut in [false, true] {
        let t = Instant::now() + Duration::from_secs(1);
        let mut spawn = Spawn::default();
        let mut manager = Manager::new(true);
        manager.set_cell_size(Some((128, 59)));
        send(&mut manager, &mut spawn, b"enrolled-token\r", t);
        manager.output(|bytes| bytes.len());

        let mut prepare = vec![];
        prepare.extend(Provenance {
            stdin: InputKind::Terminal,
            stdout_terminal: true,
            stderr_terminal: true,
        }.encode());
        prepare.push(2);
        let mut frame = [0; MAX_FRAME];
        for (kind, request, payload) in [(Kind::PrepareTerminal, 1, prepare.as_slice()), (Kind::Commit, 2, &[])] {
            let count = Frame::new(kind, 1, 1, request, payload).unwrap().encode(&mut frame).unwrap();
            spawn.children[0].borrow_mut().requests.push_back(ControlRequest::Foreground(frame[..count].to_vec()));
            manager.poll(t, &mut spawn, true);
        }
        assert!(manager.sessions[0].foreground.terminal_mode());
        spawn.children[0].borrow_mut().stdout.extend(b"\x1b[?1049h\x11\x13ALT");
        manager.poll(t, &mut spawn, true);
        let mut shown = Vec::new();
        manager.output(|bytes| { shown.extend_from_slice(bytes); bytes.len() });
        assert_eq!(shown, b"\x11\x1b[?1049hALT");
        assert!(!manager.sessions[0].history.make_contiguous().ends_with(b"ALT"));

        if focus_cut {
            send(&mut manager, &mut spawn, b"\x1d2", t);
        } else {
            spawn.children[0].borrow_mut().ended = true;
            spawn.children[0].borrow_mut().control_closed = true;
            manager.poll(t, &mut spawn, true);
        }
        shown.clear();
        manager.output(|bytes| { shown.extend_from_slice(bytes); bytes.len() });
        assert_eq!(shown.first(), Some(&0x13));
        assert!(!manager.presented_foreground);
    }
}

fn aged_local_retirement_case(committed:bool,full_queue:bool) {
    use crate::keyboard_wire::Kind;
        let now=Instant::now()+Duration::from_secs(1);let mut s=Spawn::default();let mut m=Manager::new(true);
        send(&mut m,&mut s,b"enrolled-token\r",now);
        foreground_request(&mut m,&mut s,0,Kind::Prepare,1,now);
        if committed {foreground_request(&mut m,&mut s,0,Kind::Commit,2,now);}
        if full_queue {s.children[0].borrow_mut().key_outstanding=512;}
        send(&mut m,&mut s,if full_queue {b"x"} else {b"\x03"},now);
        assert_eq!(m.sessions[0].foreground.producer.phase(),crate::keyboard::Phase::Restoring);
        m.poll(now+Duration::from_millis(59_999),&mut s,true);
        assert!(m.sessions[0].child.is_some(),"retirement deadline started at zero");
        assert!(!s.children[0].borrow().killed);
        assert_eq!(s.children[0].borrow().interrupted,1);
        foreground_request(&mut m,&mut s,0,Kind::Retire,3,now+Duration::from_millis(59_999));
        assert!(m.sessions[0].foreground.cooked());
        for mode in [0,1] {
            s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(mode, Vec::new()));
            m.poll(now+Duration::from_millis(60_000+mode as u64),&mut s,true);
        }
        send(&mut m,&mut s,b"fresh\r",now+Duration::from_millis(60_002));
        m.poll(now+Duration::from_millis(60_002),&mut s,true);
        assert_eq!(s.children[0].borrow().input,b"fresh\n");
}
#[test] fn aged_local_cooked_acquire_ctrlc_restoration_gets_current_deadline() {aged_local_retirement_case(false,false);}
#[test] fn aged_local_keys_ctrlc_restoration_gets_current_deadline() {aged_local_retirement_case(true,false);}
#[test] fn aged_local_full_queue_restoration_gets_current_deadline() {aged_local_retirement_case(true,true);}

/// Real Router/Relay traces are generated by the paired-kernel driver. The
/// child is the existing deterministic I/O substitute; Manager and keyboard
/// ownership here are the production implementations, not a parser model.
#[test]
#[ignore = "requires real kernel-generated traces; run scripts/test-kernel-local-maintenance.py --kernel PATH"]
fn kernel_relay_maintenance_traces_reach_actual_manager() {
    use crate::keyboard_wire::Kind;
    let path=std::env::var("ABSD_KERNEL_MAINTENANCE_TRACES").expect("kernel trace driver required");
    let trace=std::fs::read_to_string(path).expect("read kernel-produced trace");
    let mut lines=trace.lines();
    assert_eq!(lines.next(),Some("kernel-local-maintenance-v1"));
    let now=Instant::now()+Duration::from_secs(1);
    let mut s=Spawn::default();let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\r",now);
    foreground_request(&mut m,&mut s,0,Kind::Prepare,1,now);
    foreground_request(&mut m,&mut s,0,Kind::Commit,2,now);
    send(&mut m,&mut s,b"\x1d2enrolled-token\r",now);
    foreground_request(&mut m,&mut s,1,Kind::Prepare,1,now);
    foreground_request(&mut m,&mut s,1,Kind::Commit,2,now);
    send(&mut m,&mut s,b"\x1d1",now);
    assert_eq!(s.children.len(),2);
    let mut selected_case=None;let mut steps=0;
    for line in lines {
        let fields:Vec<_>=line.split('\t').collect();assert_eq!(fields.len(),6);
        let case=fields[0];let step=fields[1];
        if selected_case.is_none() {
            assert!(matches!(case,"one-free-byte"|"transfer-boundary"|"repeated-maintenance"|"quarantine"));
            if case=="quarantine" {
                send(&mut m,&mut s,b"\x1b[200~\x03",now);
                foreground_request(&mut m,&mut s,0,Kind::Retire,3,now);
                assert!(m.sessions[0].recovery.paused());
            }
            selected_case=Some(case.to_owned());
        }
        assert_eq!(selected_case.as_deref(),Some(case));
        let active:usize=fields[2].parse().unwrap();assert!(active<2);
        let maintenance=match fields[3] {"0"=>false,"1"=>true,_=>panic!("maintenance flag")};
        let quarantined=match fields[4] {"0"=>false,"1"=>true,_=>panic!("quarantine flag")};
        assert!(fields[5].len()<=4096 && fields[5].len()%2==0);
        let bytes:Vec<u8>=fields[5].as_bytes().chunks(2).map(|pair|u8::from_str_radix(std::str::from_utf8(pair).unwrap(),16).unwrap()).collect();
        send(&mut m,&mut s,&bytes,now);
        assert_eq!(m.active,active,"{case}/{step}: selector correspondence; bytes={bytes:?}");
        assert_eq!(m.maintenance,maintenance,"{case}/{step}: maintenance correspondence; bytes={bytes:?}");
        assert_eq!(m.sessions[0].recovery.paused(),quarantined,"{case}/{step}: quarantine changed");
        for id in 0..2 {
            assert!(m.sessions[id].child.is_some(),"{case}/{step}: session ended");
            assert!(m.sessions[id].input.is_empty(),"{case}/{step}: relay bytes became data stdin");
            assert!(s.children[id].borrow().input.is_empty());
            let keys=!maintenance && id==active && !(quarantined && id==0);
            assert_eq!(m.sessions[id].foreground.producer.keys_enabled(),keys,"{case}/{step}: wrong focused lease {id}");
        }
        steps+=1;assert!(steps<=16);
    }
    assert!(steps>=4,"empty or incomplete kernel trace cannot pass");
    let case=selected_case.unwrap();
    for id in 0..2 {
        let state=s.children[id].borrow();
        let actual:Vec<u8>=state.foreground_events.iter().filter(|frame|frame.kind==Kind::Key).flat_map(|frame|frame.payload().iter().copied()).collect();
        let expected=match (case.as_str(),id) {
            ("one-free-byte",0)=>b"q".to_vec(),
            ("transfer-boundary",0)=>[vec![b'x';255],b"q".to_vec()].concat(),
            ("repeated-maintenance",1)=>b"q".to_vec(),
            _=>Vec::new(),
        };
        assert_eq!(actual,expected,"{case}: maintenance or selector bytes reached child {id}");
        assert!(!state.killed && !state.closed);
    }
}

/// The kernel pipe between a program and sshd (PIPE_CAPACITY in the kernel).
const PIPE: usize = 1024;

/// A program that writes `payload` as fast as its 1 KiB stdout pipe takes it:
/// a write that does not fit blocks, which here means it waits for a later pass.
struct Writer<'a> {
    payload: &'a [u8],
    written: usize,
    blocked_passes: usize,
}
impl Writer<'_> {
    fn run(&mut self, state: &Rc<RefCell<State>>) {
        let mut state = state.borrow_mut();
        let room = PIPE - state.stdout.len();
        let n = room.min(self.payload.len() - self.written);
        state
            .stdout
            .extend(&self.payload[self.written..self.written + n]);
        self.written += n;
        if self.written < self.payload.len() {
            self.blocked_passes += 1;
        }
    }
}

/// A renderer that takes at most `budget` bytes this pass (0: stalled).
fn render(m: &mut Manager<Child>, budget: usize, shown: &mut Vec<u8>) {
    let mut left = budget;
    m.output(|bytes| {
        let n = bytes.len().min(left);
        left -= n;
        shown.extend_from_slice(&bytes[..n]);
        n
    });
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn flood_payload(len: usize) -> Vec<u8> {
    // Printable lines of varying length, numbered, so a lost or reordered
    // chunk changes the digest.
    let mut out = Vec::with_capacity(len + 64);
    let mut line = 0u64;
    while out.len() < len {
        out.extend_from_slice(
            format!(
                "{line:08} {}\n",
                "abcdefghijklmnopqrstuvwxyz".repeat(1 + (line % 4) as usize)
            )
            .as_bytes(),
        );
        line += 1;
    }
    out.truncate(len);
    out
}

fn logged_in() -> (Instant, Spawn, Manager<Child>) {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert_eq!(s.children.len(), 1);
    let mut banner = Vec::new();
    render(&mut m, usize::MAX, &mut banner);
    assert!(m.output.is_empty());
    (t, s, m)
}

/// Owner contract 1+3 (#199): flood, hold the renderer still, show the writer
/// blocks and the queue stays bounded, then drain and compare digests.
#[test]
fn stalled_renderer_blocks_the_writer_and_loses_no_output() {
    let (t, mut s, mut m) = logged_in();
    let child = s.children[0].clone();
    let payload = flood_payload(200 * 1024);
    let mut writer = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    let mut shown = Vec::new();
    let mut max_queue = 0;
    for pass in 0..100_000 {
        writer.run(&child);
        m.poll(t, &mut s, true);
        // Stalled for the first 300 passes, then a slow renderer (300 B/pass).
        render(&mut m, if pass < 300 { 0 } else { 300 }, &mut shown);
        max_queue = max_queue.max(m.output.len());
        if pass == 299 {
            // Held still: the queue sits at its gate, the pipe is full and the
            // program has written only what fits in the two.
            assert!(m.output.len() <= QUEUE, "{}", m.output.len());
            assert_eq!(child.borrow().stdout.len(), PIPE);
            assert!(writer.written <= QUEUE + PIPE, "{}", writer.written);
            assert!(writer.blocked_passes >= 290);
            assert!(shown.is_empty());
        }
        if writer.written == payload.len()
            && child.borrow().stdout.is_empty()
            && m.output.is_empty()
        {
            break;
        }
    }
    assert_eq!(writer.written, payload.len(), "writer never finished");
    assert!(
        max_queue <= QUEUE,
        "program output passed the gate: {max_queue}"
    );
    assert_eq!(m.output_lost, 0);
    let text = String::from_utf8_lossy(&shown);
    assert!(!text.contains("terminal output lost"));
    let mut expected = Vec::new();
    crate::tty::output(&payload, &mut expected);
    assert_eq!(shown.len(), expected.len());
    assert_eq!(fnv(&shown), fnv(&expected));
    assert_eq!(shown, expected);
}

/// Owner contract 4: with output held back, Ctrl-C still reaches the session,
/// the other session's program keeps running, and logout ends the held one.
#[test]
fn held_output_does_not_stall_interrupt_the_other_session_or_logout() {
    let (t, mut s, mut m) = logged_in();
    send(&mut m, &mut s, b"\x1d2", t);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert_eq!(s.children.len(), 2);
    send(&mut m, &mut s, b"\x1d1", t);
    let (first, second) = (s.children[0].clone(), s.children[1].clone());
    let payload = flood_payload(64 * 1024);
    let mut held = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    let mut hidden = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    let mut shown = Vec::new();
    for _ in 0..200 {
        held.run(&first);
        hidden.run(&second);
        m.poll(t, &mut s, true);
        render(&mut m, 0, &mut shown);
    }
    assert!(
        held.written < payload.len() && held.blocked_passes > 150,
        "shown session must be held"
    );
    // The hidden session is never held back by the console (bounded history).
    assert_eq!(hidden.written, payload.len());
    assert!(second.borrow().stdout.is_empty());
    assert!(m.sessions[1].history.len() <= HISTORY);
    // Ctrl-C is input: it is routed while output waits.
    let before = first.borrow().interrupted;
    send(&mut m, &mut s, b"\x03", t);
    m.poll(t, &mut s, true);
    assert_eq!(first.borrow().interrupted, before + 1);
    // Logout ends the held program and discards its now-orphaned presentation.
    send(&mut m, &mut s, b"\x1dl\r", t);
    assert!(first.borrow().killed);
    render(&mut m, usize::MAX, &mut shown);
    assert!(String::from_utf8_lossy(&shown).contains("Session ended."));
    assert!(!String::from_utf8_lossy(&shown).contains("terminal output lost"));
}

/// Ungated echo past the slack drops its own newest bytes and says so; it
/// never evicts program output already queued.
#[test]
fn echo_overflow_is_reported_and_never_evicts_program_output() {
    let (t, mut s, mut m) = logged_in();
    let child = s.children[0].clone();
    let payload = flood_payload(16 * 1024);
    let mut writer = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    for _ in 0..64 {
        writer.run(&child);
        m.poll(t, &mut s, true);
    }
    let queued: Vec<u8> = m.output.iter().copied().collect();
    assert!(!queued.is_empty() && queued.len() <= QUEUE);
    m.emit(&vec![b'e'; QUEUE + SLACK]);
    assert!(m.output_lost > 0);
    assert!(m.output.len() <= QUEUE + SLACK);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    let text = String::from_utf8_lossy(&shown);
    assert!(text.contains("terminal output lost"));
    assert!(
        shown.windows(queued.len()).any(|w| w == queued.as_slice()),
        "queued program output was evicted"
    );
}

/// Review point 1: `cat big; exit` with the output held. The program's
/// output is shown completely, then the session ends.
#[test]
fn exit_with_held_output_shows_every_byte_before_session_end() {
    let (t, mut s, mut m) = logged_in();
    let child = s.children[0].clone();
    let payload = flood_payload(64 * 1024);
    let mut writer = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    let mut shown = Vec::new();
    let mut exited_with_held = false;
    for pass in 0..100_000 {
        writer.run(&child);
        if writer.written == payload.len() && !child.borrow().ended {
            // The shell exits as soon as the program's last write returns.
            child.borrow_mut().ended = true;
            exited_with_held = !m.output.is_empty() && !child.borrow().stdout.is_empty();
        }
        m.poll(t + Duration::from_millis(pass), &mut s, true);
        render(&mut m, 300, &mut shown);
        if m.sessions[0].child.is_none() && m.output.is_empty() {
            break;
        }
    }
    assert!(
        exited_with_held,
        "the exit must happen while output is held"
    );
    assert!(
        child.borrow().killed,
        "teardown still terminates the session"
    );
    let mut expected = shown_form(&payload);
    expected.extend_from_slice(b"\r\nSession ended.");
    assert_eq!(&shown[..expected.len()], expected.as_slice());
    let text = String::from_utf8_lossy(&shown);
    assert!(!text.contains("discarded") && !text.contains("terminal output lost"));
}

/// An exited session whose output is held, then abandoned by Ctrl-C, by a
/// console stalled past DRAIN_STALL, or by shutdown: the notice reports
/// exactly the bytes that were not shown.
#[test]
fn abandoned_exit_drain_reports_the_exact_discarded_count() {
    for case in ["ctrl-c", "stall", "shutdown"] {
        let (t, mut s, mut m) = logged_in();
        let child = s.children[0].clone();
        // More than the gated queue holds, so the pipe still has a tail.
        let payload = flood_payload(9000);
        let mut writer = Writer {
            payload: &payload,
            written: 0,
            blocked_passes: 0,
        };
        let mut shown = Vec::new();
        // Shown: the first 1000 display bytes; then the console stops.
        let mut budget = 1000;
        for _pass in 0..64 {
            writer.run(&child);
            m.poll(t, &mut s, true);
            let take = budget.min(300);
            budget -= take;
            render(&mut m, take, &mut shown);
            if writer.written == payload.len() {
                child.borrow_mut().ended = true;
            }
        }
        assert!(m.sessions[0].ending.is_some(), "{case}: still draining");
        assert!(
            !child.borrow().stdout.is_empty(),
            "{case}: a pipe tail is left"
        );
        assert_eq!(shown.len(), 1000);
        let expected = shown_form(&payload);
        let missing = expected.len() - shown.len();
        match case {
            "ctrl-c" => send(&mut m, &mut s, b"\x03", t),
            "stall" => {
                m.poll(t + DRAIN_STALL - Duration::from_millis(1), &mut s, true);
                assert!(
                    m.sessions[0].ending.is_some(),
                    "abandoned before the stall bound"
                );
                m.poll(t + DRAIN_STALL, &mut s, true);
            }
            _ => { m.end_all(t); }
        }
        assert!(m.sessions[0].child.is_none(), "{case}: session ended");
        render(&mut m, usize::MAX, &mut shown);
        assert_eq!(&shown[..1000], &expected[..1000]);
        let text = String::from_utf8_lossy(&shown[1000..]).into_owned();
        // Nothing of the abandoned output is shown after the cut: the notice
        // comes first, so the count is not an over-report of shown bytes.
        assert!(
            text.starts_with("\r\n[session output discarded: "),
            "{case}: {:?}",
            &text[..text.len().min(80)]
        );
        assert!(
            text.contains(&format!("[session output discarded: {missing} bytes]")),
            "{case}: {text:?}"
        );
    }
}

fn shown_form(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    crate::tty::output(bytes, &mut out);
    out
}

/// Output kept after a natural end and then cut off by shutdown is counted.
#[test]
fn shutdown_after_a_natural_end_counts_the_kept_output() {
    let (t, mut s, mut m) = logged_in();
    let child = s.children[0].clone();
    let payload = flood_payload(4000);
    child.borrow_mut().stdout.extend(&payload[..1000]);
    m.poll(t, &mut s, true);
    child.borrow_mut().stdout.extend(&payload[1000..2000]);
    child.borrow_mut().ended = true;
    m.poll(t, &mut s, true);
    assert!(
        m.sessions[0].child.is_none(),
        "pipe at EOF: the session ended"
    );
    let kept = m.output.len();
    assert!(
        kept > shown_form(&payload[..2000]).len(),
        "program output and the notice wait to be shown"
    );
    m.end_all(t);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    let text = String::from_utf8_lossy(&shown).into_owned();
    assert!(
        text.contains(&format!("[session output discarded: {kept} bytes]")),
        "{text:?}"
    );
}

/// sshd's loop cadence follows local activity: idle only with no local shell
/// and nothing left to display.
#[test]
fn local_activity_is_a_live_shell_or_undisplayed_output() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    assert!(m.active(), "the login banner waits to be shown");
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    assert!(!m.active(), "no shell and nothing to show");
    send(&mut m, &mut s, b"enrolled-token\r", t);
    render(&mut m, usize::MAX, &mut shown);
    assert!(m.output.is_empty() && m.active(), "a live local shell");
    send(&mut m, &mut s, b"\x1dl\r", t);
    assert!(s.children[0].borrow().killed);
    render(&mut m, usize::MAX, &mut shown);
    assert!(!m.active(), "after logout and display");
}

/// merge43 smoke: the shell exits and closes its control endpoint while its
/// exit is not yet due under try_wait's cadence. The undeferred final look
/// sees the exit, so the held output is drained, not abandoned.
#[test]
fn exit_seen_first_as_control_loss_still_shows_every_byte() {
    let (t, mut s, mut m) = logged_in();
    let child = s.children[0].clone();
    let payload = flood_payload(12 * 1024);
    let mut writer = Writer {
        payload: &payload,
        written: 0,
        blocked_passes: 0,
    };
    let mut shown = Vec::new();
    let mut closed_with_held = false;
    for pass in 0..100_000 {
        writer.run(&child);
        if writer.written == payload.len() && !child.borrow().ended {
            let mut c = child.borrow_mut();
            (c.ended, c.wait_deferred, c.control_closed) = (true, true, true);
            drop(c);
            closed_with_held = !m.output.is_empty() && !child.borrow().stdout.is_empty();
        }
        m.poll(t + Duration::from_millis(pass), &mut s, true);
        render(&mut m, 300, &mut shown);
        if m.sessions[0].child.is_none() && m.output.is_empty() {
            break;
        }
    }
    assert!(closed_with_held, "control must close while output is held");
    let mut expected = shown_form(&payload);
    expected.extend_from_slice(b"\r\nSession ended.");
    assert_eq!(&shown[..expected.len()], expected.as_slice());
    let text = String::from_utf8_lossy(&shown);
    assert!(!text.contains("[session output discarded") && !text.contains("terminal output lost"));
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}
const LOCAL_NOTICE: &[u8] = b"terminal: discarded 5 bytes typed while input was cancelled; enter them again";

#[test]
fn local_rearm_shows_the_dropped_typeahead_once_after_output_and_before_the_prompt() {
    let (t, mut s, mut m) = logged_in();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"sleep\x03late\r", t);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(0, Vec::new()));
    m.poll(t, &mut s, true);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    assert!(find(&shown, LOCAL_NOTICE).is_none(), "nothing is shown while still cancelled");
    s.children[0].borrow_mut().stdout.extend(b"LINE:0\n");
    m.poll(t, &mut s, true);
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    // The shell prints its prompt after the reply.
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    let notice = find(&shown, LOCAL_NOTICE).expect("notice shown");
    assert_eq!(shown.windows(LOCAL_NOTICE.len()).filter(|w| *w == LOCAL_NOTICE).count(), 1);
    assert!(find(&shown, b"LINE:0").unwrap() < notice, "output before the cancel stays first");
    assert!(notice < find(&shown, b"absd$ ").unwrap(), "the prompt follows the notice");
    send(&mut m, &mut s, b"fresh\r", t);
    m.poll(t, &mut s, true);
    assert!(s.children[0].borrow().input.ends_with(b"fresh\n"));
}

#[test]
fn local_source_refusal_replacement_carries_and_shows_the_count() {
    let (t, mut s, mut m) = logged_in();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"sleep\x03late\r", t);
    // Mode 4 replaces the terminal; the latched count must survive it.
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(4, Vec::new()));
    m.poll(t, &mut s, true);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    assert!(find(&shown, LOCAL_NOTICE).is_some(), "{:?}", String::from_utf8_lossy(&shown));
}

#[test]
fn local_rearm_replacement_carries_and_shows_the_count() {
    let (t, mut s, mut m) = logged_in();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(4, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"\x03", t); // the operator's recovery Ctrl-C
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(0, Vec::new()));
    m.poll(t, &mut s, true);
    assert!(m.sessions[0].recovery.ready_to_rearm());
    // White-box: a count latched in the paused terminal at the moment the
    // rearm replaces it (the replacement branch, independent of how the
    // count arose).
    {
        let terminal = &mut m.sessions[0].terminal;
        terminal.set_prompt_mode(1);
        terminal.input(b"\x03late\r", &mut Vec::new(), &mut Vec::new());
        terminal.input(b"", &mut Vec::new(), &mut Vec::new());
        assert!(terminal.input_cancelled());
        terminal.set_prompt_mode(0);
    }
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    assert!(!m.sessions[0].recovery.paused(), "rearmed");
    render(&mut m, usize::MAX, &mut shown);
    assert!(find(&shown, LOCAL_NOTICE).is_some(), "{:?}", String::from_utf8_lossy(&shown));
}

#[test]
fn local_session_end_reports_a_pending_count_before_the_end_notice() {
    let (t, mut s, mut m) = logged_in();
    s.children[0].borrow_mut().requests.push_back(ControlRequest::InputMode(1, Vec::new()));
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"sleep\x03late\r", t);
    s.children[0].borrow_mut().ended = true;
    m.poll(t, &mut s, true);
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    let text = b"terminal: discarded 5 bytes typed while input was cancelled; the session ended before input resumed";
    let at = find(&shown, text).unwrap_or_else(|| panic!("{:?}", String::from_utf8_lossy(&shown)));
    assert!(at < find(&shown, b"Session ended.").unwrap());
}

/// The console's raw-input queue as `pass` sees it (#263). A read of an empty
/// queue with a live writer is the timed read: it finds nothing and costs
/// its tick.
struct Queue {
    bytes: std::collections::VecDeque<u8>,
    writers: u64,
    hidden: bool,
    reads: Vec<Result<usize, i64>>,
    shown: Vec<u8>,
    seat: Option<Seat>,
}
impl Queue {
    fn new(bytes: &[u8], writers: u64) -> Self {
        Self { bytes: bytes.iter().copied().collect(), writers, hidden: false, reads: Vec::new(), shown: Vec::new(), seat: None }
    }
}
impl Console for Queue {
    fn physical_seat(&mut self) -> Option<&mut dyn crate::foreground::PhysicalSeat> {
        self.seat.as_mut().map(|seat| seat as &mut dyn crate::foreground::PhysicalSeat)
    }
    fn info(&mut self) -> Result<[u64; 4], i64> {
        if self.hidden {
            return Err(-9);
        }
        Ok([self.bytes.len() as u64, 8192 - self.bytes.len() as u64, 1, self.writers])
    }
    fn read(&mut self, out: &mut [u8]) -> Result<usize, i64> {
        let got = if self.bytes.is_empty() && self.writers > 0 {
            Err(-110)
        } else {
            let n = out.len().min(self.bytes.len());
            for (slot, byte) in out.iter_mut().zip(self.bytes.drain(..n)) {
                *slot = byte;
            }
            Ok(n)
        };
        self.reads.push(got);
        got
    }
    fn write(&mut self, bytes: &[u8]) -> usize {
        self.shown.extend_from_slice(bytes);
        bytes.len()
    }
}
fn pass(m: &mut Manager<Child>, s: &mut Spawn, t: Instant, queue: &mut Queue) {
    m.pass(t, |token| Some(token.unwrap() == b"enrolled-token"), s, queue);
}

#[test]
fn offline_notice_precedes_the_prompt_even_with_short_writes() {
    for offline in [false, true] {
        let mut m: Manager<Child> = Manager::new(true);
        if offline {
            m.announce_offline();
        }
        let mut shown = Vec::new();
        while !m.output.is_empty() {
            m.output(|b| {
                shown.push(b[0]);
                1
            });
        }
        let text = String::from_utf8(shown).unwrap();
        let notice = "Network off. Local console remains available.";
        assert_eq!(text.matches(notice).count(), usize::from(offline));
        assert!(text.ends_with("operator token: "));
        assert_eq!(m.output_lost, 0);
    }
}

#[test]
fn failed_enrollment_shows_recovery_actions_and_closes_sign_in() {
    let mut spawn = Spawn::default();
    let mut manager = Manager::new(true);
    manager.login_mode(true, false);
    let now = Instant::now();
    let mut queue = Queue::new(b"long password phrase\rlong password phrase\r", 1);
    manager.pass(
        now,
        |token| {
            assert_eq!(token, Some(b"long password phrase".as_slice()));
            None
        },
        &mut spawn,
        &mut queue,
    );
    assert!(manager.auth_pending.is_some(), "matching passwords reached enrollment");
    manager.pass(
        now,
        |token| {
            assert_eq!(token, None);
            Some(false)
        },
        &mut spawn,
        &mut queue,
    );

    let shown = String::from_utf8_lossy(&queue.shown);
    assert!(
        shown.contains(concat!(
            "Could not verify that the password was saved.\r\n",
            "Restart the machine. Follow any disk recovery prompts.\r\n",
            "Sign in with the password you chose, or set a password if setup returns.\r\n",
        )),
        "{shown}"
    );
    assert!(!shown.contains("Password saved."));
    assert!(!manager.enabled);
    assert!(spawn.children.is_empty());
}

#[test]
fn console_pass_issues_no_timed_read_while_nothing_is_typed() {
    let (t, mut s, mut m) = logged_in();
    let mut queue = Queue::new(b"", 1);
    for _ in 0..3 {
        pass(&mut m, &mut s, t, &mut queue);
    }
    assert_eq!(queue.reads, [], "an empty queue with a live writer costs the pass a tick");
    assert_eq!(s.children[0].borrow().input, b"");
}
#[test]
fn console_pass_delivers_typed_bytes_in_the_pass_that_finds_them() {
    let (t, mut s, mut m) = logged_in();
    let mut queue = Queue::new(b"", 1);
    pass(&mut m, &mut s, t, &mut queue);
    queue.bytes.extend(b"echo hi\r");
    pass(&mut m, &mut s, t, &mut queue);
    assert_eq!(queue.reads, [Ok(8)]);
    assert_eq!(s.children[0].borrow().input, b"echo hi\n");
    assert!(find(&queue.shown, b"echo hi").is_some(), "{:?}", String::from_utf8_lossy(&queue.shown));
    pass(&mut m, &mut s, t, &mut queue);
    assert_eq!(queue.reads, [Ok(8)], "drained: no further read");
}
#[test]
fn console_pass_reads_the_end_of_a_closed_queue_after_its_last_bytes() {
    let (t, mut s, mut m) = logged_in();
    let mut queue = Queue::new(b"last\r", 0);
    pass(&mut m, &mut s, t, &mut queue);
    assert_eq!(queue.reads, [Ok(5)]);
    assert_eq!(s.children[0].borrow().input, b"last\n");
    pass(&mut m, &mut s, t, &mut queue);
    assert_eq!(queue.reads, [Ok(5), Ok(0)], "end of stream still reaches the read");
    assert_eq!(s.children[0].borrow().input, b"last\n");
}
#[test]
fn console_pass_keeps_the_read_when_the_queue_cannot_be_inspected() {
    let (t, mut s, mut m) = logged_in();
    let mut queue = Queue::new(b"blind\r", 1);
    queue.hidden = true;
    pass(&mut m, &mut s, t, &mut queue);
    assert_eq!(queue.reads, [Ok(6)]);
    assert_eq!(s.children[0].borrow().input, b"blind\n");
}

/// #288 R2-2: a busy refusal is not a failure: no backoff, no failure count,
/// one notice, and the start runs on a later pass without a new token.
#[test]
fn a_busy_local_start_is_retried_each_pass_without_backoff() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn { busy: 3, ..Spawn::default() };
    let mut m = Manager::new(true);
    m.output.clear();
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert!(s.children.is_empty());
    assert!(m.sessions[0].start_due && m.active(), "a busy start was not kept due");
    assert_eq!(m.sessions[0].failures, 0);
    assert!(m.sessions[0].next_login <= t, "a busy start backed off");
    m.retry_due(t, &mut s);
    m.retry_due(t, &mut s);
    assert!(s.children.is_empty() && m.sessions[0].start_due);
    m.retry_due(t, &mut s);
    assert_eq!(s.children.len(), 1, "the due start never ran");
    assert!(!m.sessions[0].start_due && m.sessions[0].child.is_some());
    assert_eq!(s.local_requests, 4);
    let mut shown = Vec::new();
    while !m.output.is_empty() { m.output(|b| { shown.extend_from_slice(b); b.len() }); }
    let text = String::from_utf8_lossy(&shown);
    assert_eq!(text.matches("this console's session starts next").count(), 1, "{text}");
    assert!(text.contains("Signed in."), "{text}");
    assert!(!text.contains("unavailable"), "{text}");
}

/// UAT R24: no persona found how to change the password. Sign-in itself
/// says so, on its own plain line after "Signed in.", and names help.
#[test]
fn sign_in_names_passwd_and_help_on_one_plain_line() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn::default();
    let mut m = Manager::new(true);
    m.output.clear();
    send(&mut m, &mut s, b"enrolled-token\r", t);
    let mut shown = Vec::new();
    while !m.output.is_empty() { m.output(|b| { shown.extend_from_slice(b); b.len() }); }
    let text = String::from_utf8_lossy(&shown);
    assert!(
        text.contains("Signed in.\r\nTo change your password, type passwd. For commands, type help.\r\n"),
        "{text}"
    );
    assert_eq!(text.matches("passwd").count(), 1, "{text}");
}

/// Ctrl-C gives a due start up; a later token starts afresh.
#[test]
fn ctrl_c_cancels_a_due_local_start() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn { busy: usize::MAX, ..Spawn::default() };
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert!(m.sessions[0].start_due);
    send(&mut m, &mut s, b"\x03", t);
    assert!(!m.sessions[0].start_due);
    assert_eq!(s.local_cancels, 1, "the backend still holds the next turn for a cancelled start");
    let asked = s.local_requests;
    m.retry_due(t, &mut s);
    assert_eq!(s.local_requests, asked, "a cancelled start was asked again");
    s.busy = 0;
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert_eq!(s.children.len(), 1);
}

/// Any other refusal names its reason instead of guessing at one.
#[test]
fn a_refused_local_start_names_its_reason() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn { exhausted: true, ..Spawn::default() };
    let mut m = Manager::new(true);
    m.output.clear();
    send(&mut m, &mut s, b"enrolled-token\r", t);
    let mut shown = Vec::new();
    while !m.output.is_empty() { m.output(|b| { shown.extend_from_slice(b); b.len() }); }
    let text = String::from_utf8_lossy(&shown);
    assert!(text.contains("Session unavailable: ") && !text.contains("resources or storage"), "{text}");
    assert!(!m.sessions[0].start_due);
}

/// end_all reports a due start so the backend releases the turn it held.
#[test]
fn end_all_reports_a_due_local_start() {
    let t = Instant::now() + Duration::from_secs(1);
    let mut s = Spawn { busy: usize::MAX, ..Spawn::default() };
    let mut m = Manager::new(true);
    send(&mut m, &mut s, b"enrolled-token\r", t);
    assert!(m.sessions[0].start_due);
    assert!(m.end_all(t), "a due start was not reported");
    assert!(!m.sessions[0].start_due);
    assert!(!m.end_all(t), "nothing was due the second time");
}

#[derive(Default)]
struct Seat {
    active: bool,
    edge: Option<[u8; 4]>,
    retirements: usize,
    before_retire: Option<Box<dyn FnOnce()>>,
    fail_retire: bool,
}
impl crate::foreground::PhysicalSeat for Seat {
    fn acquire(&mut self) -> Result<bool, ()> {
        assert!(!self.active);
        self.active = true;
        Ok(true)
    }
    fn retire(&mut self) -> Result<(), ()> {
        assert!(self.active);
        if let Some(check) = self.before_retire.take() {
            check();
        }
        if self.fail_retire {
            return Err(());
        }
        self.active = false;
        self.edge = None;
        self.retirements += 1;
        Ok(())
    }
    fn active(&self) -> bool {
        self.active
    }
    fn edge(&mut self) -> Result<Option<[u8; 4]>, ()> {
        Ok(self.edge.take())
    }
}

fn queue_graphics(
    spawn: &mut Spawn,
    kind: crate::keyboard_wire::Kind,
    generation: u64,
    request: u64,
    payload: &[u8],
) {
    use crate::keyboard_wire::{Frame, MAX_FRAME};
    let frame = Frame::new(kind, generation, generation, request, payload).unwrap();
    let mut bytes = [0; MAX_FRAME];
    let size = frame.encode(&mut bytes).unwrap();
    spawn.children[0]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Foreground(bytes[..size].to_vec()));
}

fn graphics_provenance() -> [u8; 3] {
    use crate::keyboard_wire::{InputKind, Provenance};
    Provenance {
        stdin: InputKind::Terminal,
        stdout_terminal: true,
        stderr_terminal: true,
    }
    .encode()
}

#[test]
fn graphical_retirement_redraws_without_a_release_from_the_child() {
    use crate::keyboard_wire::Kind;
    let mut spawn = Spawn::default();
    let mut console = Manager::new(true);
    let now = Instant::now();
    let mut seat = Seat::default();
    send(&mut console, &mut spawn, b"enrolled-token\r", now);
    let mut painted = Vec::new();
    console.output(|bytes| { painted.extend_from_slice(bytes); bytes.len() });
    painted.clear();

    for generation in 1..=2 {
        queue_graphics(
            &mut spawn,
            Kind::PrepareGraphics,
            generation,
            generation * 3 - 2,
            &graphics_provenance(),
        );
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        queue_graphics(&mut spawn, Kind::Commit, generation, generation * 3 - 1, &[]);
        seat.edge = Some([1, 26, 0, 0]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert!(seat.active);
        let press = *spawn.children[0].borrow().foreground_events.last().unwrap();
        assert_eq!(press.kind, Kind::RawKey);
        assert_eq!(press.payload(), &[1, 26, 0, 0]);

        send(&mut console, &mut spawn, b"\x03", now);
        assert_eq!(spawn.children[0].borrow().interrupted, generation as usize);
        // The release has not occurred. Seed replay with an old prompt while
        // the real shell still owns mode 0 for the interrupted job.
        console.remember(0, b"\r\nabsd$ echo historical\r\n");
        console.sessions[0].terminal.set_prompt_mode(0);
        queue_graphics(&mut spawn, Kind::Retire, generation, generation * 3, &[]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert!(!seat.active);
        assert_eq!(seat.retirements, generation as usize);
        assert_eq!(spawn.children[0].borrow().foreground_events.last().unwrap().kind, Kind::Restored);
        console.output(|bytes| { painted.extend_from_slice(bytes); bytes.len() });
        assert!(painted.windows(b"absd$ echo historical".len()).any(|w| w == b"absd$ echo historical"));
        assert!(painted.ends_with(b"LOCAL GRAPHICAL INTERRUPT RESTORED\r\n"), "{painted:?}");
        assert_eq!(painted.windows(b"LOCAL GRAPHICAL INTERRUPT RESTORED".len())
            .filter(|w| *w == b"LOCAL GRAPHICAL INTERRUPT RESTORED").count(), 1);
        painted.clear();
    }
    send(&mut console, &mut spawn, b"echo console-back\r", now);
    console.poll(now, &mut spawn, true);
    assert_eq!(spawn.children[0].borrow().input, b"echo console-back\n");
}

#[test]
fn dead_graphical_supervisor_retires_seat_while_descendant_holds_stdout() {
    for control_closed in [true, false] {
        graphical_supervisor_exit(control_closed, false);
    }
}

#[test]
fn failed_graphical_seat_retirement_closes_local_console() {
    for control_closed in [true, false] {
        graphical_supervisor_exit(control_closed, true);
    }
}

fn graphical_supervisor_exit(control_closed: bool, fail_retire: bool) {
    use crate::keyboard_wire::Kind;

    let (now, mut spawn, mut console) = logged_in();
    let mut seat = Seat::default();
    queue_graphics(&mut spawn, Kind::PrepareGraphics, 1, 1, &graphics_provenance());
    console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
    queue_graphics(&mut spawn, Kind::Commit, 1, 2, &[]);
    seat.edge = Some([1, 26, 0, 0]);
    console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
    let child = Rc::clone(&spawn.children[0]);
    let live_events = child.borrow().foreground_events.clone();
    assert!(seat.active);
    let press = live_events.last().unwrap();
    assert_eq!(press.kind, Kind::RawKey);
    assert_eq!(press.payload(), &[1, 26, 0, 0]);

    {
        let mut state = child.borrow_mut();
        state.ended = true;
        state.control_closed = control_closed;
        state.wait_deferred = control_closed;
        state.descendant_holds_stdout = true;
        state.stdout.extend(b"last output\n");
    }
    let reads_at_retire = Rc::new(std::cell::Cell::new(None));
    seat.fail_retire = fail_retire;
    seat.before_retire = Some(Box::new({
        let child = Rc::clone(&child);
        let reads_at_retire = Rc::clone(&reads_at_retire);
        move || {
            let state = child.borrow();
            reads_at_retire.set(Some(state.output_reads));
            if control_closed {
                // EOF observes the exit before any stdout read in this pass.
                assert!(!state.stdout.is_empty(), "drained before seat retirement");
            }
        }
    }));
    // The key was held across death. Its release reaches the relay
    // before sshd learns that the shell is gone.
    seat.edge = Some([0, 26, 0, 0]);
    let mut terminal = Queue::new(b"", 1);
    terminal.seat = Some(seat);
    pass(&mut console, &mut spawn, now, &mut terminal);
    let seat = terminal.seat.as_ref().unwrap();
    if fail_retire {
        let reads = reads_at_retire.get().expect("retirement attempted");
        assert_eq!(child.borrow().output_reads, reads, "read followed failed retirement");
        assert!(seat.active);
        assert_eq!(seat.edge, Some([0, 26, 0, 0]));
        assert_eq!(child.borrow().foreground_events, live_events);
        assert!(child.borrow().closed && child.borrow().killed);
        assert!(console.sessions[0].child.is_none());
        assert!(terminal.shown.is_empty(), "redrew after failed retirement");

        terminal.bytes.extend(b"enrolled-token\r");
        pass(&mut console, &mut spawn, now + Duration::from_secs(2), &mut terminal);
        assert_eq!(spawn.children.len(), 1, "reopened with no acknowledgement");
        assert!(terminal.shown.is_empty(), "later pass redrew without retirement");
        assert_eq!(child.borrow().output_reads, reads);
        return;
    }

    let ending = console.sessions[0].ending.as_ref().expect("still draining");
    assert_eq!(ending.eof, [false, true], "descendant still holds stdout");
    assert!(
        !seat.active,
        "observed shell death must restore the seat in this pass"
    );
    assert_eq!(seat.retirements, 1);
    assert!(seat.edge.is_none(), "the pending physical edge must be discarded");
    assert_eq!(child.borrow().foreground_events, live_events);
    assert!(child.borrow().stdout.is_empty(), "buffered output still drains");
}

#[test]
fn graphical_console_selector_waits_for_retirement_and_requires_a_fresh_lease() {
    use crate::keyboard_wire::Kind;

    for (selector, active, maintenance) in [(b'2', 1, false), (b'k', 0, true)] {
        let (now, mut spawn, mut console) = logged_in();
        let mut seat = Seat::default();
        queue_graphics(&mut spawn, Kind::PrepareGraphics, 1, 1, &graphics_provenance());
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        queue_graphics(&mut spawn, Kind::Commit, 1, 2, &[]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert!(seat.active);

        send(&mut console, &mut spawn, b"\x1d1", now);
        assert_eq!(spawn.children[0].borrow().interrupted, 0);
        send(&mut console, &mut spawn, &[ESCAPE, selector], now);
        assert_eq!(spawn.children[0].borrow().interrupted, 1);
        assert_eq!(console.active, 0, "switch published before revoke");
        assert!(!console.maintenance);
        let events = spawn.children[0].borrow().foreground_events.len();
        seat.edge = Some([1, 26, 0, 0]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert_eq!(spawn.children[0].borrow().foreground_events.len(), events);
        assert_eq!(seat.retirements, 0, "retirement has no shell proof");

        queue_graphics(&mut spawn, Kind::Retire, 1, 3, &[]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert_eq!(seat.retirements, 1);
        assert_eq!(console.active, active);
        assert_eq!(console.maintenance, maintenance);
        assert_eq!(spawn.children[0].borrow().foreground_events.last().unwrap().kind, Kind::Restored);

        send(&mut console, &mut spawn, if maintenance { b"\x1dr" } else { b"\x1d1" }, now);
        assert_eq!(console.active, 0);
        assert!(!console.maintenance);
        assert!(console.sessions[0].foreground.cooked());
        assert!(!seat.active, "return must not reopen a retired lease");

        queue_graphics(&mut spawn, Kind::PrepareGraphics, 2, 4, &graphics_provenance());
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        queue_graphics(&mut spawn, Kind::Commit, 2, 5, &[]);
        console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
        assert!(seat.active);
        assert!(console.sessions[0].foreground.graphical());
    }
}

#[test]
fn unconfirmed_graphical_switch_closes_the_seat_without_changing_focus() {
    use crate::keyboard_wire::Kind;

    let (now, mut spawn, mut console) = logged_in();
    let mut seat = Seat::default();
    queue_graphics(&mut spawn, Kind::PrepareGraphics, 1, 1, &graphics_provenance());
    console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
    queue_graphics(&mut spawn, Kind::Commit, 1, 2, &[]);
    console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));

    send(&mut console, &mut spawn, b"\x1d2", now);
    spawn.children[0].borrow_mut().control_closed = true;
    console.poll_with_seat(now, &mut spawn, true, Some(&mut seat));
    assert!(console.seat_failed);
    assert_eq!(console.active, 0);
    assert!(spawn.children[0].borrow().killed);
}

#[test]
fn first_local_login_requires_confirmation_and_fresh_input() {
    let t=Instant::now()+Duration::from_secs(1);
    let mut s=Spawn::default();
    let mut m=Manager::new(true);
    m.login_mode(true,false);
    let mut saved=Vec::new();
    m.input(b"short\rfirst long pass\rsecond long pass\r",t,|_|panic!("unexpected save"),&mut s);
    assert!(s.children.is_empty());
    m.input(b"first long pass\rfirst long pass\rignored\r",t,|pass|{saved.extend_from_slice(pass);true},&mut s);
    assert_eq!(saved,b"first long pass");
    assert!(s.children.is_empty());
    let displayed:Vec<_>=m.output.iter().copied().collect();
    assert!(!displayed.windows(saved.len()).any(|w|w==saved));
    m.input(b"first long pass\r",t,|pass|pass==saved,&mut s);
    assert_eq!(s.children.len(),1);
}

#[test]
fn password_progress_is_shown_once_only_for_pending_work() {
    let now = Instant::now() + Duration::from_secs(1);
    let mut spawn = Spawn::default();
    let cue = "Checking password. Please wait.\r\n";
    for pending in [false, true] {
        let mut manager = Manager::new(true);
        manager.login_mode(false, true);
        let mut queue = Queue::new(b"hidden test input\r", 1);
        manager.pass(now, |_| (!pending).then_some(false), &mut spawn, &mut queue);
        assert_eq!(manager.checking_login(), pending);
        let shown = std::str::from_utf8(&queue.shown).unwrap();
        assert_eq!(shown.matches(cue).count(), usize::from(pending));
        assert!(!shown.contains("hidden test input"));
        if pending {
            manager.pass(now, |_| None, &mut spawn, &mut queue);
            manager.pass(now, |_| Some(false), &mut spawn, &mut queue);
            assert!(!manager.checking_login());
            let shown = std::str::from_utf8(&queue.shown).unwrap();
            assert_eq!(shown.matches(cue).count(), 1);
        }
    }
}

#[test]
fn pending_passphrase_yields_without_starting_or_switching_sessions() {
    let now=Instant::now()+Duration::from_secs(1);
    let mut spawn=Spawn::default();
    let mut m=Manager::new(true);
    m.login_mode(false,true);
    let mut queue=Queue::new(b"correct long phrase\r",1);
    m.pass(now,|token|{assert_eq!(token.unwrap(),b"correct long phrase"); None},&mut spawn,&mut queue);
    assert!(m.checking_login());
    assert!(m.sessions[0].token.is_empty());
    queue.bytes.extend(b"\x1d2ignored\r");
    m.pass(now,|token|{assert!(token.is_none()); None},&mut spawn,&mut queue);
    assert!(spawn.children.is_empty());
    m.pass(now,|_|Some(true),&mut spawn,&mut queue);
    assert_eq!(spawn.children.len(),1);
    assert_eq!(m.active,0);
    assert!(!m.checking_login());
}

#[test]
fn passwd_proof_confirmation_custody_and_backoff() {
    use crate::local_auth::Verifier;
    let current = Verifier::enroll(b"existing password", [4; 16]).unwrap();
    for (input, outcome) in [
        ("incorrect password", "Authentication failed"),
        ("existing password|too short", "Invalid password"),
        ("existing password|another password|different password", "did not match"),
        ("existing password|another password|another password", "Password changed."),
        ("existing password|partial\x1d2secret", "cancelled"),
    ] {
        let (t, mut s, mut m) = logged_in();
        m.passphrase = true;
        let child = s.children[0].clone();
        child.borrow_mut().requests.push_back(ControlRequest::Passwd);
        let mut q = Queue::new(&[], 1);
        pass(&mut m, &mut s, t, &mut q);
        assert!(m.changing());
        let mut saved = None;
        for line in input.split('|') {
            q.bytes.extend(line.as_bytes());
            q.bytes.push_back(b'\r');
            for _ in 0..600 {
                if !m.changing() { break; }
                m.password_pass(t, &current, |next| {
                    assert!(saved.replace(next).is_none());
                    Publication::Changed
                }, &mut s, &mut q);
            }
        }
        assert!(!m.changing());
        assert_eq!(m.active, 0);
        let state = child.borrow();
        assert_eq!(state.replies.len(), 1);
        let (code, text) = &state.replies[0];
        assert!(text.contains(outcome), "{text}");
        assert_eq!(*code == 0, outcome == "Password changed.");
        assert_eq!(saved.is_some(), *code == 0);
        if let Some(Verifier::Passphrase(salt, hash)) = saved {
            assert_ne!(salt, [4; 16]);
            assert!(Verifier::Passphrase(salt, hash).matches(&Verifier::enroll(b"another password", salt).unwrap()));
        }
        assert_eq!(m.auth_after > t, outcome == "Authentication failed");
        assert!(state.input.is_empty());
        let shown = String::from_utf8(q.shown).unwrap();
        assert!(shown.contains("Current password"));
        for word in ["existing", "incorrect", "another", "different", "partial", "secret"] {
            assert!(!shown.contains(word));
            assert!(!m.sessions[0].history.make_contiguous().windows(word.len()).any(|w| w == word.as_bytes()));
        }
    }
}

#[test]
fn passwd_requires_a_live_quiet_local_owner() {
    use crate::local_auth::Verifier;
    let (t, mut s, mut m) = logged_in();
    let state = s.children[0].clone();
    let ask = || state.borrow_mut().requests.push_back(ControlRequest::Passwd);
    ask();
    m.poll(t, &mut s, true);
    assert!(!m.changing(), "a token is not an enrolled password");
    m.passphrase = true;
    ask();
    m.poll(t, &mut s, false);
    assert!(!m.changing(), "pending input");
    ask();
    m.poll(t, &mut s, true);
    assert!(m.changing());
    state.borrow_mut().control_closed = true;
    let mut q = Queue::new(b"late password\r", 1);
    m.password_pass(t, &Verifier::Passphrase([0; 16], [0; 32]), |_| panic!(), &mut s, &mut q);
    assert!(!m.changing());
    assert!(m.sessions[0].child.is_none());
    assert!(state.borrow().input.is_empty());
}

fn submit_password_change(
    mut publish: impl FnMut(crate::local_auth::Verifier) -> Publication,
) -> (Instant, Spawn, Manager<Child>, Queue) {
    let (now, mut spawn, mut manager) = logged_in();
    manager.passphrase = true;
    spawn.children[0]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Passwd);
    let mut console = Queue::new(b"", 1);
    pass(&mut manager, &mut spawn, now, &mut console);
    assert!(manager.changing());
    let current = crate::local_auth::Verifier::enroll(b"existing password", [4; 16]).unwrap();
    let answers: [&[u8]; 3] = [b"existing password\r", b"another password\r", b"another password\r"];
    for answer in answers {
        assert!(manager.changing());
        console.bytes.extend(answer);
        for _ in 0..600 {
            manager.password_pass(now, &current, &mut publish, &mut spawn, &mut console);
            if !manager.checking_login() {
                break;
            }
        }
        assert!(
            !manager.checking_login(),
            "password derivation did not finish"
        );
    }
    assert!(!manager.changing());
    (now, spawn, manager, console)
}

#[test]
fn passwd_failed_publication_is_unverified_and_disables_sign_in() {
    let mut attempts = 0;
    let (_, spawn, manager, console) = submit_password_change(|_| {
        attempts += 1;
        Publication::Unverified
    });
    assert_eq!(attempts, 1);
    let state = spawn.children[0].borrow();
    let [(status, text)] = state.replies.as_slice() else {
        panic!("expected exactly one passwd reply");
    };
    assert_eq!(*status, 1);
    assert!(text.starts_with("Password change unverified."));
    assert!(!text.contains("Password changed."));
    assert!(
        !String::from_utf8(console.shown)
            .unwrap()
            .contains("Password changed.")
    );
    assert!(
        !manager.enabled,
        "unverified publication must disable local sign-in"
    );
}

#[test]
fn passwd_discards_typeahead_after_reply() {
    let (now, mut spawn, mut manager, mut console) =
        submit_password_change(|_| Publication::Changed);
    let child = spawn.children[0].clone();
    assert_eq!(child.borrow().replies[0].0, 0);

    // Bytes queued after the final answer and before the normal shell pass.
    console.bytes.extend(b"queued password tail\r");
    pass(&mut manager, &mut spawn, now, &mut console);
    assert!(console.bytes.is_empty());
    assert!(
        child.borrow().input.is_empty(),
        "queued password tail reached the shell"
    );
    assert!(find(&console.shown, b"queued password tail").is_none());

    console.bytes.extend(b"normal command\r");
    pass(&mut manager, &mut spawn, now, &mut console);
    assert_eq!(child.borrow().input, b"normal command\n");
}

#[test]
fn passwd_refuses_retry_during_backoff() {
    let (now, mut spawn, mut manager) = logged_in();
    manager.passphrase = true;
    let delay = manager.failed_attempt(now);
    let child = spawn.children[0].clone();
    let request = || child.borrow_mut().requests.push_back(ControlRequest::Passwd);
    request();
    manager.poll(now, &mut spawn, true);
    assert!(!manager.changing(), "passwd opened during backoff");
    assert_eq!(
        child.borrow().replies.as_slice(),
        [(1, "passwd: wait before trying again.\n".into())]
    );

    request();
    manager.poll(now + Duration::from_secs(delay), &mut spawn, true);
    assert!(manager.changing(), "passwd must reopen when backoff expires");
}

#[test]
fn passwd_refuses_an_inactive_seat() {
    let (now, mut spawn, mut manager) = logged_in();
    send(&mut manager, &mut spawn, b"\x1d2enrolled-token\r", now);
    assert_eq!(spawn.children.len(), 2);
    assert_eq!(manager.active, 1);
    let mut banner = Vec::new();
    render(&mut manager, usize::MAX, &mut banner);
    manager.passphrase = true;

    spawn.children[0]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Passwd);
    manager.poll(now, &mut spawn, true);
    assert!(!manager.changing(), "inactive seat opened the password prompt");
    assert_eq!(
        spawn.children[0].borrow().replies.as_slice(),
        [(1, "passwd: run at the active local prompt and wait for each question.\n".into())]
    );
    assert!(find(manager.output.make_contiguous(), b"Current password").is_none());

    spawn.children[1]
        .borrow_mut()
        .requests
        .push_back(ControlRequest::Passwd);
    manager.poll(now, &mut spawn, true);
    assert!(manager.changing(), "the active seat must be able to start");
}

#[test]
fn passwd_clean_refusal_preserves_sign_in_with_the_current_password() {
    let (now, mut spawn, mut manager, mut console) =
        submit_password_change(|_| Publication::Unchanged);
    assert_eq!(
        spawn.children[0].borrow().replies.as_slice(),
        [(1, "Password unchanged. Keep using your current password.\n".into())]
    );
    assert!(manager.enabled);

    spawn.children[0].borrow_mut().ended = true;
    pass(&mut manager, &mut spawn, now, &mut console);
    let later = now + Duration::from_secs(2);
    console.bytes.extend(b"existing password\r");
    manager.pass(
        later,
        |input| Some(input == Some(b"existing password")),
        &mut spawn,
        &mut console,
    );
    assert_eq!(spawn.children.len(), 2, "the current password still signs in");
}

#[test]
fn passwd_requires_matching_readback_even_after_fsd_replies() {
    use absd_fsd::proto::{PASSWD_REFUSED, status};
    let previous = b"saved record";
    let replacement = b"replacement record";
    let checked = |code, payload: &[u8], observed: Option<&[u8]>| {
        Publication::checked_reply(code, payload, previous, replacement, || observed.map(Vec::from))
    };
    assert_eq!(checked(0, b"", Some(replacement)), Publication::Changed);
    assert_eq!(checked(0, b"", Some(previous)), Publication::Unverified);
    assert_eq!(
        checked(status::DENIED, PASSWD_REFUSED, Some(previous)),
        Publication::Unchanged
    );
    for (code, payload, observed) in [
        (status::DENIED, PASSWD_REFUSED, Some(replacement.as_slice())),
        (status::DENIED, PASSWD_REFUSED, None),
        (status::DENIED, b"", Some(previous.as_slice())),
        (status::IO, b"", Some(previous.as_slice())),
        (0, PASSWD_REFUSED, Some(previous.as_slice())),
    ] {
        assert_eq!(checked(code, payload, observed), Publication::Unverified);
    }
}
#[test]
fn remote_fence_keeps_the_local_foreground_child_and_input(){
    use crate::keyboard_wire::Kind;
    use crate::session_owner::Reserved;
    let generation=absd_fsd::generation::Generation{boot:[1;32],service:1,number:1};
    let mut owner=absd_fsd::session::Owner::new(Some(generation));
    let remote=owner.remote().unwrap();
    let now=Instant::now()+Duration::from_secs(1);
    let mut spawn=Spawn::default();
    let mut manager=Manager::new(true);
    let local=Reserved::reserve(&mut owner,crate::launch::Source::Console).unwrap();
    local.prepare(&Command::Shell,crate::launch::Profile::default(),|start|{
        send(&mut manager,&mut spawn,b"enrolled-token\r",now);
        foreground_request(&mut manager,&mut spawn,0,Kind::Prepare,1,now);
        foreground_request(&mut manager,&mut spawn,0,Kind::Commit,2,now);
        start.permit.commit().unwrap();
        assert!(owner.fence(generation));
        assert!(!remote.live() && start.permit.live());
        send(&mut manager,&mut spawn,b"q",now);
        assert_eq!(spawn.children.len(),1);
        assert_eq!(spawn.children[0].borrow().foreground_events.last().unwrap().payload(),b"q");
        Ok(())
    }).unwrap();
}

#[test]
fn transport_eof_preserves_foreground_and_open_file() {
    use absd_fsd::generation::{Generation,Peer};
    use std::io::{Read,Write,Seek};
    let mut sessions=absd_fsd::session::Owner::new(Some(Generation{boot:[b'a';32],service:1,number:1}));
    let local=sessions.local();
    let remote=sessions.remote().unwrap();
    let now=Instant::now()+Duration::from_secs(1);
    let mut manager=Manager::new(true);
    let mut spawn=Spawn::default();
    send(&mut manager,&mut spawn,b"enrolled-token\rbefore\r",now);
    manager.poll(now,&mut spawn,true);
    let original=spawn.children[0].clone();
    let path=std::env::temp_dir().join(format!("local-open-{}",std::process::id()));
    let mut file=std::fs::OpenOptions::new().create_new(true).read(true).write(true).open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    file.write_all(b"before").unwrap();
    let peer=Peer{pid:7,handle:23,endpoint:42,issuer:[2,1]};
    let mut ledger=crate::split::lost(&mut sessions,peer,||assert!(!remote.live())).unwrap();
    assert!(ledger.process(&remote));
    assert!(!remote.live() && local.live() && sessions.remote().is_err());
    send(&mut manager,&mut spawn,b"after\r",now);
    manager.poll(now,&mut spawn,true);
    assert_eq!(original.borrow().input,b"before\nafter\n");
    assert_eq!(spawn.children.len(),1);
    file.write_all(b"after").unwrap();
    file.rewind().unwrap();
    let mut bytes=Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes,b"beforeafter");
}

#[test]
fn ssh_notice_preserves_edited_line_without_logd(){
    let t=Instant::now()+Duration::from_secs(1);
    let mut s=Spawn::default();
    let mut m=Manager::new(true);
    send(&mut m,&mut s,b"enrolled-token\rab",t);
    m.poll(t,&mut s,true);
    m.notice("SSH stopped. Remote session cleanup is pending.");
    let displayed:Vec<_>=m.output.iter().copied().collect();
    assert!(String::from_utf8_lossy(&displayed).contains("cleanup is pending."));
    send(&mut m,&mut s,b"\x7fc\r",t);
    m.poll(t,&mut s,true);
    assert_eq!(s.children[0].borrow().input,b"ac\n");
}

#[test]
fn local_input_echoes_when_the_foreground_program_reads() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    send(&mut m, &mut s, b"milk\r", t);
    assert!(!String::from_utf8_lossy(&m.output.iter().copied().collect::<Vec<_>>()).contains("milk"));
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert!(String::from_utf8_lossy(&shown).contains("milk\r\n"));
    shown.clear();

    send(&mut m, &mut s, b"more\r", t);
    assert!(!String::from_utf8_lossy(&m.output.iter().copied().collect::<Vec<_>>()).contains("more"));
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert!(String::from_utf8_lossy(&shown).contains("more\r\n"));
}

#[test]
fn local_input_echo_follows_queued_program_output() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    s.children[0].borrow_mut().stdout.extend(b"program output\n");
    send(&mut m, &mut s, b"milk\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"program output\r\nmilk\r\n");
}

#[test]
fn local_multiline_input_echoes_as_the_foreground_program_reads() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    send(&mut m, &mut s, b"milk\rmore\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(s.children[0].borrow().input, b"cat > out\nmilk\nmore\n");
    assert_eq!(shown, b"milk\r\nmore\r\n");
}

#[test]
fn local_partial_input_echo_follows_queued_program_output() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    {
        let mut child = s.children[0].borrow_mut();
        child.stdout.extend(b"program output\n");
        child.stdin_limit = 2;
    }
    send(&mut m, &mut s, b"milk\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert!(s.children[0].borrow().input.ends_with(b"mi"));
    assert_eq!(shown, b"program output\r\n");

    s.children[0].borrow_mut().stdin_limit = 0;
    shown.clear();
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert!(s.children[0].borrow().input.ends_with(b"milk\n"));
    assert_eq!(shown, b"milk\r\n");
}

#[test]
fn local_short_write_releases_each_completed_line() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    s.children[0].borrow_mut().stdin_limit = 5;
    send(&mut m, &mut s, b"milk\rmore\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"milk\r\n");

    s.children[0].borrow_mut().stdin_limit = 0;
    shown.clear();
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"more\r\n");
}

#[test]
fn local_edited_input_echo_releases_the_whole_line() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    send(&mut m, &mut s, b"cat > out\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    s.children[0].borrow_mut().stdout.extend(b"program output\n");
    send(&mut m, &mut s, b"ab\x7fc\x01\r", t);
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert!(s.children[0].borrow().input.ends_with(b"ac\x01\n"));
    assert_eq!(shown, b"program output\r\nab\x08 \x08c^A\r\n");
}

#[test]
fn local_mode3_shell_read_keeps_multiline_typeahead_for_the_prompt() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    plain179_mode(&mut m, &mut s, t, 3);
    send(&mut m, &mut s, b"first\rsecond\r", t);
    s.children[0].borrow_mut().stdout.extend(b"program output\n");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"first\r\nprogram output\r\n");
}

#[test]
fn local_typeahead_follows_the_next_prompt_even_across_reads() {
    for first in [b"sync\rs".as_slice(), b"sync\r", b"sync\rsha256sum file\r"] {
        let (t, mut s, mut m) = logged_in();
        let mut shown = Vec::new();
        plain179_mode(&mut m, &mut s, t, 1);
        s.children[0].borrow_mut().stdout.extend(b"absd$ ");
        m.poll(t, &mut s, true);
        render(&mut m, usize::MAX, &mut shown);
        shown.clear();
        send(&mut m, &mut s, first, t);
        plain179_mode(&mut m, &mut s, t, 3);
        plain179_mode(&mut m, &mut s, t, 0);
        if first == b"sync\r" {
            send(&mut m, &mut s, b"s", t);
        }
        s.children[0].borrow_mut().stdout.extend(b"commit 562\n");
        if first.len() != 6 {
            m.poll(t, &mut s, true);
        }
        s.children[0].borrow_mut().fifo_pending = first.len() > 6;
        plain179_mode(&mut m, &mut s, t, 1);
        s.children[0].borrow_mut().stdout.extend(b"abs");
        m.poll(t, &mut s, true);
        if first.len() <= 6 {
            send(&mut m, &mut s, b"ha", t);
        }
        s.children[0].borrow_mut().stdout.extend(b"d$ ");
        m.poll(t, &mut s, true);
        if first.len() <= 6 {
            send(&mut m, &mut s, b"256sum file\r", t);
        }
        m.poll(t, &mut s, true);
        render(&mut m, usize::MAX, &mut shown);
        assert_eq!(
            String::from_utf8(shown).unwrap(),
            "sync\r\ncommit 562\r\nabsd$ sha256sum file\r\n"
        );
        assert_eq!(s.children[0].borrow().input, b"sync\nsha256sum file\n");
    }
}

#[test]
fn failed_stdout_query_echoes_before_the_whole_queued_output() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();

    send(&mut m, &mut s, b"sync\rsha256sum file\r", t);
    plain179_mode(&mut m, &mut s, t, 3);
    plain179_mode(&mut m, &mut s, t, 0);
    {
        let mut child = s.children[0].borrow_mut();
        child.stdout.extend(b"commit 562\n");
        child.fifo_pending = true;
        child.stdout_query_fails = true;
    }
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(s.children[0].borrow().input, b"sync\nsha256sum file\n");
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        "sync\r\nsha256sum file\r\ncommit 562\r\nabsd$ "
    );
}

#[test]
fn held_prompts_do_not_block_control_or_merge_pasted_echo() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    send(&mut m, &mut s, b"first\rsecond\rthird\r", t);
    plain179_mode(&mut m, &mut s, t, 3);
    plain179_mode(&mut m, &mut s, t, 0);
    s.children[0].borrow_mut().fifo_pending = true;
    m.emit(&vec![b'x'; QUEUE]);
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    let before = s.children[0].borrow().replies.len();
    plain179_mode(&mut m, &mut s, t, 3);
    assert_eq!(s.children[0].borrow().replies.len(), before + 1);
    plain179_mode(&mut m, &mut s, t, 0);
    s.children[0].borrow_mut().stdout.extend(b"ok\n");
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"absd$ second\r\nok\r\nabsd$ third\r\n");
}

#[test]
fn failed_stdout_query_only_releases_this_line_before_the_next_measured_prompt() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    send(&mut m, &mut s, b"first\rsecond\rthird\r", t);
    plain179_mode(&mut m, &mut s, t, 3);
    plain179_mode(&mut m, &mut s, t, 0);
    m.emit(&vec![b'x'; QUEUE]);
    {
        let mut child = s.children[0].borrow_mut();
        child.fifo_pending = true;
        child.stdout_query_fails = true;
        child.stdout.extend(b"absd$ old output\n");
    }
    let before = s.children[0].borrow().replies.len();
    plain179_mode(&mut m, &mut s, t, 1);
    assert_eq!(s.children[0].borrow().replies.len(), before + 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    plain179_mode(&mut m, &mut s, t, 3);
    plain179_mode(&mut m, &mut s, t, 0);
    s.children[0].borrow_mut().stdout_query_fails = false;
    s.children[0].borrow_mut().stdout.extend(b"ok\n");
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    render(&mut m, usize::MAX, &mut shown);
    assert!(shown.ends_with(b"second\r\n"));
    shown.clear();
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(s.children[0].borrow().input, b"first\nsecond\nthird\n");
    assert_eq!(shown, b"absd$ old output\r\nabsd$ ok\r\nabsd$ third\r\n");
}

#[test]
fn failed_stdout_query_at_eof_does_not_wait_for_an_impossible_prompt() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    send(&mut m, &mut s, b"first\rsecond\r", t);
    plain179_mode(&mut m, &mut s, t, 0);
    s.children[0].borrow_mut().fifo_pending = true;
    s.children[0].borrow_mut().stdout_closed = true;
    plain179_mode(&mut m, &mut s, t, 1);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(s.children[0].borrow().input, b"first\nsecond\n");
    assert_eq!(shown, b"first\r\nsecond\r\n");
}

#[test]
fn failed_stdout_query_replies_before_a_full_pass_of_earlier_output() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    send(&mut m, &mut s, b"first\rsecond\r", t);
    plain179_mode(&mut m, &mut s, t, 0);
    let before = s.children[0].borrow().replies.len();
    {
        let mut child = s.children[0].borrow_mut();
        child.fifo_pending = true;
        child.stdout_query_fails = true;
        child.stdout.extend(vec![b'x'; PASS_READ]);
        child.stdout.extend(b"end\n");
    }
    plain179_mode(&mut m, &mut s, t, 1);
    assert_eq!(s.children[0].borrow().replies.len(), before + 1);
    s.children[0].borrow_mut().stdout.extend(b"absd$ ");
    m.poll(t, &mut s, true);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(s.children[0].borrow().input, b"first\nsecond\n");
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        format!("first\r\nsecond\r\n{}end\r\nabsd$ ", "x".repeat(PASS_READ))
    );
}

#[test]
fn failed_stdout_query_with_continuous_output_replies_immediately() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    send(&mut m, &mut s, b"first\rsecond\r", t);
    plain179_mode(&mut m, &mut s, t, 0);
    let before = s.children[0].borrow().replies.len();
    {
        let mut child = s.children[0].borrow_mut();
        child.fifo_pending = true;
        child.stdout_query_fails = true;
        child.stdout_never_idles = true;
        child
            .requests
            .push_back(ControlRequest::InputMode(1, Vec::new()));
    }
    for _ in 0..16 {
        m.poll(t, &mut s, true);
        assert_eq!(s.children[0].borrow().replies.len(), before + 1);
        render(&mut m, usize::MAX, &mut shown);
    }
    assert_eq!(s.children[0].borrow().input, b"first\nsecond\n");
    let output = shown.strip_prefix(b"first\r\nsecond\r\n").unwrap();
    assert!(!output.is_empty() && output.iter().all(|&b| b == b'x'));
}

#[test]
fn failed_stdout_query_does_not_wait_behind_an_earlier_measured_prompt() {
    let (t, mut s, mut m) = logged_in();
    let mut shown = Vec::new();
    render(&mut m, usize::MAX, &mut shown);
    shown.clear();
    send(&mut m, &mut s, b"first\rsecond\rthird\r", t);
    plain179_mode(&mut m, &mut s, t, 0);
    s.children[0].borrow_mut().fifo_pending = true;
    plain179_mode(&mut m, &mut s, t, 1);
    s.children[0].borrow_mut().stdout_closed = true;
    plain179_mode(&mut m, &mut s, t, 2);
    render(&mut m, usize::MAX, &mut shown);
    assert_eq!(shown, b"first\r\nsecond\r\nthird\r\n");
    assert_eq!(s.children[0].borrow().input, b"first\nsecond\nthird\n");
}

#[test]
fn dhcp_listener_is_visible_after_local_handoff() {
    let mut local: Manager<Child> = Manager::new(true);
    let mut shown = Vec::new();
    render(&mut local, usize::MAX, &mut shown);
    assert!(shown.ends_with(b"operator token: "));
    shown.clear();
    crate::ssh_transport::report_listener(22, 1, Some(&mut local));
    render(&mut local, usize::MAX, &mut shown);
    assert_eq!(shown, b"\r\nSSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\r\noperator token: ");
}
