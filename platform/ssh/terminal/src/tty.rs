//! The terminal of a PTY session: a small line discipline in sshd, between
//! the channel and the child's pipes. Platform-independent and pure.
//!
//! What a client that asked for a PTY (OpenSSH: `pty-req`, then its own
//! terminal in raw mode) needs and nothing more:
//!
//! Canonical input supports cursor movement, insertion, deletion and word erase.
//! Redraw uses backspaces and tail overwrite, including on the local console.
//! The login shell answers command and path queries asynchronously at the
//! primary prompt. Typeahead belongs to the query until its answer arrives.
//! A second consecutive Tab requests a bounded list for an ambiguous prefix.
//! Primary shell prompt mode enables bounded, session-local history. It disarms
//! at submission, before processing any following bytes in the same input batch.
//! ^C discards input and reports interruption; ^D retains pipe EOF semantics.
//! There is no termios, raw mode, process group or job control.

#[path = "paste.rs"]
pub mod paste;
#[path = "completion.rs"]
pub mod completion;

/// Longest line held for editing (as a terminal's canonical buffer).
pub const MAX_LINE: usize = 64 * 1024;
/// At most 32 entries and 128 KiB of text; destroyed with the session.
pub const HISTORY_LINES: usize = 32;
pub const HISTORY_BYTES: usize = 128 * 1024;

const COMPLETION_ROWS: usize = 16;
const COMPLETION_NAME_COLUMNS: usize = 64;

const CTRL_A: u8 = 0x01;
const CTRL_B: u8 = 0x02;
const CTRL_C: u8 = 0x03;
const CTRL_Z: u8 = 0x1a;
const CTRL_D: u8 = 0x04;
const CTRL_E: u8 = 0x05;
const CTRL_F: u8 = 0x06;
const CTRL_G: u8 = 0x07;
const BS: u8 = 0x08;
const CTRL_K: u8 = 0x0b;
const CTRL_N: u8 = 0x0e;
const CTRL_P: u8 = 0x10;
const CTRL_R: u8 = 0x12;
const CTRL_U: u8 = 0x15;
const CTRL_V: u8 = 0x16;
const ESC: u8 = 0x1b;
const DEL: u8 = 0x7f;

/// Where in an escape sequence the input stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Escape {
    #[default]
    None,
    /// ESC seen: the next byte says which kind.
    Esc,
    /// `ESC [`: parameter and intermediate bytes until a final 0x40..=0x7e;
    /// `first` until one byte has followed (`ESC [ [ x`, the Linux
    /// console's F1 to F5, takes one more byte like `ESC O`).
    Csi { first: bool, param: u16 },
    /// `ESC O`: one more byte.
    Ss3,
    /// Linux console function-key prefix ESC [ [; discard its final.
    IgnoreOne,
}

/// What one batch of input asked for beyond bytes and echo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Events {
    /// ^C was typed (the line being typed was discarded).
    pub interrupt: bool,
    /// A cooked Ctrl-C inside application paste, distinct from refusal wakeup.
    pub application_interrupt: bool,
    /// ^D on an empty line: end of input.
    pub eof: bool,
}

/// Foreground key delivery is immediate and has no ordinary echo. Failure to
/// admit a bounded event is reported separately from an operator interrupt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyEvents {
    pub interrupt: bool,
    pub application_interrupt: bool,
    pub overflow: bool,
}

#[derive(Debug)]
struct HistorySearch {
    draft: Vec<u8>,
    cursor: usize,
    index: usize,
}

#[derive(Debug)]
struct PendingCompletion {
    id: u64,
    cursor: usize,
    list: bool,
    sent: bool,
    held: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct LineDiscipline {
    line: Vec<u8>,
    eof: bool,
    escape: Escape,
    cursor: usize,
    prompt: bool,
    prompt_mode: u8,
    prompt_text: Option<String>,
    repaint_only: bool,
    plain_lines: bool,
    local_editing: bool,
    history: Vec<Vec<u8>>,
    history_at: Option<usize>,
    draft: Vec<u8>,
    history_search: Option<HistorySearch>,
    command_candidates: Vec<String>,
    path_completion: bool,
    literal_next: bool,
    path_repeat: bool,
    completion_id: u64,
    completion: Option<PendingCompletion>,
    utf8: Vec<u8>,
    // Sticky for this logical draft, including partial Ctrl-D delivery.
    // Prompt rearming or history recall cannot promote application input.
    history_ineligible: bool,
    cancelled: bool,
    discard_partial: bool,
    cancel_paused: bool,
    refused: bool,
    marker: paste::Marker,
    capture: bool,
    application_paste: Option<bool>,
    application_brackets: bool,
    output_marker_len: usize,
    staged_active: bool,
    staged: Vec<u8>,
    suffix: Vec<u8>,
    paste_cr: bool,
    swallow_lf: bool,
    external_pending: usize,
    discard_end: bool,
    recovery: paste::Recovery,
    recovered: bool,
    entropy_retry: bool,
    discarded: u64,
    // Bytes dropped while ordinary input stayed cancelled (after ^C or a
    // recovery) until the next prompt rearm; reported once when it lifts.
    ignored: u64,
    ignored_notice: u64,
}

/// Columns a stored character occupied when echoed.
fn width(ch: &[u8]) -> usize {
    match ch {
        [c] if *c < 0x20 || *c == DEL => 2,
        _ => 1,
    }
}

fn key_push<F: FnMut(&[u8]) -> bool>(pending: &mut [u8; 32], len: &mut usize, bytes: &[u8], emit: &mut F) -> bool {
    for &b in bytes {
        if *len == pending.len() {
            if !emit(pending) { return false; }
            *len = 0;
        }
        pending[*len] = b; *len += 1;
    }
    true
}

impl LineDiscipline {
    /// Nondestructive producer-side acquisition evidence. The owner must also
    /// inspect its ordinary writer queues and original terminal FIFO.
    pub fn keyboard_pending(&self) -> bool {
        self.eof || self.completion.is_some() || !self.line.is_empty() || !self.utf8.is_empty() || self.escape != Escape::None
            || !self.marker.is_empty() || self.capture || self.application_paste.is_some()
            || self.staged_active || !self.staged.is_empty() || !self.suffix.is_empty()
            || self.external_pending != 0 || self.cancelled || self.refused || self.discard_partial
            || self.discard_end
    }

    /// Retire only foreground-key parsing state. Explicit paste boundaries
    /// crossing retirement continue through the ordinary quarantine owner.
    pub fn keyboard_restored(&mut self, echo: &mut Vec<u8>) {
        if self.refused || self.cancelled { return; }
        if self.application_paste.is_some() {
            // A real END may already be split across retirement. Preserve its
            // bounded prefix while converting the live paste to quarantine.
            let marker = std::mem::take(&mut self.marker);
            self.refuse_input("keyboard lease ended during paste", &mut Vec::new(), echo);
            self.marker = marker;
        } else if !self.marker.is_empty() {
            // This prefix might become BEGIN. Keep matching it through the
            // existing discarded-line path instead of cooking its suffix.
            self.cancelled = true;
            self.cancel_paused = false;
            self.discard_partial = true;
        }
        self.escape = Escape::None;
    }

    /// The managed terminal owner invokes this only after selector/maintenance
    /// routing and a committed keyboard lease. `emit` must never wait.
    pub fn key_input<F: FnMut(&[u8]) -> bool>(&mut self, data: &[u8], echo: &mut Vec<u8>, mut emit: F) -> KeyEvents {
        let mut events = KeyEvents::default();
        let mut pending = [0; 32]; let mut len = 0;
        for (at, &raw) in data.iter().enumerate() {
            // An already-submitted CR's optional paired LF is stream
            // normalization, not pending source or an application key.
            if self.swallow_lf { self.swallow_lf = false; if raw == b'\n' { continue; } }
            if self.refused || self.cancelled || self.discard_partial {
                let ev = self.input(&data[at..], &mut Vec::new(), echo);
                events.interrupt |= ev.interrupt;
                events.application_interrupt |= ev.application_interrupt;
                return events;
            }
            let decoded = self.marker.push(raw, if self.application_paste.is_some() { paste::END } else { paste::BEGIN });
            let mut admitted = true;
            if decoded.matched {
                if let Some(forward) = self.application_paste.take() {
                    if forward { admitted = key_push(&mut pending, &mut len, paste::END, &mut emit); }
                } else {
                    self.application_paste = Some(self.application_brackets);
                    if self.application_brackets { admitted = key_push(&mut pending, &mut len, paste::BEGIN, &mut emit); }
                }
            } else {
                for &b in decoded.bytes() {
                    if b == CTRL_C {
                        // Discard this batch's unforwarded keys before control
                        // progresses. The owner retires any already queued
                        // frames before it attempts another key write.
                        if self.application_paste.is_some() {
                            self.refuse_input("application paste cancelled", &mut Vec::new(), echo);
                            events.application_interrupt = true;
                        } else {
                            self.clear_input_for_pause(&mut Vec::new());
                            self.marker.clear();
                        }
                        echo.extend_from_slice(b"^C\r\n"); events.interrupt = true;
                        self.input(&data[at + 1..], &mut Vec::new(), echo);
                        return events;
                    }
                    admitted = key_push(&mut pending, &mut len, &[b], &mut emit);
                    if !admitted { break; }
                }
            }
            if !admitted {
                self.key_overflow(echo);
                self.input(&data[at + 1..], &mut Vec::new(), echo);
                events.overflow = true; return events;
            }
        }
        if len != 0 && !emit(&pending[..len]) {
            self.key_overflow(echo); events.overflow = true;
        }
        events
    }

    /// Deliver terminal-mode bytes immediately, even a standalone ESC.
    /// Observe bracket boundaries for quarantine without withholding prefixes.
    pub fn terminal_key_input(
        &mut self, data: &[u8], echo: &mut Vec<u8>, enabled_echo: bool, isig: bool,
        icrnl: bool, mut emit: impl FnMut(&[u8]) -> bool,
    ) -> KeyEvents {
        let mut pending = [0; 32];
        let mut len = 0;
        for (at, &raw) in data.iter().enumerate() {
            if self.swallow_lf {
                self.swallow_lf = false;
                if raw == b'\n' { continue; }
            }
            if self.refused || self.cancelled || self.discard_partial {
                let event = self.input(&data[at..], &mut Vec::new(), echo);
                return KeyEvents { interrupt: event.interrupt,
                    application_interrupt: event.application_interrupt, overflow: false };
            }
            if self.application_brackets || self.application_paste.is_some() {
                let inside = self.application_paste.is_some();
                if self.marker.push(raw, if inside { paste::END } else { paste::BEGIN }).matched {
                    self.application_paste = if inside { None } else { Some(true) };
                }
            }
            if raw == CTRL_C && isig {
                let application_interrupt = self.application_paste.is_some();
                if application_interrupt {
                    self.refuse_input("application paste cancelled", &mut Vec::new(), echo);
                } else {
                    self.clear_input_for_pause(&mut Vec::new());
                    self.marker.clear();
                }
                if enabled_echo { echo.extend_from_slice(b"^C\r\n"); }
                self.input(&data[at + 1..], &mut Vec::new(), echo);
                return KeyEvents { interrupt: true, application_interrupt, overflow: false };
            }
            let byte = if icrnl && raw == b'\r' { b'\n' } else { raw };
            if !key_push(&mut pending, &mut len, &[byte], &mut emit) {
                self.key_overflow(echo);
                self.input(&data[at + 1..], &mut Vec::new(), echo);
                return KeyEvents { overflow: true, ..KeyEvents::default() };
            }
            if enabled_echo {
                // Input escape sequences are data, and must never execute
                // as console output merely because echo was enabled.
                match byte {
                    b'\r' | b'\n' => echo.extend_from_slice(b"\r\n"),
                    b' '..=b'~' => echo.push(byte),
                    _ => {}
                }
            }
        }
        let overflow = len != 0 && !emit(&pending[..len]);
        if overflow { self.key_overflow(echo); }
        KeyEvents { overflow, ..KeyEvents::default() }
    }

    fn key_overflow(&mut self, echo: &mut Vec<u8>) {
        if self.application_paste.is_some() {
            self.refuse_input("keyboard queue full", &mut Vec::new(), echo);
        } else {
            self.clear_input_for_pause(&mut Vec::new());
        }
    }

    /// A local recovery resets the draft, but the same shell can still have
    /// an old reply in flight. Keep the request sequence across that reset.
    pub fn reset_plain_lines(&mut self) {
        let completion_id = self.completion_id;
        let prompt_text = self.prompt_text.take();
        let count = self.take_cancellation_count();
        *self = Self { local_editing: self.local_editing, ..Self::plain_lines() };
        self.completion_id = completion_id;
        self.prompt_text = prompt_text;
        self.restore_cancellation_count(count);
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// A local producer without the matched record/pause protocol keeps
    /// cooked lines and editing, including when paste delimiters arrive.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn plain_lines() -> Self {
        Self { plain_lines: true, ..Self::default() }
    }

    /// The managed console knows when the shell owns the prompt. Keep the
    /// plain pipe protocol for pasted input, but allow normal editing keys.
    pub fn local_console() -> Self {
        Self { local_editing: true, ..Self::plain_lines() }
    }

    fn editing_enabled(&self) -> bool {
        !self.plain_lines || self.local_editing
    }

    /// Whether end of input has been typed.
    pub fn at_eof(&self) -> bool {
        self.eof
    }

    /// Takes client keystrokes. Completed input is appended to `to_child`,
    /// what the user should see to `echo`. After end of input only ^C is
    /// still recognised.
    pub fn input(&mut self, data: &[u8], to_child: &mut Vec<u8>, echo: &mut Vec<u8>) -> Events {
        let mut events = Events::default();
        // A rearm whose owner did not show the notice still shows it before
        // anything this batch echoes.
        self.cancellation_notice(echo);
        // Batch a middle insertion into one tail redraw. Flush before an
        // edit or control key to preserve echo order.
        let mut insertion: Option<(Vec<u8>, usize)> = None;
        // A repeated Tab burst can redraw the draft only once per input batch.
        let mut listed_candidates = false;
        for &raw in data {
            if let Some(pending) = &mut self.completion {
                if raw == b'\t' && pending.held.is_empty() {
                    pending.list = true;
                    continue;
                }
                if raw != CTRL_C && pending.held.len() < MAX_LINE {
                    pending.held.push(raw);
                    continue;
                }
                // Don't strand cancellation or overflow behind a slow shell.
                // Decode the entire prefix first (it can contain paste or ^V).
                let prior = self.cancel_lookup(to_child, echo);
                events.interrupt |= prior.interrupt;
                events.application_interrupt |= prior.application_interrupt;
                events.eof |= prior.eof;
            }
            if raw != b'\t' { self.path_repeat = false; }
            if self.swallow_lf { self.swallow_lf = false; if raw == b'\n' { continue; } }
            if self.refused {
                self.discarded = self.discarded.saturating_add(1);
                if !self.recovery.has_code() && matches!(raw, b'\r' | b'\n') { self.entropy_retry = true; }
                // Discard position belongs to the incoming stream, even
                // while a completed recovery is waiting for its pause ACK.
                if raw != CTRL_C { self.discard_partial = !matches!(raw, b'\r' | b'\n'); }
                let end = self.discard_end && self.marker.push(raw, paste::END).matched;
                if !self.discard_end && self.recovered && self.marker.push(raw, paste::BEGIN).matched {
                    // A new dropped BEGIN extends this visible refusal; its
                    // body cannot become ordinary lines after prompt rearm.
                    self.discard_end = true;
                    self.recovered = false;
                    self.entropy_retry = true;
                }
                if end || self.recovery.push(raw) {
                    self.latch_recovery_boundary();
                    if self.cancel_paused { self.recover(to_child, echo); events.interrupt = true; }
                }
                continue;
            }
            if (self.cancelled || self.discard_partial) && raw != CTRL_C {
                let notify = self.discard_partial && !self.cancelled && matches!(raw, b'\r' | b'\n');
                // Rearming a prompt cannot restore a discarded prefix. Keep
                // the whole physical line out, including a marker fragmented
                // across that rearm. A dropped BEGIN needs its matching END.
                if self.marker.push(raw, paste::BEGIN).matched {
                    self.capture = true;
                    self.refuse_input("paste arrived during cancellation", to_child, echo);
                    events.interrupt = true;
                } else {
                    if self.cancelled { self.ignored = self.ignored.saturating_add(1); }
                    self.discard_partial = !matches!(raw, b'\r' | b'\n');
                    if notify {
                        echo.extend_from_slice(b"\r\nterminal: input line discarded; enter it again\r\n");
                        self.redraw_prompt(echo);
                    }
                }
                continue;
            }
            let decoded = self.marker.push(raw, if self.capture || self.application_paste.is_some() { paste::END } else { paste::BEGIN });
            if decoded.matched {
                self.literal_next = false;
                if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                if self.application_paste.is_some() {
                    if !self.utf8.is_empty() {
                        self.refuse_input("incomplete UTF-8 at application paste end", to_child, echo);
                        self.latch_recovery_boundary(); // This real END is the discard boundary.
                        events.interrupt = true;
                    } else if self.application_paste.take() == Some(true) {
                        self.application_marker(paste::END, to_child, echo, &mut events);
                        if self.refused { self.latch_recovery_boundary(); }
                    }
                } else if self.capture { self.end_paste(to_child, echo, &mut events); }
                else if self.prompt_mode != 0 && !self.plain_lines { self.begin_paste(); }
                else {
                    self.application_paste = Some(!self.plain_lines && self.application_brackets);
                    self.history_ineligible = true;
                    if !self.plain_lines && self.application_brackets { self.application_marker(paste::BEGIN, to_child, echo, &mut events); }
                }
                continue;
            }
            for &b in decoded.bytes() {
            if self.capture {
                if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                self.capture_byte(b, to_child, echo, &mut events);
                continue;
            }
            if (b < 0x20 || b == DEL)
                && let Some((old, cursor)) = insertion.take()
            {
                self.redraw(&old, cursor, echo);
            }
            let quoted = std::mem::take(&mut self.literal_next);
            if quoted && matches!(b, 0 | b'\r' | b'\n') {
                // The shell reader still owns physical line boundaries.
                echo.push(7);
                continue;
            }
            if !quoted && b == CTRL_C {
                // Wake a shell blocked reading a continuation prompt. An
                // application never receives this newline: prompt mode is
                // explicitly disarmed before executing any command.
                if self.application_paste.is_some() && !self.plain_lines {
                    self.refuse_input("application paste cancelled", to_child, echo);
                    events.application_interrupt = true;
                } else {
                    self.clear_input_for_pause(to_child);
                    self.discard_partial = false; // An explicit ordinary ^C.
                    self.marker.clear();
                }
                echo.extend_from_slice(b"^C\r\n");
                events.interrupt = true;
                continue;
            }
            if self.eof || self.cancelled {
                // Bytes decoded in the same batch after a cancellation or
                // refusal began: counted by whichever discard owns them.
                if self.refused { self.discarded = self.discarded.saturating_add(1); }
                else if self.cancelled { self.ignored = self.ignored.saturating_add(1); }
                continue;
            }
            if !quoted && b == 0x0c && (self.prompt || self.repaint_only) && self.application_paste.is_none()
                && !self.capture && !self.staged_active && self.utf8.is_empty() {
                insertion = None;
                echo.extend_from_slice(b"\x1b[2J\x1b[H");
                self.redraw_prompt(echo);
                continue;
            }
            if !quoted && b == CTRL_Z && self.application_paste.is_none() && self.utf8.is_empty() {
                echo.extend_from_slice(b"^Z\r\nterminal: no job control (see process(7))\r\n");
                if self.prompt { self.redraw_prompt(echo); }
                continue;
            }
            if !self.utf8.is_empty() && (b < 0x80 || b & 0xc0 != 0x80) {
                if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                self.refuse_input("invalid UTF-8", to_child, echo);
                events.interrupt = true;
                continue;
            }
            // Submission disarms the prompt immediately, even within this
            // batch. Conservatively exclude a draft that accepts any input
            // outside an armed primary prompt until completion/cancellation.
            if !self.prompt || self.prompt_mode != 1 || self.application_paste.is_some() {
                self.history_ineligible = true;
            }
            if !quoted && b == CTRL_V && self.prompt && self.application_paste.is_none() {
                self.accept_history_search();
                self.escape = Escape::None;
                self.literal_next = true;
                continue;
            }
            if !quoted && self.prompt && self.editing_enabled() && self.application_paste.is_none() {
                let destination = match b {
                    CTRL_A => Some(0),
                    CTRL_E => Some(self.line.len()),
                    CTRL_B => Some(self.previous(self.cursor)),
                    CTRL_F => Some(self.next(self.cursor)),
                    _ => None,
                };
                if let Some(destination) = destination {
                    // A control byte ends any partial escape. Moving the
                    // cursor does not accept a recalled history match.
                    self.escape = Escape::None;
                    self.move_to(destination, echo);
                    continue;
                }
            }
            if quoted || !matches!(b, CTRL_R | CTRL_G) {
                self.accept_history_search();
            }
            let in_sequence = match self.escape {
                _ if quoted => false,
                Escape::None => false,
                _ if !(0x20..DEL).contains(&b) => {
                    self.escape = Escape::None;
                    false
                }
                Escape::Esc => {
                    self.escape = match b {
                        b'[' => Escape::Csi { first: true, param: 0 },
                        b'O' => Escape::Ss3,
                        _ => Escape::None,
                    };
                    true
                }
                Escape::Csi { first, param } => {
                    self.escape = if first && b == b'[' {
                        Escape::IgnoreOne
                    } else if (0x40..=0x7e).contains(&b) {
                        self.key(b, param, echo);
                        Escape::None
                    } else {
                        Escape::Csi { first: false, param: if b.is_ascii_digit() {
                            param.saturating_mul(10).saturating_add((b - b'0') as u16)
                        } else { u16::MAX } }
                    };
                    true
                }
                Escape::IgnoreOne => { self.escape = Escape::None; true }
                Escape::Ss3 => {
                    self.key(b, 0, echo);
                    self.escape = Escape::None;
                    true
                }
            };
            if in_sequence {
                continue;
            }
            if !quoted && b == ESC {
                self.escape = Escape::Esc;
                continue;
            }
            if b < 0x80 { self.utf8.clear(); }
            match (b, quoted) {
                (b'\r' | b'\n', false) => {
                    if self.prompt && self.prompt_mode == 1 && self.application_paste.is_none() && !self.history_ineligible && !self.line.is_empty() && self.history.last() != Some(&self.line) {
                        while self.history.len() >= HISTORY_LINES || self.history.iter().map(Vec::len).sum::<usize>() + self.line.len() > HISTORY_BYTES { self.history.remove(0); }
                        self.history.push(self.line.clone());
                    }
                    self.prompt = false;
                    self.history_ineligible = false;
                    self.history_at = None;
                    self.draft.clear();
                    self.cursor = 0;
                    if self.staged_active {
                        self.swallow_lf = b == b'\r';
                        self.staged.append(&mut self.line);
                        if !self.staged.ends_with(b"\n") { self.staged.push(b'\n'); }
                        if self.staged.len() > paste::MAX_SOURCE || self.external_pending + self.staged.len() > paste::MAX_QUEUED {
                            self.refuse_input("paste source budget exceeded", to_child, echo); events.interrupt = true;
                        } else {
                            to_child.extend_from_slice(&paste::record::header(self.staged.len()));
                            to_child.append(&mut self.staged);
                            self.staged_active = false;
                        }
                    } else {
                        to_child.append(&mut self.line);
                        to_child.push(b'\n');
                    }
                    echo.extend_from_slice(b"\r\n");
                }
                (b'\t', false) if self.prompt && self.prompt_mode == 1 && self.application_paste.is_none() => {
                    if !self.complete_command(to_child, echo, &mut listed_candidates, &mut events) {
                        self.complete_path(echo);
                    }
                }
                (CTRL_P | CTRL_N, false)
                    if self.prompt && self.prompt_mode == 1 && self.application_paste.is_none()
                        && !self.staged_active && !self.history_ineligible =>
                {
                    self.key(if b == CTRL_P { b'A' } else { b'B' }, 0, echo);
                }
                (CTRL_R, false) if self.search_history_prefix(echo) => {}
                (CTRL_G, false) if self.cancel_history_search(echo) => {}
                (CTRL_D, false) if self.staged_active => {
                    self.refuse_input("unapproved paste cancelled by EOF", to_child, echo);
                    events.interrupt = true;
                }
                (CTRL_D, false) if self.line.is_empty() => {
                    self.eof = true;
                    events.eof = true;
                }
                (CTRL_D, false) => {
                    to_child.append(&mut self.line);
                    self.cursor = 0;
                    self.history_ineligible = true;
                    // This was not a submitted line: readline still waits
                    // for newline, so a later prompt ^C must wake it.
                },
                (DEL | BS, false) => {
                    self.erase_char(echo);
                }
                (CTRL_K, false) if self.prompt && self.editing_enabled() && !self.staged_active
                    && self.application_paste.is_none() => {
                    let erased = Self::columns(&self.line[self.cursor..]);
                    self.line.truncate(self.cursor);
                    echo.extend(std::iter::repeat_n(b' ', erased));
                    echo.extend(std::iter::repeat_n(BS, erased));
                }
                (CTRL_U, false) => {
                    self.move_to(self.line.len(), echo);
                    while self.erase_char(echo) {}
                }
                (0x17, false) => {
                    while self.cursor > 0 && self.line[self.cursor - 1].is_ascii_whitespace() { self.erase_char(echo); }
                    while self.cursor > 0 && !self.line[self.cursor - 1].is_ascii_whitespace() { self.erase_char(echo); }
                }
                _ if self.line.len() >= MAX_LINE => {
                    if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                    self.refuse_input(&format!("input line exceeds {MAX_LINE} bytes"), to_child, echo);
                    events.interrupt = true;
                }
                (c, _) => {
                    if c >= 0x80 {
                        if c & 0xc0 != 0x80 { self.utf8.clear(); }
                        self.utf8.push(c);
                        match std::str::from_utf8(&self.utf8) {
                            Ok(_) => {}
                            Err(e) if e.error_len().is_none() && self.utf8.len() < 4 => continue,
                            Err(_) => {
                                if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                                self.refuse_input("invalid UTF-8", to_child, echo);
                                events.interrupt = true;
                                continue;
                            }
                        }
                    } else { self.utf8.clear(); }
                    let ascii = [c];
                    let utf8 = if c >= 0x80 { std::mem::take(&mut self.utf8) } else { Vec::new() };
                    let bytes: &[u8] = if c >= 0x80 { &utf8 } else { &ascii };
                    if self.line.len() + bytes.len() > MAX_LINE
                        || self.staged.len() + self.line.len() + bytes.len() >= paste::MAX_SOURCE {
                        if let Some((old, cursor)) = insertion.take() { self.redraw(&old, cursor, echo); }
                        self.refuse_input(&format!("input line exceeds {MAX_LINE} bytes"), to_child, echo);
                        events.interrupt = true;
                        continue;
                    }
                    if insertion.is_none() && self.cursor == self.line.len() {
                        // The cursor is already at the insertion point. Echo
                        // only the new bytes and keep the prefix untouched.
                        Self::show(bytes, echo);
                        self.line.extend_from_slice(bytes);
                    } else {
                        if insertion.is_none() { insertion = Some((self.line.clone(), self.cursor)); }
                        self.line.splice(self.cursor..self.cursor, bytes.iter().copied());
                    }
                    self.cursor += bytes.len();
                }

            }
        }
        }
        if let Some((old, cursor)) = insertion { self.redraw(&old, cursor, echo); }
        events
    }

    /// Observe only the terminal's public bracketed-paste request. This does
    /// not infer shell prompt state. The bounded prefix survives output chunks.
    pub fn child_output(&mut self, bytes: &[u8]) {
        const PREFIX: &[u8] = b"\x1b[?2004";
        for &b in bytes {
            if self.output_marker_len == PREFIX.len() {
                if b == b'h' { self.application_brackets = true; }
                else if b == b'l' { self.application_brackets = false; }
                self.output_marker_len = usize::from(b == PREFIX[0]);
            } else if b == PREFIX[self.output_marker_len] {
                self.output_marker_len += 1;
            } else { self.output_marker_len = usize::from(b == PREFIX[0]); }
        }
    }

    // Preserve the requested delimiters literally inside the existing cooked
    // editing line. They are not shell source framing or terminal edit keys.
    fn application_marker(&mut self, bytes: &[u8], to_child: &mut Vec<u8>, echo: &mut Vec<u8>, events: &mut Events) {
        if !self.utf8.is_empty() || self.line.len() + bytes.len() > MAX_LINE {
            // END has already closed the block; no further END is required.
            self.refuse_input("application paste marker exceeds input line or splits UTF-8", to_child, echo);
            events.interrupt = true;
            return;
        }
        let old = self.line.clone();
        let old_cursor = self.cursor;
        self.line.splice(self.cursor..self.cursor, bytes.iter().copied());
        self.cursor += bytes.len();
        self.redraw(&old, old_cursor, echo);
    }

    /// Prompt mode is owned by the shell, never inferred from terminal output.
    /// Proposed same-session policy: mode changes preserve the editing state;
    /// sticky draft ineligibility prevents application input entering history.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn set_prompt(&mut self, prompt: bool) { self.set_prompt_mode(u8::from(prompt)); }

    pub fn application_input(&self) -> bool { !self.prompt && self.prompt_mode == 0 }

    /// For a single pipe-backed prompt read without completion or history.
    pub fn set_repaint_only(&mut self, text: String) {
        self.prompt_text = Some(text);
        self.repaint_only = true;
    }

    pub fn set_prompt_text(&mut self, text: String) {
        self.prompt_text = Some(text);
    }

    /// Replace the bounded primary-prompt command candidates supplied by the shell.
    pub fn set_command_candidates(&mut self, candidates: &[String]) {
        self.command_candidates = candidates.to_vec();
    }

    /// 0 application, 1 primary, 2 continuation, 3 acknowledged shell read.
    pub fn set_prompt_mode(&mut self, mode: u8) {
        self.literal_next = false;
        // A primary-mode refresh leaves the current query and its typeahead
        // with this prompt. A mode change can hand input to a different read.
        if mode != 1 || !self.prompt || self.prompt_mode != 1 || self.completion.is_none() {
            self.retire_completion();
        }
        if mode != 1 {
            self.command_candidates.clear();
            self.accept_history_search();
        }
        if mode == 3 { self.prompt = false; return; }
        if self.cancelled {
            if mode == 0 { self.cancel_paused = true; }
            else if matches!(mode, 1 | 2) && self.cancel_paused && !self.refused {
                self.lift_cancellation();
            }
        }
        if mode == 0 {
            // The server disables public bracketed paste before program
            // execution. A new application must make its own request. An
            // already-open application paste retains its selected policy.
            self.application_brackets = false;
            self.output_marker_len = 0;
        }
        let prompt = matches!(mode, 1 | 2);
        self.prompt = prompt;
        self.prompt_mode = if prompt { mode } else { 0 };
    }

    /// Cancellation covers queued complete lines as well as the editing draft.
    /// The receiver pauses and drains its pipe before rearming input.
    fn clear_input_for_pause(&mut self, to_child: &mut Vec<u8>) {
        self.literal_next = false;
        self.retire_completion();
        let wake = matches!(self.prompt_mode, 1 | 2) && !self.eof;
        to_child.clear();
        if wake { to_child.push(b'\n'); }
        self.line.clear();
        self.staged.clear();
        self.suffix.clear();
        self.capture = false;
        self.application_paste = None;
        self.staged_active = false;
        // Stream-owned discard_partial and marker prefix survive recovery.
        self.utf8.clear();
        self.cursor = 0;
        self.escape = Escape::None;
        self.history_at = None;
        self.history_search = None;
        self.draft.clear();
        self.history_ineligible = false;
        self.prompt = false;
        self.cancelled = true;
        self.cancel_paused = false;
    }

    /// Every cancellation release goes through here, so bytes dropped while
    /// it was latched are always queued for [`Self::cancellation_notice`].
    fn lift_cancellation(&mut self) {
        self.cancelled = false;
        self.cancel_paused = false;
        self.ignored_notice = self.ignored_notice.saturating_add(core::mem::take(&mut self.ignored));
    }

    /// Show, once, how many typed bytes the lifted cancellation dropped. Owners
    /// call it right after a rearm, ahead of the shell's prompt; the next
    /// `input` shows it otherwise. Nothing is shown when nothing was dropped.
    pub fn cancellation_notice(&mut self, echo: &mut Vec<u8>) {
        let count = core::mem::take(&mut self.ignored_notice);
        if count != 0 {
            echo.extend_from_slice(format!(
                "terminal: discarded {count} byte{} typed while input was cancelled; enter {} again\r\n",
                if count == 1 { "" } else { "s" }, if count == 1 { "it" } else { "them" }).as_bytes());
        }
    }

    /// At session end, report what is still counted (latched or lifted but
    /// unshown): the session ends before input resumes, so nothing is asked
    /// to be entered again. Returns the count, for the owner's log.
    pub fn session_end_notice(&mut self, echo: &mut Vec<u8>) -> u64 {
        let count = self.take_cancellation_count();
        if count != 0 {
            echo.extend_from_slice(format!(
                "terminal: discarded {count} byte{} typed while input was cancelled; the session ended before input resumed\r\n",
                if count == 1 { "" } else { "s" }).as_bytes());
        }
        count
    }

    /// Carry an unreported count across a terminal replacement. The old
    /// cancellation ends with the old terminal, so the next notice shows it.
    pub fn take_cancellation_count(&mut self) -> u64 {
        self.retire_completion();
        core::mem::take(&mut self.ignored).saturating_add(core::mem::take(&mut self.ignored_notice))
    }

    pub fn restore_cancellation_count(&mut self, count: u64) {
        self.ignored_notice = self.ignored_notice.saturating_add(count);
    }

    pub fn input_cancelled(&self) -> bool { self.cancelled }
    pub fn input_refused(&self) -> bool { self.refused }

    pub fn refuse_input(&mut self, reason: &str, to_child: &mut Vec<u8>, echo: &mut Vec<u8>) {
        let capture = self.capture || self.application_paste.is_some();
        self.clear_input_for_pause(to_child);
        self.marker.clear();
        self.refused = true;
        self.discard_end = capture;
        self.recovery = paste::Recovery::default();
        self.recovered = false;
        self.entropy_retry = true;
        // Bytes already dropped by an ordinary cancellation now belong to this
        // refusal's "discarded at least N".
        self.discarded = core::mem::take(&mut self.ignored);
        echo.extend_from_slice(b"\r\nterminal: ");
        echo.extend_from_slice(reason.as_bytes());
        echo.extend_from_slice(if self.plain_lines {
            b"; input discarded; press Ctrl-C to recover\r\n"
        } else {
            b"; input discarded; recovery required\r\n"
        });
    }

    /// A child with no input controller leaves the connection owning its
    /// paused stdin producer. It releases ordinary cancellation locally, or
    /// a refused application's cancellation after explicit code recovery.
    /// Preserve any partially discarded tail until its physical line end.
    pub fn resume_application_input(&mut self) {
        if self.refused { return; }
        self.lift_cancellation();
        self.prompt = false;
        self.prompt_mode = 0;
    }

    /// The shell ignored a program-mode interrupt. The producer owns the
    /// cancelled bytes, so reopening input needs neither a prompt nor a drain.
    pub fn resume_ignored_interrupt(&mut self, echo: &mut Vec<u8>) {
        if self.prompt_mode == 0 && self.cancelled && !self.cancel_paused && !self.refused {
            self.resume_application_input();
            self.cancellation_notice(echo);
        }
    }

    pub fn needs_recovery_code(&self) -> bool { self.refused && !self.recovery.has_code() && !self.recovered && self.entropy_retry }

    pub fn recovery_code(&mut self, random: [u8; 8], echo: &mut Vec<u8>) {
        if !self.needs_recovery_code() { return; }
        let code = self.recovery.install(random);
        echo.extend_from_slice(b"terminal: type ");
        echo.extend_from_slice(&code);
        echo.extend_from_slice(b" then Enter to discard stale input and recover\r\n");
    }

    pub fn recovery_unavailable(&mut self, echo: &mut Vec<u8>) {
        self.entropy_retry = false;
        echo.extend_from_slice(b"terminal: recovery entropy unavailable; input remains discarded; press Enter to retry\r\n");
    }

    pub fn pending_source_bytes(&mut self, bytes: usize) { self.external_pending = bytes; }

    /// A mode-1 rearm after an acknowledged drain may complete a recovery
    /// that arrived early. The Connection sends an interrupt/wake again.
    pub fn finish_recovery(&mut self, to_child: &mut Vec<u8>, echo: &mut Vec<u8>) -> bool {
        if self.refused && self.recovered && self.cancel_paused {
            self.recover(to_child, echo); true
        } else { false }
    }

    fn latch_recovery_boundary(&mut self) {
        self.recovered = true;
        self.discard_end = false;
        self.discard_partial = false;
        self.marker.clear();
    }

    fn recover(&mut self, to_child: &mut Vec<u8>, echo: &mut Vec<u8>) {
        // Keep cancellation latched until a subsequent pause/drain/rearm.
        self.refused = false;
        self.recovered = false;
        self.discard_end = false;
        self.recovery = paste::Recovery::default();
        self.clear_input_for_pause(to_child);
        echo.extend_from_slice(format!("\r\nterminal: discarded at least {} terminal bytes; input recovered\r\n", self.discarded).as_bytes());
    }

    fn begin_paste(&mut self) {
        self.capture = true;
        self.staged_active = true;
        self.paste_cr = false;
        self.suffix = self.line.split_off(self.cursor);
        self.escape = Escape::None;
        self.history_ineligible = true;
        self.history_at = None;
        self.history_search = None;
        self.draft.clear();
    }

    fn capture_byte(&mut self, b: u8, to_child: &mut Vec<u8>, echo: &mut Vec<u8>, events: &mut Events) {
        if b == CTRL_C || b == CTRL_D {
            self.refuse_input("paste cancelled before approval", to_child, echo);
            events.interrupt = true; return;
        }
        if self.paste_cr && b == b'\n' { self.paste_cr = false; return; }
        self.paste_cr = b == b'\r';
        if b == b'\n' || b == b'\r' {
            if !self.utf8.is_empty() {
                self.refuse_input("invalid UTF-8 in paste", to_child, echo); events.interrupt = true; return;
            }
            if self.staged.len() + self.line.len() + self.suffix.len() + 1 >= paste::MAX_SOURCE
                || self.external_pending + self.staged.len() + self.line.len() + self.suffix.len() + 1 > paste::MAX_QUEUED {
                self.refuse_input("paste source exceeds 1 MiB", to_child, echo); events.interrupt = true; return;
            }
            self.staged.append(&mut self.line); self.staged.push(b'\n'); self.cursor = 0;
            echo.extend_from_slice(b"\r\n"); return;
        }
        self.utf8.push(b);
        match std::str::from_utf8(&self.utf8) {
            Ok(_) => {},
            Err(e) if e.error_len().is_none() && self.utf8.len() < 4 => return,
            Err(_) => { self.refuse_input("invalid UTF-8 in paste", to_child, echo); events.interrupt = true; return; }
        }
        if self.line.len() + self.utf8.len() > MAX_LINE
            || self.staged.len() + self.line.len() + self.utf8.len() + self.suffix.len() >= paste::MAX_SOURCE
            || self.external_pending + self.staged.len() + self.line.len() + self.utf8.len() + self.suffix.len() > paste::MAX_QUEUED {
            self.refuse_input("paste line/source limit exceeded", to_child, echo); events.interrupt = true; return;
        }
        Self::show(&self.utf8, echo);
        self.line.append(&mut self.utf8); self.cursor = self.line.len();
    }

    fn end_paste(&mut self, to_child: &mut Vec<u8>, echo: &mut Vec<u8>, events: &mut Events) {
        if self.line.len() + self.suffix.len() > MAX_LINE {
            self.refuse_input("composed paste line exceeds 65536 bytes", to_child, echo);
            self.latch_recovery_boundary(); events.interrupt = true; return;
        }
        if !self.utf8.is_empty() {
            self.refuse_input("incomplete UTF-8 at paste end", to_child, echo);
            self.latch_recovery_boundary(); events.interrupt = true; return;
        }
        self.capture = false;
        Self::show(&self.suffix, echo);
        echo.extend(std::iter::repeat_n(BS, Self::columns(&self.suffix)));
        self.line.append(&mut self.suffix);
    }

    /// Channel EOF must not silently drop an incomplete UTF-8 prefix.
    pub fn finish_input(&mut self, to_child: &mut Vec<u8>, echo: &mut Vec<u8>) -> Events {
        let events = self.cancel_lookup(to_child, echo);
        if !self.cancelled && (self.staged_active || !self.utf8.is_empty()) {
            let reason = if self.staged_active { "unapproved paste at end of input" } else { "incomplete UTF-8 at end of input" };
            self.refuse_input(reason, to_child, echo);
            Events { interrupt: true, ..Events::default() }
        } else { events }
    }

    pub fn prompt_bytes(&self) -> &[u8] {
        if self.prompt_mode == 2 {
            b"> "
        } else {
            self.prompt_text.as_deref().unwrap_or("absd$ ").as_bytes()
        }
    }

    /// Restore the actual shell prompt and unfinished input after switching
    /// local text sessions. Application/login input never fabricates a prompt.
    pub fn redraw_prompt(&self, echo: &mut Vec<u8>) {
        if !self.prompt && !self.repaint_only { return; }
        echo.extend_from_slice(self.prompt_bytes());
        self.redraw_line(echo);
    }

    pub fn has_draft(&self) -> bool {
        !self.line.is_empty()
    }

    pub fn shell_prompt_active(&self) -> bool { self.prompt }

    pub fn redraw_line(&self, echo: &mut Vec<u8>) {
        Self::show(&self.line, echo);
        echo.extend(std::iter::repeat_n(BS, Self::columns(&self.line[self.cursor..])));
    }

    fn previous(&self, at: usize) -> usize {
        let mut pos = at.saturating_sub(1);
        while pos > 0 && self.line[pos] & 0xc0 == 0x80 { pos -= 1; }
        pos
    }

    fn next(&self, at: usize) -> usize {
        let mut pos = (at + 1).min(self.line.len());
        while pos < self.line.len() && self.line[pos] & 0xc0 == 0x80 { pos += 1; }
        pos
    }

    fn columns(bytes: &[u8]) -> usize {
        bytes.iter().filter(|&&b| b & 0xc0 != 0x80).map(|&b| width(&[b])).sum()
    }

    fn show(bytes: &[u8], echo: &mut Vec<u8>) {
        for &b in bytes {
            if b < 0x20 { echo.extend_from_slice(&[b'^', b + 0x40]); }
            else if b == DEL { echo.extend_from_slice(b"^?"); }
            else { echo.push(b); }
        }
    }

    fn move_to(&mut self, to: usize, echo: &mut Vec<u8>) {
        if to < self.cursor {
            echo.extend(std::iter::repeat_n(BS, Self::columns(&self.line[to..self.cursor])));
        } else {
            Self::show(&self.line[self.cursor..to], echo);
        }
        self.cursor = to;
    }

    fn redraw(&self, old: &[u8], old_cursor: usize, echo: &mut Vec<u8>) {
        // Leave the common prefix untouched; append-at-end stays cheap and
        // preserves the byte stream of a UTF-8 character arriving in pieces.
        let mut start = old.iter().zip(&self.line).take_while(|(a,b)| a == b).count();
        start = start.min(old_cursor).min(self.cursor);
        while start > 0 && start < self.line.len() && self.line[start] & 0xc0 == 0x80 { start -= 1; }
        echo.extend(std::iter::repeat_n(BS, Self::columns(&old[start..old_cursor])));
        Self::show(&self.line[start..], echo);
        let erased = Self::columns(&old[start..]).saturating_sub(Self::columns(&self.line[start..]));
        echo.extend(std::iter::repeat_n(b' ', erased));
        echo.extend(std::iter::repeat_n(BS, erased + Self::columns(&self.line[self.cursor..])));
    }

    pub fn enable_path_completion(&mut self) {
        self.path_completion = true;
    }

    fn retire_completion(&mut self) {
        if let Some(pending) = self.completion.take() {
            self.ignored_notice = self.ignored_notice.saturating_add(pending.held.len() as u64);
        }
        self.path_repeat = false;
    }

    // A query that cannot finish rings once and releases all input. Disable
    // further lookups during this drain so a stream of Tabs cannot recurse.
    fn cancel_lookup(&mut self, child: &mut Vec<u8>, echo: &mut Vec<u8>) -> Events {
        let Some(pending) = self.completion.take() else { return Events::default(); };
        echo.push(7);
        let enabled = std::mem::take(&mut self.path_completion);
        let events = self.input(&pending.held, child, echo);
        self.path_completion = enabled;
        events
    }

    /// Submit a query after the batch, or drain the held keys on send failure.
    pub fn input_with_completion(&mut self, keys: &[u8], child: &mut Vec<u8>, echo: &mut Vec<u8>,
                                 send: impl FnOnce(&completion::Query) -> bool) -> Events {
        let mut events = self.input(keys, child, echo);
        if let Some(query) = self.take_completion_query() && !send(&query) {
            let more = self.cancel_lookup(child, echo);
            events.interrupt |= more.interrupt;
            events.application_interrupt |= more.application_interrupt;
            events.eof |= more.eof;
        }
        events
    }

    fn complete_path(&mut self, echo: &mut Vec<u8>) {
        if !self.path_completion || self.prompt_mode != 1 || self.history_ineligible
            || self.capture || self.staged_active || self.cursor > completion::MAX_PREFIX
            || std::str::from_utf8(&self.line[..self.cursor]).is_ok_and(|text| text.chars().any(char::is_control))
            || self.line.get(self.cursor).is_some_and(|byte| *byte != b' ')
        {
            echo.push(7);
            return;
        }
        let Some(id) = self.completion_id.checked_add(1) else { echo.push(7); return; };
        self.completion_id = id;
        self.completion = Some(PendingCompletion { id, cursor: self.cursor, list: self.path_repeat, sent: false, held: Vec::new() });
    }

    pub fn take_completion_query(&mut self) -> Option<completion::Query> {
        let pending = self.completion.as_mut().filter(|pending| !pending.sent)?;
        pending.sent = true;
        Some(completion::Query {
            id: pending.id,
            prefix: std::str::from_utf8(&self.line[..pending.cursor]).ok()?.into(),
        })
    }

    /// Return the ordered suffix to the same session's ordinary cooked input
    /// handler, including its interrupt, EOF, submission and next-query paths.
    #[must_use = "the held keys were typed after Tab and must be replayed"]
    pub fn complete_reply(&mut self, answer: completion::Answer, echo: &mut Vec<u8>) -> Vec<u8> {
        let Some(pending) = self.completion.as_ref().filter(|pending| {
            self.prompt && self.prompt_mode == 1 && pending.sent
                && pending.id == answer.id && pending.cursor == self.cursor
        }) else { return Vec::new(); };
        let list = pending.list;
        let held = self.completion.take().unwrap().held;
        self.path_repeat = false;
        match answer.matches {
            completion::Matches::None => echo.push(7),
            completion::Matches::Unique { start, word } => {
                self.replace_completion(start, &word, echo);
            }
            completion::Matches::Multiple {
                names,
                more,
                extension,
            } => {
                if let Some((start, word)) = extension {
                    self.replace_completion(start, &word, echo);
                }
                if list {
                    echo.extend_from_slice(b"\r\n");
                    for name in names {
                        Self::show_completion_name(&name, echo);
                        echo.extend_from_slice(b"\r\n");
                    }
                    if more {
                        echo.extend_from_slice(b"...\r\n");
                    }
                    self.redraw_prompt(echo);
                } else {
                    echo.push(7);
                }
                self.path_repeat = true;
            }
        }
        held
    }

    fn replace_completion(&mut self, start: u16, word: &str, echo: &mut Vec<u8>) {
        let start = usize::from(start);
        if start > self.cursor
            || self.line.get(start).is_some_and(|b| b & 0xc0 == 0x80)
            || self.line.len() - (self.cursor - start) + word.len() > MAX_LINE
        {
            echo.push(7);
            return;
        }
        let old = self.line.clone();
        let cursor = self.cursor;
        self.line.splice(start..cursor, word.bytes());
        self.cursor = start + word.len();
        self.redraw(&old, cursor, echo);
    }

    fn complete_command(&mut self, to_child: &mut Vec<u8>, echo: &mut Vec<u8>, listed_candidates: &mut bool,
                        events: &mut Events) -> bool {
        if !self.prompt || self.prompt_mode != 1 || self.history_ineligible
            || self.capture || self.staged_active || self.application_paste.is_some()
            || self.command_candidates.is_empty()
        {
            return false;
        }
        let before = &self.line[..self.cursor];
        let Some(start) = before.iter().position(|b| !b.is_ascii_whitespace()) else { return false; };
        if before[start..].contains(&b'/') {
            return false;
        }
        let token = &before[start..];
        if token.is_empty() || token.iter().any(|b| b.is_ascii_whitespace()) {
            return false;
        }
        let mut matches = self.command_candidates.iter()
            .filter(|name| name.as_bytes().starts_with(token))
            .peekable();
        let Some(candidate) = matches.next() else { return false; };
        if matches.peek().is_some() {
            if !*listed_candidates {
                let mut matches = std::iter::once(candidate).chain(matches);
                echo.extend_from_slice(b"\r\n");
                for name in matches.by_ref().take(COMPLETION_ROWS) {
                    Self::show_completion_name(name, echo);
                    echo.extend_from_slice(b"\r\n");
                }
                if matches.next().is_some() {
                    echo.extend_from_slice(b"...\r\n");
                }
                self.redraw_prompt(echo);
                *listed_candidates = true;
            }
            return true;
        }
        // The completed name replaces the typed prefix. It obeys the same
        // bound as typed bytes: a draft that the name would carry past the
        // limit is refused whole, never submitted longer than MAX_LINE.
        let completed = self.line.len() - (self.cursor - start) + candidate.len();
        if completed > MAX_LINE || self.staged.len() + completed >= paste::MAX_SOURCE {
            self.refuse_input(&format!("input line exceeds {MAX_LINE} bytes"), to_child, echo);
            events.interrupt = true;
            return true;
        }
        let old = self.line.clone();
        let old_cursor = self.cursor;
        self.line.splice(start..self.cursor, candidate.bytes());
        self.cursor = start + candidate.len();
        self.redraw(&old, old_cursor, echo);
        true
    }

    fn show_completion_name(name: &str, echo: &mut Vec<u8>) {
        // Only printable ASCII leaves this renderer. Unicode escapes display
        // directional and control characters without applying their effects.
        let start = echo.len();
        for escaped in name.chars().map(char::escape_default) {
            if echo.len() - start + escaped.len() > COMPLETION_NAME_COLUMNS {
                echo.extend_from_slice(b"...");
                break;
            }
            echo.extend(escaped.map(|ch| ch as u8));
        }
    }

    fn search_history_prefix(&mut self, echo: &mut Vec<u8>) -> bool {
        if !self.prompt || self.prompt_mode != 1 || !self.editing_enabled() || self.history_ineligible
            || self.capture || self.staged_active || self.application_paste.is_some()
        {
            return false;
        }
        let (prefix, before) = match &self.history_search {
            Some(search) => (&search.draft[..search.cursor], search.index),
            None => (&self.line[..self.cursor], self.history.len()),
        };
        let Some(index) = self.history[..before].iter().rposition(|line| line.starts_with(prefix)) else {
            return true;
        };
        let old = std::mem::replace(&mut self.line, self.history[index].clone());
        let old_cursor = self.cursor;
        self.cursor = self.line.len();
        self.redraw(&old, old_cursor, echo);
        match &mut self.history_search {
            Some(search) => search.index = index,
            None => self.history_search = Some(HistorySearch { draft: old, cursor: old_cursor, index }),
        }
        true
    }

    fn cancel_history_search(&mut self, echo: &mut Vec<u8>) -> bool {
        let Some(search) = self.history_search.take() else { return false; };
        let old = std::mem::replace(&mut self.line, search.draft);
        let old_cursor = std::mem::replace(&mut self.cursor, search.cursor);
        self.redraw(&old, old_cursor, echo);
        true
    }

    fn accept_history_search(&mut self) {
        if self.history_search.take().is_some() {
            self.history_at = None;
            self.draft.clear();
        }
    }

    fn delete(&mut self, echo: &mut Vec<u8>) -> bool {
        if self.cursor == self.line.len() { return false; }
        let old = self.line.clone();
        self.line.drain(self.cursor..self.next(self.cursor));
        self.redraw(&old, self.cursor, echo);
        true
    }

    fn erase_char(&mut self, echo: &mut Vec<u8>) -> bool {
        if self.cursor == 0 { return false; }
        let old = self.line.clone();
        let old_cursor = self.cursor;
        let start = self.previous(self.cursor);
        self.line.drain(start..self.cursor);
        self.cursor = start;
        self.redraw(&old, old_cursor, echo);
        true
    }

    fn key(&mut self, key: u8, param: u16, echo: &mut Vec<u8>) {
        match (key, param) {
            (b'D', 0 | 1) => self.move_to(self.previous(self.cursor), echo),
            (b'C', 0 | 1) => self.move_to(self.next(self.cursor), echo),
            (b'H', 0 | 1) | (b'~', 1 | 7) => self.move_to(0, echo),
            (b'F', 0 | 1) | (b'~', 4 | 8) => self.move_to(self.line.len(), echo),
            (b'~', 3) => { self.delete(echo); },
            (b'A' | b'B', 0 | 1) if self.prompt => {
                if self.history.is_empty() || (key == b'B' && self.history_at.is_none()) { return; }
                let at = match (key, self.history_at) {
                    (b'A', None) if !self.history.is_empty() => {
                        self.draft = self.line.clone();
                        Some(self.history.len() - 1)
                    }
                    (b'A', Some(at)) => Some(at.saturating_sub(1)),
                    (b'B', Some(at)) if at + 1 < self.history.len() => Some(at + 1),
                    _ => None,
                };
                let old = self.line.clone();
                let old_cursor = self.cursor;
                self.line = at.map_or_else(|| self.draft.clone(), |at| self.history[at].clone());
                self.history_at = at;
                self.cursor = self.line.len();
                self.redraw(&old, old_cursor, echo);
            }
            _ => {}
        }
    }

}

/// Output post-processing: every LF becomes CR LF. At most doubles `data`.
pub fn output(data: &[u8], out: &mut Vec<u8>) {
    for &b in data {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(ld: &mut LineDiscipline, data: &[u8]) -> (Vec<u8>, Vec<u8>, Events) {
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        let ev = ld.input(data, &mut child, &mut echo);
        (child, echo, ev)
    }

    #[test] fn keyboard_acquire_observes_draft_without_discarding_it() {
        let mut ld = LineDiscipline::new();
        feed(&mut ld, b"draft"); assert!(ld.keyboard_pending());
        assert_eq!(feed(&mut ld, b" tail\r").0, b"draft tail\n");
        ld.pending_source_bytes(1); assert!(ld.keyboard_pending());
        ld.pending_source_bytes(0); assert!(!ld.keyboard_pending());
    }
    #[test] fn keyboard_acquire_observes_partial_markers_utf8_and_paste() {
        let mut ld = LineDiscipline::plain_lines();
        feed(&mut ld, b"\x1b["); assert!(ld.keyboard_pending());
        feed(&mut ld, b"200~"); assert!(ld.keyboard_pending());
        assert_eq!(feed(&mut ld, b"body\x1b[201~\r").0, b"body\n");
        let mut ld = LineDiscipline::new();
        feed(&mut ld, b"\xc3"); assert!(ld.keyboard_pending());
        assert_eq!(feed(&mut ld, b"\xa9\r").0, b"\xc3\xa9\n");
        feed(&mut ld, b"\x03"); assert!(ld.keyboard_pending());
    }
    #[test] fn keys_are_immediate_unechoed_raw_bytes_in_bounded_events() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new(); let mut keys = Vec::new();
        let data = [b" a\r\n\x1b[A".as_slice(), &[b'x'; 80]].concat();
        let ev = ld.key_input(&data, &mut echo, |chunk| { assert!(!chunk.is_empty() && chunk.len() <= 32); keys.extend_from_slice(chunk); true });
        assert_eq!(keys, data); assert!(echo.is_empty()); assert_eq!(ev, KeyEvents::default());
    }
    #[test] fn key_interrupt_is_out_of_band_and_tail_cannot_become_next_prompt_input() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new(); let mut keys = Vec::new();
        let ev = ld.key_input(b"q\x03echo stale\r", &mut echo, |chunk| { keys.extend_from_slice(chunk); true });
        assert!(ev.interrupt); assert!(!keys.contains(&3)); assert!(!keys.windows(4).any(|w| w == b"echo"));
        assert!(ld.input_cancelled()); assert!(feed(&mut ld, b"more stale\r").0.is_empty());
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }
    #[test] fn fragmented_key_paste_cancel_keeps_existing_quarantine_until_real_end() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new(); let mut keys = Vec::new();
        for chunk in [b"\x1b[20".as_slice(), b"0~body", b"\x03stale\r"] {
            ld.key_input(chunk, &mut echo, |chunk| { keys.extend_from_slice(chunk); true });
        }
        assert_eq!(keys, b"body"); assert!(ld.input_refused());
        ld.set_prompt_mode(0);
        assert!(feed(&mut ld, b"more stale\r\x1b[20").0.is_empty());
        feed(&mut ld, b"1~still stale\r");
        assert!(!ld.input_refused()); ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }
    #[test] fn key_backpressure_reports_overflow_and_quarantines_unforwarded_tail() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new();
        let ev = ld.key_input(&[b'x'; 100], &mut echo, |_| false);
        assert!(ev.overflow); assert!(ld.input_cancelled());
        assert!(feed(&mut ld, b"stale\r").0.is_empty());
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }
    #[test] fn retiring_keys_mid_paste_quarantines_through_fragmented_end() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new();
        ld.key_input(b"\x1b[200~body\x1b[20", &mut echo, |_| true);
        ld.keyboard_restored(&mut echo); assert!(ld.input_refused());
        ld.set_prompt_mode(0);
        assert!(feed(&mut ld, b"1~echo stale\r").0.is_empty());
        assert!(!ld.input_refused()); ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }
    #[test] fn retiring_keys_with_partial_begin_never_cooks_its_paste_tail() {
        let mut ld = LineDiscipline::new(); let mut echo = Vec::new();
        ld.key_input(b"\x1b[20", &mut echo, |_| true);
        ld.keyboard_restored(&mut echo); ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        // Existing prompt cancellation may send its one newline wake, never
        // the discarded paste body or a source record.
        assert_eq!(feed(&mut ld, b"0~echo stale\r\x1b[201~").0, b"\n");
        ld.set_prompt_mode(0); ld.finish_recovery(&mut Vec::new(), &mut echo);
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }
    #[test] fn submitted_paste_crlf_normalization_does_not_block_keyboard_acquisition() {
        let mut ld = LineDiscipline::new(); ld.set_prompt_mode(1);
        let (source, _, _) = feed(&mut ld, b"\x1b[200~more FILE\x1b[201~\r");
        assert!(!source.is_empty()); // The owner has consumed this source.
        ld.pending_source_bytes(0); ld.set_prompt_mode(0);
        assert!(!ld.keyboard_pending());
    }
    #[test] fn submitted_paste_crlf_swallow_survives_acquire_and_only_skips_paired_lf() {
        for chunks in [vec![b"\nq".as_slice()], vec![b"\n".as_slice(), b"q"], vec![b"q".as_slice()]] {
            let mut ld = LineDiscipline::new(); ld.set_prompt_mode(1);
            feed(&mut ld, b"\x1b[200~more FILE\x1b[201~\r"); ld.set_prompt_mode(0);
            let mut keys = Vec::new(); let mut echo = Vec::new();
            for chunk in chunks { ld.key_input(chunk, &mut echo, |part| { keys.extend_from_slice(part); true }); }
            assert_eq!(keys, b"q"); assert!(echo.is_empty());
            ld.key_input(b"\n", &mut echo, |part| { keys.extend_from_slice(part); true });
            assert_eq!(keys, b"q\n"); // Only the first physical LF is paired.
        }
        let mut ordinary = LineDiscipline::new(); feed(&mut ordinary, b"more FILE\r");
        assert!(!ordinary.keyboard_pending());
        let mut keys = Vec::new(); ordinary.key_input(b"q", &mut Vec::new(), |part| { keys.extend_from_slice(part); true });
        assert_eq!(keys, b"q");
    }

    #[test]
    fn line_editing_and_echo() {
        let mut ld = LineDiscipline::new();
        let (child, echo, ev) = feed(&mut ld, b"lx\x7fs /\r");
        assert_eq!(child, b"ls /\n");
        assert_eq!(echo, b"lx\x08 \x08s /\r\n");
        assert_eq!(ev, Events::default());
        let (child, echo, _) = feed(&mut ld, b"ab\x08c\n");
        assert_eq!((child.as_slice(), echo.as_slice()), (&b"ac\n"[..], &b"ab\x08 \x08c\r\n"[..]));
    }

    #[test]
    fn partial_lines_stay_until_the_end_of_line() {
        let mut ld = LineDiscipline::new();
        let (child, _, _) = feed(&mut ld, b"pw");
        assert!(child.is_empty());
        let (child, _, _) = feed(&mut ld, b"d\r");
        assert_eq!(child, b"pwd\n");
    }

    #[test]
    fn erase_line_utf8_and_control_characters() {
        let mut ld = LineDiscipline::new();
        let (child, echo, _) = feed(&mut ld, "é\x01x\x15ok\r".as_bytes());
        assert_eq!(child, b"ok\n");
        // é: one column; ^A two; x one.
        assert_eq!(echo, ["é^Ax".as_bytes(), b"\x08 \x08\x08\x08  \x08\x08\x08 \x08", b"ok\r\n"].concat());
        let (_, echo, _) = feed(&mut ld, b"\x7f\x15");
        assert!(echo.is_empty(), "nothing to erase");
    }

    #[test]
    fn end_of_input() {
        let mut ld = LineDiscipline::new();
        let (child, _, ev) = feed(&mut ld, b"abc\x04");
        assert_eq!((child.as_slice(), ev.eof), (&b"abc"[..], false));
        let (child, echo, ev) = feed(&mut ld, b"\x04more\r");
        assert!(ev.eof && ld.at_eof() && child.is_empty() && echo.is_empty());
        let (_, echo, ev) = feed(&mut ld, b"\x03");
        assert!(ev.interrupt && !ev.eof);
        assert_eq!(echo, b"^C\r\n");
    }

    #[test]
    fn interrupt_discards_the_line() {
        let mut ld = LineDiscipline::new();
        let (child, echo, ev) = feed(&mut ld, b"sleep\x03ok\r");
        assert!(ev.interrupt);
        assert!(child.is_empty(), "same-batch tail is cancelled until pause and rearm");
        assert_eq!(echo, b"sleep^C\r\n");
    }

    #[test]
    fn cursor_insertion_delete_home_end_and_word_erase() {
        let mut ld = LineDiscipline::new();
        let (child, _, _) = feed(&mut ld, b"ac\x1b[Db\x1b[H!\x1b[F?\x1b[D\x1b[3~\r");
        assert_eq!(child, b"!abc\n");
        let (child, _, _) = feed(&mut ld, b"keep two words\x17\x17ok\r");
        assert_eq!(child, b"keep ok\n");
        feed(&mut ld, b"ab\x1b[");
        let (child, _, _) = feed(&mut ld, b"Dx\r");
        assert_eq!(child, b"axb\n");
    }

    #[test]
    fn prompt_cursor_controls_move_without_inserting_bytes() {
        for mode in [1, 2] {
            let mut ld = LineDiscipline::new();
            ld.set_prompt_mode(mode);
            feed(&mut ld, b"a");
            feed(&mut ld, b"\xc3");
            feed(&mut ld, b"\xa9z");
            for (key, cursor, display) in [
                (b'\x01', 0, b"\x08\x08\x08".as_slice()),
                (b'\x02', 0, b""),
                (b'\x06', 1, b"a"),
                (b'\x06', 3, "é".as_bytes()),
                (b'\x02', 1, b"\x08"),
                (b'\x05', 4, "éz".as_bytes()),
                (b'\x06', 4, b""),
            ] {
                let (child, echo, events) = feed(&mut ld, &[key]);
                assert!(child.is_empty());
                assert_eq!(echo, display);
                assert_eq!(ld.cursor, cursor);
                assert_eq!(ld.line, "aéz".as_bytes());
                assert_eq!(events, Events::default());
            }
            assert_eq!(feed(&mut ld, b"\x02!\x1b[\x01?\r").0, "?aé!z\n".as_bytes());
        }
    }

    #[test]
    fn prompt_erase_to_end_keeps_prefix_and_cursor() {
        for mode in [1, 2] {
            let mut ld = LineDiscipline::new();
            ld.set_prompt_mode(mode);
            feed(&mut ld, "aéz!\u{1b}[H\x06".as_bytes());
            let (child, echo, events) = feed(&mut ld, b"\x0b");
            assert!(child.is_empty());
            assert_eq!(echo, b"   \x08\x08\x08");
            assert_eq!(events, Events::default());
            assert_eq!(ld.line, b"a");
            assert_eq!(ld.cursor, 1);
            assert!(feed(&mut ld, b"\x0b").1.is_empty());
            assert_eq!(feed(&mut ld, b"b\r").0, b"ab\n");
        }
    }

    #[test]
    fn prompt_cursor_controls_keep_the_pending_search_draft() {
        let mut ld = LineDiscipline::new();
        ld.set_prompt(true);
        feed(&mut ld, b"echo alpha\r");
        ld.set_prompt(true);
        feed(&mut ld, "echo aø\u{1b}[D".as_bytes());
        feed(&mut ld, b"\x12");
        assert_eq!(ld.line, b"echo alpha");
        assert!(feed(&mut ld, b"\x01\x06\x02\x05\x07").0.is_empty());
        assert_eq!(ld.line, "echo aø".as_bytes());
        assert_eq!(ld.cursor, b"echo a".len());
        assert_eq!(feed(&mut ld, b"?\r").0, "echo a?ø\n".as_bytes());
    }

    #[test]
    fn prompt_cursor_controls_keep_input_boundaries() {
        let controls = b"\x01\x05\x02\x06\x0b";
        let mut ld = LineDiscipline::new();
        let (child, echo, events) = feed(&mut ld, b"\x01\x05\x02\x06\x0b\r");
        assert_eq!(child, b"\x01\x05\x02\x06\x0b\n");
        assert_eq!(echo, b"^A^E^B^F^K\r\n");
        assert_eq!(events, Events::default());

        ld.set_prompt(true);
        assert_eq!(feed(&mut ld, b"ok\r\x01\x05\x02\x06\x0b\r").0,
                   b"ok\n\x01\x05\x02\x06\x0b\n");
        ld.set_prompt(true);
        ld.set_prompt_mode(3);
        assert_eq!(feed(&mut ld, b"\x01\x05\x02\x06\x0b\r").0, b"\x01\x05\x02\x06\x0b\n");
        assert_eq!(ld.history, [b"ok".to_vec()]);

        let mut plain = LineDiscipline::plain_lines();
        plain.set_prompt(true);
        assert_eq!(feed(&mut plain, b"\x01\x05\x02\x06\x0b\r").0, b"\x01\x05\x02\x06\x0b\n");

        let mut keys = Vec::new();
        let mut echo = Vec::new();
        ld.key_input(controls, &mut echo, |bytes| {
            keys.extend_from_slice(bytes);
            true
        });
        assert_eq!(keys, controls);
        assert!(echo.is_empty());

        ld.set_prompt_mode(0);
        feed(&mut ld, paste::BEGIN);
        ld.set_prompt(true);
        let input = [controls.as_slice(), paste::END, b"\r"].concat();
        assert_eq!(feed(&mut ld, &input).0, b"\x01\x05\x02\x06\x0b\n");

        ld.set_prompt(true);
        let source = [paste::BEGIN, controls.as_slice(), paste::END].concat();
        assert!(feed(&mut ld, &source).0.is_empty());
        let expected = b"\x01\x05\x02\x06\x0b\x0b\n";
        assert_eq!(feed(&mut ld, b"\x0b\r").0, [paste::record::header(expected.len()), expected.to_vec()].concat());

        ld.set_prompt(true);
        let (child, _, events) = feed(&mut ld, b"cancel\x01\x03\x05\x02\x06late\r");
        assert!(events.interrupt);
        assert_eq!(child, b"\n");
        ld.set_prompt_mode(0);
        ld.set_prompt(true);
        assert_eq!(feed(&mut ld, b"fresh\r").0, b"fresh\n");
    }

    #[test]
    fn history_only_at_prompt_and_never_next_application_input() {
        let mut ld = LineDiscipline::new();
        feed(&mut ld, b"login-secret\r");
        ld.set_prompt(true);
        let (child, _, _) = feed(&mut ld, b"echo public\rprivate input\r");
        assert_eq!(child, b"echo public\nprivate input\n");
        assert_eq!(ld.history, [b"echo public".to_vec()]);
        ld.set_prompt(true);
        let (child, _, _) = feed(&mut ld, b"\x1b[A\r");
        assert_eq!(child, b"echo public\n");
        feed(&mut ld, b"unfinished secret");
        ld.set_prompt(true);
        let (child, _, _) = feed(&mut ld, b"draft\x1b[A\x1b[B\r");
        // Proposed narrowing: the accepted base purged this prefix.
        // It now stays executable, but recall/rearm must not retain it.
        assert_eq!(child, b"unfinished secretdraft\n");
        assert!(!ld.history.iter().any(|v| v.starts_with(b"unfinished")));
        let mut other = LineDiscipline::new();
        other.set_prompt(true);
        assert_eq!(feed(&mut other, b"draft\x1b[A\x1b[B\r").0, b"draft\n");
        ld.set_prompt(true);
        assert_eq!(feed(&mut ld, b"keep\x1b[B\r").0, b"keep\n");
        ld.set_prompt(true);
        assert_eq!(feed(&mut ld, b"ec\x1b[[Aho\r").0, b"echo\n");
    }

    #[test]
    fn history_prefix_search_recalls_older_matches_without_submitting() {
        let mut ld = LineDiscipline::new();
        for command in [b"echo old\r".as_slice(), b"pwd\r", b"echo newest\r"] {
            ld.set_prompt(true);
            feed(&mut ld, command);
        }
        ld.set_prompt(true);
        feed(&mut ld, b"echo ");
        let (child, echo, _) = feed(&mut ld, b"\x12");
        assert!(child.is_empty());
        assert_eq!(echo, b"newest");
        assert_eq!(ld.line, b"echo newest");
        assert!(feed(&mut ld, b"\x12").0.is_empty());
        assert_eq!(ld.line, b"echo old");
        assert!(feed(&mut ld, b"\x12").1.is_empty());
        assert_eq!(feed(&mut ld, b" edited\r").0, b"echo old edited\n");
    }

    #[test]
    fn history_prefix_search_cancel_restores_draft_and_cursor() {
        let mut ld = LineDiscipline::new();
        ld.set_prompt(true);
        feed(&mut ld, b"echo alpha\r");
        ld.set_prompt(true);
        feed(&mut ld, b"echo aZZ\x1b[D\x1b[D");
        assert!(feed(&mut ld, b"\x12").0.is_empty());
        assert_eq!(ld.line, b"echo alpha");
        let (child, echo, _) = feed(&mut ld, b"\x07");
        assert!(child.is_empty());
        assert_eq!(echo, b"\x08\x08\x08\x08ZZ  \x08\x08\x08\x08");
        assert_eq!(feed(&mut ld, b"X\r").0, b"echo aXZZ\n");
    }

    #[test]
    fn history_prefix_search_does_not_recall_login_or_application_input() {
        let mut ld = LineDiscipline::new();
        feed(&mut ld, b"hidden login\r");
        ld.set_prompt(true);
        feed(&mut ld, b"echo public\rhidden app\r");
        ld.set_prompt(true);
        feed(&mut ld, b"hidden");
        let (child, echo, _) = feed(&mut ld, b"\x12");
        assert!(child.is_empty() && echo.is_empty());
        assert_eq!(feed(&mut ld, b"\r").0, b"hidden\n");
        ld.set_prompt_mode(0);
        assert_eq!(feed(&mut ld, b"\x12\x07\r").0, b"\x12\x07\n");
        ld.set_prompt_mode(2);
        assert_eq!(feed(&mut ld, b"\x12\x07\r").0, b"\x12\x07\n");
    }

    #[test]
    fn bounded_history_and_interrupt_do_not_capture_input() {
        let mut ld = LineDiscipline::new();
        for n in 0..40 {
            ld.set_prompt(true);
            feed(&mut ld, format!("echo {n}\r").as_bytes());
        }
        assert_eq!(ld.history.len(), HISTORY_LINES);
        assert_eq!(ld.history[0], b"echo 8");
        ld.set_prompt(true);
        feed(&mut ld, b"cancelled\x03\r");
        assert!(!ld.history.iter().any(|v| v == b"cancelled"));
    }

    #[test]
    fn long_history_keeps_the_existing_text_budget() {
        let mut ld = LineDiscipline::new();
        for n in 0..3 {
            let mut line = format!("{n:08}").into_bytes();
            line.resize(MAX_LINE, b'x'); line.push(b'\r');
            ld.set_prompt_mode(1); feed(&mut ld, &line);
        }
        assert!(ld.history.iter().map(Vec::len).sum::<usize>() <= HISTORY_BYTES);
        assert_eq!(ld.history.len(), HISTORY_BYTES / MAX_LINE);
        assert!(ld.history.last().unwrap().starts_with(b"00000002"));
    }

    #[test]
    fn overlong_lines_refuse_the_terminal_even_after_rearm() {
        let mut ld = LineDiscipline::new();
        let (child, echo, event) = feed(&mut ld, &[b'a'; MAX_LINE + 10]);
        assert!(child.is_empty() && event.interrupt);
        assert!(String::from_utf8_lossy(&echo).contains(&format!("input line exceeds {MAX_LINE} bytes")));
        assert!(feed(&mut ld, b"\rnext command\r").0.is_empty());
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        assert!(feed(&mut ld, b"late suffix\r").0.is_empty());
        let mut fresh = LineDiscipline::new(); fresh.set_prompt_mode(1);
        assert_eq!(feed(&mut fresh, b"fresh\r").0, b"fresh\n");
    }

    #[test]
    fn malformed_paste_cannot_resume_as_a_suffix_after_prompt_rearm() {
        let mut ld = LineDiscipline::new();
        ld.set_prompt_mode(1);
        let (_, _, event) = feed(&mut ld, &[b'x'; MAX_LINE + 1]);
        assert!(event.interrupt);
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        let (child, _, _) = feed(&mut ld, b"echo changed-meaning > /victim\r");
        assert!(child.is_empty(), "refusal resumed before the malformed paste had ended");
    }

    #[test]
    fn invalid_utf8_refuses_whole_input_at_definitive_boundaries() {
        for suffix in [b"\n".as_slice(), b"a", b"\xc3", b"\x04"] {
            let mut ld = LineDiscipline::new();
            feed(&mut ld, b"echo prefix\xc3");
            let (child, echo, event) = feed(&mut ld, suffix);
            assert!(child.is_empty() && event.interrupt, "suffix={suffix:?}");
            assert!(String::from_utf8_lossy(&echo).contains("invalid UTF-8"));
            assert!(feed(&mut ld, b"remaining bytes\r").0.is_empty());
        }
        let mut ld = LineDiscipline::new();
        feed(&mut ld, b"echo prefix\xc3");
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        assert!(ld.finish_input(&mut child, &mut echo).interrupt);
        assert!(child.is_empty());
        assert!(String::from_utf8_lossy(&echo).contains("incomplete UTF-8 at end of input"));
    }

    #[test]
    fn exact_fit_utf8_is_accepted_but_a_whole_codepoint_overflow_is_refused() {
        let mut ld = LineDiscipline::new();
        let valid = format!("{}é\r", "a".repeat(MAX_LINE - 2));
        assert_eq!(feed(&mut ld, valid.as_bytes()).0.len(), MAX_LINE + 1);
        let mut ld = LineDiscipline::new();
        let invalid = format!("{}é\r", "a".repeat(MAX_LINE - 1));
        let (child, echo, event) = feed(&mut ld, invalid.as_bytes());
        assert!(child.is_empty() && event.interrupt);
        assert!(String::from_utf8_lossy(&echo).contains("exceeds"));
    }

    #[test]
    fn output_translation() {
        let mut out = Vec::new();
        output(b"a\nb\r\n\n", &mut out);
        assert_eq!(out, b"a\r\nb\r\r\n\r\n");
    }
}

/// Reported terminal metadata, independent of the input discipline.
#[path = "../../../runtime/src/terminal_wire.rs"]
pub mod terminal_wire;
#[derive(Clone, Debug)]
pub struct Terminal {
    pub size: terminal_wire::Size,
    pub term: Option<String>,
}
impl Terminal {
    pub fn ssh(term: &str, columns: u32, rows: u32) -> Self {
        Self { size: terminal_wire::Size { columns, rows, source: terminal_wire::SSH }.bounded(), term: if !term.is_empty() && term.len() <= 64 && term.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.+-".contains(&c)) { Some(term.into()) } else { None } }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn local_fixed() -> Self { Self { size: terminal_wire::Size::local_fixed(), term: Some("dumb".into()) } }
}

#[cfg(test)]
mod terminal_tests {
    use super::*;
    #[test]
    fn actual_metadata_is_not_replaced_with_defaults() {
        let t = Terminal::ssh("xterm-256color", 173, 51);
        assert_eq!(t.term.as_deref(), Some("xterm-256color"));
        assert_eq!((t.size.columns, t.size.rows, t.size.source), (173, 51, terminal_wire::SSH));
        let unknown = Terminal::ssh("bad TERM\x1b", 0, 0);
        assert_eq!(unknown.term, None);
        assert_eq!((unknown.size.columns, unknown.size.rows), (0,0));
    }
    #[test]
    fn redraw_keeps_visible_text_and_cursor_consistent() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.input(b"abdef\x1b[D\x1b[D\x1b[Dc\x1b[F\x7f\x1b[H\x1b[3~", &mut child, &mut echo);
        // A separate minimal screen consumer executes the emitted backspaces
        // and overwrite, rather than mirroring the editing implementation.
        let (mut screen, mut cursor) = (Vec::new(), 0usize);
        for byte in echo {
            if byte == 8 { cursor = cursor.saturating_sub(1); }
            else {
                if cursor == screen.len() { screen.push(byte); } else { screen[cursor] = byte; }
                cursor += 1;
            }
        }
        assert_eq!(screen, b"bcde  ");
        assert_eq!(cursor, 0);
        assert_eq!(ld.line, b"bcde");
    }
    #[test]
    fn utf8_character_at_middle_is_not_torn_by_redraw() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.input("ac\x1b[Dé\r".as_bytes(), &mut child, &mut echo);
        assert_eq!(child, "aéc\n".as_bytes());
        assert!(std::str::from_utf8(&echo).is_ok());
    }

    #[test]
    fn end_insert_preserves_split_utf8_and_the_following_cursor_edit() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.input(b"a\xc3", &mut child, &mut echo);
        assert_eq!(echo, b"a");
        ld.input(b"\xa9b\x1b[D[\x1b[F]\r", &mut child, &mut echo);
        assert_eq!(child, "aé[b]\n".as_bytes());
        assert!(echo.starts_with("aéb".as_bytes()));
        assert!(std::str::from_utf8(&echo).is_ok());
    }
}

#[cfg(test)]
mod prompt_interrupt_tests {
    use super::*;
    #[test]
    fn prompt_interrupt_wakes_read_but_program_interrupt_does_not_inject_input() {
        let mut terminal = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        terminal.set_prompt(true);
        let event = terminal.input(b"cancelled\x03", &mut child, &mut echo);
        assert!(event.interrupt);
        assert_eq!(child, b"\n");
        assert!(terminal.history.is_empty());
        child.clear();
        terminal.set_prompt(false);
        let event = terminal.input(b"private stdin\x03", &mut child, &mut echo);
        assert!(event.interrupt);
        assert!(child.is_empty());
    }
}

#[cfg(test)]
mod prompt_restore_tests {
    use super::*;
    #[test]
    fn restore_actual_primary_or_continuation_prompt_and_cursor_only() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.input(b"private application input", &mut child, &mut echo);
        echo.clear();
        ld.redraw_prompt(&mut echo);
        assert!(echo.is_empty());
        ld.set_prompt_mode(2);
        ld.input(b"abc\x1b[D", &mut child, &mut echo);
        echo.clear();
        ld.redraw_prompt(&mut echo);
        assert_eq!(echo, b"> private application inputabc\x08");
        ld.set_prompt_mode(0);
        echo.clear();
        ld.redraw_prompt(&mut echo);
        assert!(echo.is_empty());
        ld.set_prompt_mode(1);
        ld.redraw_prompt(&mut echo);
        assert_eq!(echo, b"absd$ private application inputabc\x08");
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;

    fn feed(terminal: &mut LineDiscipline, keys: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        assert_eq!(terminal.input(keys, &mut child, &mut echo), Events::default());
        (child, echo)
    }

    #[test]
    fn fast_command_tab_holds_typeahead_through_submission() {
        let mut terminal = LineDiscipline::new();
        terminal.enable_path_completion();
        terminal.set_prompt_mode(1);
        let (child, mut echo) = feed(&mut terminal, b"ifc\t --help\r");
        assert!(child.is_empty(), "premature submission {child:?}");
        let query = terminal.take_completion_query().unwrap();
        assert_eq!(query.prefix, "ifc");
        let held = terminal.complete_reply(completion::Answer {
            id: query.id, matches: completion::Matches::Unique { start: 0, word: "ifconfig".into() },
        }, &mut echo);
        let mut child = Vec::new();
        assert_eq!(terminal.input(&held, &mut child, &mut echo), Events::default());
        assert_eq!(child, b"ifconfig --help\n");
        assert_eq!(echo, b"ifconfig --help\r\n");
    }

    #[test]
    fn r2_literal_next_and_continuation_tab() {
        let mut terminal = LineDiscipline::new();
        terminal.enable_path_completion();
        terminal.set_prompt_mode(1);
        feed(&mut terminal, b"echo 'a\x16");
        assert_eq!(feed(&mut terminal, b"\tb'\r").0, b"echo 'a\tb'\n");
        terminal.set_prompt_mode(2);
        assert_eq!(feed(&mut terminal, b"\tpayload\r").0, b"\tpayload\n");

        terminal.set_prompt_mode(1);
        feed(&mut terminal, b"cat sub/hel\t");
        let query = terminal.take_completion_query().unwrap();
        feed(&mut terminal, b"\x16");
        let mut echo = Vec::new();
        let held = terminal.complete_reply(
            completion::Answer {
                id: query.id,
                matches: completion::Matches::Unique {
                    start: 4,
                    word: "sub/hello".into(),
                },
            },
            &mut echo,
        );
        assert_eq!(echo, b"lo");
        feed(&mut terminal, &held);
        assert_eq!(feed(&mut terminal, b"\t\r").0, b"cat sub/hello\t\n");
    }

    #[test]
    fn pathname_tab_never_enters_the_draft() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        let (child, echo) = feed(&mut terminal, b"cat sub/hel\t");
        assert!(child.is_empty());
        assert!(!echo.windows(2).any(|bytes| bytes == b"^I"));
        assert_eq!(feed(&mut terminal, b"\r").0, b"cat sub/hel\n");
    }

    #[test]
    fn pathname_reply_edits_only_its_pending_draft() {
        use completion::{Answer, Matches};
        for later in [b"".as_slice(), b"x\x7f", b"\x02", b"\r", b"\x03"] {
            let mut terminal = LineDiscipline::new();
            terminal.set_prompt_mode(1);
            terminal.enable_path_completion();
            feed(&mut terminal, b"cat sub/hel\t");
            let query = terminal.take_completion_query().unwrap();
            let mut child = Vec::new();
            let mut echo = Vec::new();
            terminal.input(later, &mut child, &mut echo);
            echo.clear();
            let answer = |id| Answer {
                id, matches: Matches::Unique { start: 4, word: "'sub/hello world'".into() },
            };
            assert!(terminal.complete_reply(answer(query.id + 1), &mut echo).is_empty());
            assert!(echo.is_empty());
            let held = terminal.complete_reply(answer(query.id), &mut echo);
            if later == b"\x03" {
                assert!(held.is_empty() && echo.is_empty() && terminal.input_cancelled());
            } else {
                assert_eq!(held, later);
                terminal.input(&held, &mut child, &mut echo);
                if later != b"\r" { terminal.input(b"\r", &mut child, &mut echo); }
                assert_eq!(child, b"cat 'sub/hello world'\n");
            }
        }
    }

    #[test]
    fn held_keys_cannot_cross_modes_or_disappear_on_eof() {
        for eof in [true, false] {
            let mut t = LineDiscipline::new();
            t.set_prompt_mode(1);
            t.enable_path_completion();
            feed(&mut t, b"cat f\t");
            let query = t.take_completion_query().unwrap();
            let (mut child, mut echo) = feed(&mut t, b"oo\r");
            assert!(child.is_empty() && echo.is_empty());
            if eof {
                t.finish_input(&mut child, &mut echo);
                assert_eq!(child, b"cat foo\n");
                assert_eq!(echo, b"\x07oo\r\n");
            } else {
                t.set_prompt_mode(0);
                t.cancellation_notice(&mut echo);
                assert!(echo.starts_with(b"terminal: discarded 3 bytes"));
            }
            echo.clear();
            let held = t.complete_reply(completion::Answer {
                id: query.id, matches: completion::Matches::Unique { start: 4, word: "late".into() },
            }, &mut echo);
            assert!(held.is_empty() && echo.is_empty());
        }
    }

    #[test]
    fn continuation_prompt_retires_primary_pathname_lookup() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.enable_path_completion();
        feed(&mut terminal, b"cat f\t");
        let query = terminal.take_completion_query().unwrap();
        assert_eq!(feed(&mut terminal, b"oo\r"), (Vec::new(), Vec::new()));

        terminal.set_prompt_mode(2);
        let mut echo = Vec::new();
        terminal.cancellation_notice(&mut echo);
        assert!(
            echo.starts_with(b"terminal: discarded 3 bytes "),
            "{echo:?}"
        );
        echo.clear();

        let held = terminal.complete_reply(
            completion::Answer {
                id: query.id,
                matches: completion::Matches::Unique {
                    start: 4,
                    word: "late".into(),
                },
            },
            &mut echo,
        );
        assert!(held.is_empty() && echo.is_empty());
        assert_eq!(feed(&mut terminal, b"resh\r").0, b"cat fresh\n");
    }

    #[test]
    fn completion_send_failure_rings_and_drains_the_suffix() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.enable_path_completion();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        terminal.input_with_completion(b"abc\t def\t\r", &mut child, &mut echo, |_| false);
        assert_eq!(echo, b"abc\x07 def\x07\r\n");
        assert_eq!(child, b"abc def\n");
        assert!(terminal.take_completion_query().is_none());
    }

    #[test]
    fn pathname_lookup_waits_until_a_partially_delivered_line_ends() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.enable_path_completion();
        assert_eq!(feed(&mut terminal, b"echo partial\x04").0, b"echo partial");
        let (child, echo) = feed(&mut terminal, b" cat sub/hel\t");
        assert!(child.is_empty());
        assert!(echo.ends_with(b"\x07"));
        assert!(terminal.take_completion_query().is_none());
        assert_eq!(feed(&mut terminal, b"\r").0, b" cat sub/hel\n");
        terminal.set_prompt_mode(1);
        feed(&mut terminal, b"cat sub/hel\t");
        assert!(terminal.take_completion_query().is_some());
    }

    #[test]
    fn pathname_matches_list_on_second_tab_even_before_answer() {
        use completion::{Answer, Matches};
        for second_before_reply in [true, false] {
            let mut terminal = LineDiscipline::new();
            terminal.set_prompt_mode(1);
            terminal.enable_path_completion();
            feed(&mut terminal, b"cat sub/h\t");
            let query = terminal.take_completion_query().unwrap();
            let answer = |id| Answer { id, matches: Matches::Multiple {
                names: vec!["hello".into(), "here/".into()], more: false, extension: Some((4, "sub/he".into())),
            }};
            let mut echo = Vec::new();
            if second_before_reply {
                feed(&mut terminal, b"\t");
                assert!(terminal.take_completion_query().is_none());
                assert!(terminal.complete_reply(answer(query.id), &mut echo).is_empty());
            } else {
                assert!(terminal.complete_reply(answer(query.id), &mut echo).is_empty());
                assert_eq!(echo, b"e\x07");
                echo.clear();
                feed(&mut terminal, b"\t");
                let second = terminal.take_completion_query().unwrap();
                assert!(second.id > query.id);
                let held = terminal.complete_reply(
                    completion::Answer {
                        id: second.id,
                        matches: Matches::Multiple {
                            names: vec!["hello".into(), "here/".into()],
                            more: false,
                            extension: None,
                        },
                    },
                    &mut echo,
                );
                assert!(held.is_empty());
            }
            let expected: &[u8] = if second_before_reply {
                b"e\r\nhello\r\nhere/\r\nabsd$ cat sub/he"
            } else {
                b"\r\nhello\r\nhere/\r\nabsd$ cat sub/he"
            };
            assert_eq!(echo, expected);
            assert_eq!(feed(&mut terminal, b"\r").0, b"cat sub/he\n");
            assert!(terminal.take_completion_query().is_none());
        }
    }

    #[test]
    fn ambiguous_tab_lists_candidates_and_restores_draft_at_the_edit_cursor() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.set_command_candidates(&["diff".into(), "dirname".into(), "ifconfig".into()]);
        feed(&mut terminal, b"  di X\xc3\xa9\x1b[D\x1b[D\x1b[D");

        let (child, echo) = feed(&mut terminal, b"\t");
        assert!(child.is_empty());
        assert_eq!(echo, b"\r\ndiff\r\ndirname\r\nabsd$   di X\xc3\xa9\x08\x08\x08");
        assert_eq!(feed(&mut terminal, b"f\r").0, b"  dif X\xc3\xa9\n");
    }

    #[test]
    fn ambiguous_tab_list_is_bounded_and_names_are_displayed_as_safe_text() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        let mut names = vec!["d\u{202e}\u{9b}\u{7f}\x1b".into(), format!("d{}", "x".repeat(100))];
        names.extend((0..20).map(|number| format!("d{number:02}")));
        terminal.set_command_candidates(&names);
        feed(&mut terminal, b"d");

        let (child, echo) = feed(&mut terminal, &[b'\t'; 32]);
        assert!(child.is_empty());
        let screen = std::str::from_utf8(&echo).unwrap();
        let rows: Vec<_> = screen.split("\r\n").collect();
        assert_eq!(rows.len(), 19);
        assert_eq!(rows[0], "");
        assert_eq!(rows[1], r"d\u{202e}\u{9b}\u{7f}\u{1b}");
        assert_eq!(rows[2], format!("d{}...", "x".repeat(63)));
        assert_eq!(rows[16], "d13");
        assert_eq!(rows[17], "...");
        assert_eq!(rows[18], "absd$ d");
        assert_eq!(feed(&mut terminal, b"\r").0, b"d\n");
    }

    #[test]
    fn command_completion_and_application_tab_preserve_editing_and_submission() {
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.set_command_candidates(&["diff".into(), "dirname".into(), "ifconfig".into()]);
        assert_eq!(feed(&mut terminal, b"ifcX\x1b[D\t"), (Vec::new(), b"ifcX\x08onfigX\x08".to_vec()));
        assert_eq!(feed(&mut terminal, b" --help\r").0, b"ifconfig --helpX\n");
        // Ctrl-U from inside the completed draft erases the whole line: the
        // cursor crosses the suffix first (the SSH matrix types this).
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.set_command_candidates(&["ifconfig".into()]);
        feed(&mut terminal, b"ifcX\x1b[D\t");
        assert_eq!(feed(&mut terminal, b"\x15"), (Vec::new(), [b"X".as_slice(), &b"\x08 \x08".repeat(9)].concat()));
        assert_eq!(feed(&mut terminal, b"pwd\r").0, b"pwd\n");
        for mode in [0, 1, 2] {
            let mut terminal = LineDiscipline::new();
            terminal.set_prompt_mode(mode);
            terminal.set_command_candidates(&["diff".into(), "dirname".into()]);
            let typed = if mode == 1 { b"echo di\t\r".as_slice() } else { b"di\t\r".as_slice() };
            let (child, echo) = feed(&mut terminal, typed);
            if mode == 1 {
                assert_eq!(child, b"echo di\n");
                assert!(echo.ends_with(b"\x07\r\n"));
            } else {
                assert_eq!(child, b"di\t\n");
                assert!(echo.ends_with(b"^I\r\n"));
            }
        }
    }

    #[test]
    fn completion_past_the_line_limit_refuses_the_draft_instead_of_submitting_it() {
        // A full 65,536-byte draft whose command prefix `ifc` would grow by
        // five bytes: Tab then Enter must not submit 65,541 bytes.
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.set_command_candidates(&["ifconfig".into()]);
        let mut draft = b"ifc ".to_vec();
        draft.resize(MAX_LINE, b'x');
        assert!(feed(&mut terminal, &draft).0.is_empty());
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        let event = terminal.input(b"\x01\x06\x06\x06\t\r", &mut child, &mut echo);
        // Only the bare newline that wakes the shell's read; no draft byte.
        assert!(child == b"\n", "submitted {} bytes", child.len());
        assert!(event.interrupt && terminal.input_refused());
        assert!(String::from_utf8_lossy(&echo).contains(&format!("input line exceeds {MAX_LINE} bytes")));
        // The refused draft does not come back after the prompt is re-armed.
        terminal.set_prompt_mode(0); terminal.set_prompt_mode(1);
        assert!(feed_refused(&mut terminal, b"late suffix\r").is_empty());

        // A completion that lands exactly on the limit is still accepted.
        let mut terminal = LineDiscipline::new();
        terminal.set_prompt_mode(1);
        terminal.set_command_candidates(&["ifconfig".into()]);
        let mut draft = b"ifc ".to_vec();
        draft.resize(MAX_LINE - 5, b'x');
        feed(&mut terminal, &draft);
        let (child, _) = feed(&mut terminal, b"\x01\x06\x06\x06\t\r");
        assert_eq!(&child[..9], b"ifconfig ");
        assert_eq!(child.len() - 1, MAX_LINE);
        assert!(!terminal.input_refused());
    }

    fn feed_refused(terminal: &mut LineDiscipline, keys: &[u8]) -> Vec<u8> {
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        terminal.input(keys, &mut child, &mut echo);
        child
    }
}

#[cfg(test)]
mod prompt_paste_regressions {
    use super::*;
    #[test]
    fn partial_eof_keeps_prompt_interrupt_wakeup_in_both_prompt_modes() {
        for mode in [1,2] {
            let mut ld=LineDiscipline::new(); ld.set_prompt_mode(mode);
            let (mut child,mut echo)=(Vec::new(),Vec::new());
            ld.input(b"partial\x04",&mut child,&mut echo);
            assert_eq!(child,b"partial"); assert!(!ld.at_eof());
            child.clear(); let event=ld.input(b"\x03",&mut child,&mut echo);
            assert!(event.interrupt); assert_eq!(child,b"\n");
        }
    }
    #[test]
    fn middle_paste_has_bounded_echo_and_keeps_all_accepted_bytes_and_cursor() {
        let mut ld=LineDiscipline::new();
        let (mut child,mut echo)=(Vec::new(),Vec::new());
        ld.input(&vec![b'a';2000],&mut child,&mut echo);
        ld.input(b"\x1b[H",&mut child,&mut echo); echo.clear();
        ld.input(&vec![b'b';2000],&mut child,&mut echo);
        assert!(echo.len()<=2*MAX_LINE,"middle paste generated {} echo bytes",echo.len());
        assert_eq!(ld.cursor,2000);
        assert_eq!(ld.line,[vec![b'b';2000],vec![b'a';2000]].concat());
        ld.input(b"\r",&mut child,&mut echo);
        assert_eq!(child,[vec![b'b';2000],vec![b'a';2000],vec![b'\n']].concat());
    }
}

#[cfg(test)]
mod same_session_typeahead_proposed_tests {
    use super::*;
    fn feed(ld: &mut LineDiscipline, bytes: &[u8]) -> (Vec<u8>, Vec<u8>, Events) {
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        let events = ld.input(bytes, &mut child, &mut echo);
        (child, echo, events)
    }
    #[test]
    fn observed_3707_prefix_rearm_383_suffix_preserves_command_and_not_history() {
        let command = [b"echo ".to_vec(), vec![b'C'; 4090]].concat();
        for chunk in [1, 7, 128, 256, 3712] {
            let mut ld = LineDiscipline::new();
            ld.set_prompt_mode(1);
            let previous = [b"echo ".to_vec(), vec![b'B'; 4090]].concat();
            let initial = [previous.clone(), vec![b'\r'], command[..3712].to_vec()].concat();
            let (mut submitted, mut echoed) = (Vec::new(), Vec::new());
            for part in initial.chunks(chunk) {
                let (child, echo, _) = feed(&mut ld, part);
                submitted.extend(child); echoed.extend(echo);
            }
            assert_eq!(submitted, [previous.clone(), vec![b'\n']].concat());
            ld.set_prompt_mode(0); ld.set_prompt_mode(1);
            for part in command[3712..].chunks(chunk) {
                let (child, echo, _) = feed(&mut ld, part);
                assert!(child.is_empty()); echoed.extend(echo);
            }
            let (child, echo, _) = feed(&mut ld, b"\r"); echoed.extend(echo);
            assert_eq!(child, [command.clone(), vec![b'\n']].concat(), "chunk={chunk}");
            assert_eq!(echoed, [previous.clone(), b"\r\n".to_vec(), command.clone(), b"\r\n".to_vec()].concat());
            assert_eq!(ld.history, [previous]);
        }
    }
    #[test]
    fn mode_changes_preserve_cursor_split_utf8_and_escape() {
        let mut ld = LineDiscipline::new(); ld.set_prompt_mode(1);
        feed(&mut ld, b"ac\x1b["); ld.set_prompt_mode(0);
        feed(&mut ld, b"D\xc3"); ld.set_prompt_mode(2); ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"\xa9\r").0, "aéc\n".as_bytes());
        assert!(ld.history.is_empty());
    }
    #[test]
    fn rearming_and_history_recall_never_promote_application_or_continuation_draft() {
        let mut ld = LineDiscipline::new(); ld.set_prompt_mode(1);
        feed(&mut ld, b"public\r"); feed(&mut ld, b"private");
        ld.set_prompt_mode(1);
        assert_eq!(feed(&mut ld, b"\x1b[A\x1b[B tail\r").0, b"private tail\n");
        assert_eq!(ld.history, [b"public".to_vec()]);
        ld.set_prompt_mode(2); feed(&mut ld, b"continuation");
        ld.set_prompt_mode(1); feed(&mut ld, b"\r");
        assert_eq!(ld.history, [b"public".to_vec()]);
        ld.set_prompt_mode(1); feed(&mut ld, b"next public\r");
        assert_eq!(ld.history, [b"public".to_vec(), b"next public".to_vec()]);
    }
    #[test]
    fn mode_only_changes_preserve_primary_eligibility_but_editing_cannot_launder_taint() {
        let mut ld = LineDiscipline::new(); ld.set_prompt_mode(1);
        feed(&mut ld, b"public"); ld.set_prompt_mode(0); ld.set_prompt_mode(2); ld.set_prompt_mode(1);
        feed(&mut ld, b"\r"); assert_eq!(ld.history, [b"public".to_vec()]);
        feed(&mut ld, b"private"); ld.set_prompt_mode(1);
        feed(&mut ld, b"\x15replacement\r");
        assert_eq!(ld.history, [b"public".to_vec()], "erase/retype promoted an ineligible draft");
    }
    #[test]
    fn cancel_eof_and_fresh_session_keep_cleanup_and_no_history_promotion() {
        let mut ld = LineDiscipline::new(); feed(&mut ld, b"private");
        ld.set_prompt_mode(1);
        let (child, _, events) = feed(&mut ld, b"\x03");
        assert!(events.interrupt); assert_eq!(child, b"\n");
        assert!(ld.line.is_empty() && ld.utf8.is_empty());
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        feed(&mut ld, b"public\r");
        assert_eq!(ld.history, [b"public".to_vec()]);
        feed(&mut ld, b"private\x04"); ld.set_prompt_mode(1); feed(&mut ld, b"tail\r");
        assert_eq!(ld.history, [b"public".to_vec()]);
        let (_, _, events) = feed(&mut ld, b"\x04"); assert!(events.eof);
        ld.set_prompt_mode(1); assert!(feed(&mut ld, b"ignored\r").0.is_empty());
        drop(ld);
        let mut fresh = LineDiscipline::new(); fresh.set_prompt_mode(1);
        assert_eq!(feed(&mut fresh, b"\x1b[A\r").0, b"\n");
    }
}

#[cfg(test)]
mod read_fence_regressions {
    use super::*;

    #[test]
    fn fenced_full_size_paste_keeps_every_byte() {
        let text = format!("echo '\r{}'\r",
            "0123456789012345678901234567890123456789\r".repeat(1600));
        let expected: Vec<_> = text.bytes().map(|b| if b == b'\r' { b'\n' } else { b }).collect();
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        for chunk in text.as_bytes().chunks(1024) {
            ld.input(chunk, &mut child, &mut echo);
            ld.set_prompt_mode(3);
            ld.set_prompt_mode(2);
        }
        assert_eq!(child.len(), expected.len(), "read fence discarded pending bytes");
        assert_eq!(child, expected);
    }

    #[test]
    fn fenced_utf8_and_text_survive_every_valid_split() {
        let text = "h\rstart é🙂 tail\r";
        let expected: Vec<_> = text.bytes().map(|b| if b == b'\r' { b'\n' } else { b }).collect();
        for split in 2..text.len() {
            let mut ld = LineDiscipline::new();
            let (mut child, mut echo) = (Vec::new(), Vec::new());
            ld.set_prompt_mode(1);
            ld.input(&text.as_bytes()[..split], &mut child, &mut echo);
            ld.set_prompt_mode(3);
            ld.set_prompt_mode(2);
            ld.input(&text.as_bytes()[split..], &mut child, &mut echo);
            assert_eq!(child, expected, "split={split}");
        }
    }

    #[test]
    fn fenced_cursor_and_partial_escape_survive() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        ld.input(b"h\rabc\x1b[", &mut child, &mut echo);
        ld.set_prompt_mode(3);
        ld.set_prompt_mode(2);
        ld.input(b"DX\r", &mut child, &mut echo);
        assert_eq!(child, b"h\nabXc\n");
    }

    #[test]
    fn program_mode_preserves_unread_draft_without_history_promotion() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        ld.input(b"h\rprivate application tail", &mut child, &mut echo);
        ld.set_prompt_mode(3);
        ld.set_prompt_mode(0);
        ld.set_prompt_mode(1);
        ld.input(b"safe\r", &mut child, &mut echo);
        assert_eq!(child, b"h\nprivate application tailsafe\n");
        assert!(!ld.history.iter().any(|v| v.starts_with(b"private")));
    }

    #[test]
    fn fence_cannot_promote_an_application_buffer() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.input(b"private application tail", &mut child, &mut echo);
        ld.set_prompt_mode(3);
        ld.set_prompt_mode(2);
        ld.input(b"safe\r", &mut child, &mut echo);
        assert_eq!(child, b"private application tailsafe\n");
        assert!(ld.history.is_empty());
    }

    #[test]
    fn cancellation_after_fence_wakes_read_owner_and_requires_pause() {
        let mut ld = LineDiscipline::new();
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        ld.input(b"h\rpending", &mut child, &mut echo);
        ld.set_prompt_mode(3);
        let event = ld.input(b"\x03", &mut child, &mut echo);
        assert!(event.interrupt);
        assert_eq!(child, b"\n", "replace queued input with exactly one read-owner wake");
        ld.set_prompt_mode(2);
        ld.input(b"\x03", &mut child, &mut echo);
        assert_eq!(child, b"\n");
        ld.set_prompt_mode(0); ld.set_prompt_mode(1);
        child.clear();
        ld.input(b"fresh\r", &mut child, &mut echo);
        assert_eq!(child, b"fresh\n");
    }
}

#[cfg(test)]
mod paste_recovery_tests {
    use super::*;
    fn feed(t: &mut LineDiscipline, bytes: &[u8], pipe: &mut Vec<u8>, echo: &mut Vec<u8>, chunk: usize) {
        for p in bytes.chunks(chunk) { t.input(p, pipe, echo); }
    }
    #[test] fn approved_source_is_exact_and_never_enters_application_stdin() {
        for chunk in 1..=12 {
            let mut t=LineDiscipline::new(); t.set_prompt_mode(1); let (mut p,mut e)=(Vec::new(),Vec::new());
            feed(&mut t,b"\x1b[200~echo one\r\necho '\xc3\xa9'\n\x1b[201~",&mut p,&mut e,chunk);
            assert!(p.is_empty()); assert!(!p.windows(6).any(|w| w == paste::BEGIN));
            t.input(b"\r",&mut p,&mut e);
            let expected=b"echo one\necho '\xc3\xa9'\n";
            assert_eq!(p,[paste::record::header(expected.len()),expected.to_vec()].concat());
        }
    }
    #[test] fn paste_composes_cursor_prefix_suffix_and_preserves_raw_order_offsets() {
        let mut t=LineDiscipline::new(); t.set_prompt_mode(1); let(mut p,mut e)=(Vec::new(),Vec::new());
        t.input(b"old\recho ac\x1b[D\x1b[200~b\nlast\x1b[201~\rapp\r",&mut p,&mut e);
        let expected=b"echo ab\nlastc\n";
        assert_eq!(p,[b"old\n".to_vec(),paste::record::header(expected.len()),expected.to_vec(),b"app\n".to_vec()].concat());
    }
    #[test] fn unapproved_eof_or_cancel_never_submits_and_refused_suffix_stays_discarded() {
        for ending in [b"\x04".as_slice(),b"\x03",b"\xff"] {
            for chunk in [1,7,4096] {
                let mut t=LineDiscipline::new(); t.set_prompt_mode(1); let(mut p,mut e)=(Vec::new(),Vec::new());
                let bytes=[b"\x1b[200~echo before\r".as_slice(),ending,b"echo suffix > /victim\r\x03"].concat();
                feed(&mut t,&bytes,&mut p,&mut e,chunk);
                assert!(t.input_refused()); assert!(!p.windows(6).any(|w| w == paste::BEGIN)); assert_eq!(p,b"\n");
                t.set_prompt_mode(0); t.set_prompt_mode(1); p.clear();
                t.input(b"\x03echo late > /victim\r",&mut p,&mut e); assert!(p.is_empty());
            }
        }
    }
    #[test] fn overflow_end_recovers_only_after_pause_and_never_releases_tail() {
        for chunk in [1,7,4096] {
            let mut t=LineDiscipline::new(); t.set_prompt_mode(1); let(mut p,mut e)=(Vec::new(),Vec::new());
            let bad=[b"\x1b[200~".as_slice(),&vec![b'x';MAX_LINE+1],b"\x03echo victim\r\x1b[201~echo stale\r"].concat();
            feed(&mut t,&bad,&mut p,&mut e,chunk); assert!(t.input_refused()); assert!(!p.windows(6).any(|w| w == paste::BEGIN));
            t.set_prompt_mode(0); p.clear(); assert!(t.finish_recovery(&mut p,&mut e));
            t.input(b"trailing discarded\r",&mut p,&mut e); assert!(p.is_empty());
            t.set_prompt_mode(0); t.set_prompt_mode(1); t.input(b"echo fresh\r",&mut p,&mut e); assert_eq!(p,b"echo fresh\n");
        }
    }
    #[test] fn entropy_failure_retries_only_after_an_explicit_enter() {
        let mut t=LineDiscipline::new();t.set_prompt_mode(1);let(mut p,mut e)=(Vec::new(),Vec::new());
        t.input(b"\xff",&mut p,&mut e);assert!(t.needs_recovery_code());
        t.recovery_unavailable(&mut e);assert!(!t.needs_recovery_code());
        t.input(b"stale\x03suffix",&mut p,&mut e);assert!(!t.needs_recovery_code());
        t.input(b"\r",&mut p,&mut e);assert!(t.needs_recovery_code()); assert!(t.input_refused());
    }
    #[test] fn refusal_discovered_at_real_end_recovers_without_an_extra_marker_or_code() {
        for mode in [0,1] {
            let mut t=LineDiscipline::new();t.set_prompt_mode(mode);let(mut p,mut e)=(Vec::new(),Vec::new());
            t.input(b"\x1b[200~echo \xc3\x1b[201~",&mut p,&mut e);
            assert!(t.input_refused(),"incomplete UTF-8 at END must refuse the block");
            assert!(!t.needs_recovery_code(),"the real END was already consumed");
            t.set_prompt_mode(0);assert!(t.finish_recovery(&mut p,&mut e));
            assert!(!t.input_refused());
        }
    }
    #[test] fn composed_line_or_forwarded_end_overflow_uses_the_consumed_end_boundary() {
        for application in [false,true] {
            let mut t=LineDiscipline::new();let(mut p,mut e)=(Vec::new(),Vec::new());
            if application {
                t.child_output(b"\x1b[?2004h");
                t.input(paste::BEGIN,&mut p,&mut e);
                t.input(&vec![b'x';MAX_LINE-paste::BEGIN.len()],&mut p,&mut e);
            } else {
                t.set_prompt_mode(1);t.input(&vec![b'x';MAX_LINE],&mut p,&mut e);
                t.input(b"\x1b[H\x1b[200~y",&mut p,&mut e);
            }
            t.input(paste::END,&mut p,&mut e);
            assert!(t.input_refused());assert!(!t.needs_recovery_code());
            t.set_prompt_mode(0);assert!(t.finish_recovery(&mut p,&mut e));
            assert!(!t.input_refused());
        }
    }
    #[test] fn requested_marker_insertion_redraws_the_existing_suffix() {
        let mut t=LineDiscipline::new();t.child_output(b"\x1b[?2004h");let(mut p,mut e)=(Vec::new(),Vec::new());
        t.input(b"ac\x1b[D\x1b[200~",&mut p,&mut e);
        let(mut screen,mut cursor)=(Vec::new(),0usize);
        for byte in e {if byte==8 {cursor=cursor.saturating_sub(1);} else {if cursor==screen.len(){screen.push(byte);}else{screen[cursor]=byte;}cursor+=1;}}
        assert_eq!(screen,b"a^[[200~c");assert_eq!(cursor,8);
    }
    #[test] fn application_paste_owner_survives_prompt_changes_and_streams_newlines() {
        let mut t=LineDiscipline::new();t.set_prompt_mode(0);let(mut p,mut e)=(Vec::new(),Vec::new());
        t.input(b"\x1b[200~first\n",&mut p,&mut e);assert_eq!(p,b"first\n");
        t.set_prompt_mode(1);
        // A nested public BEGIN in data must not become a new shell capture.
        t.input(b"\x1b[200~second\n\x1b[201~",&mut p,&mut e);
        assert_eq!(p,b"first\nsecond\n","application data was held for shell approval after rearm");
    }
    #[test] fn application_requested_markers_follow_the_begin_owner_across_output_changes() {
        for split in 0..=8 {
            let mut t=LineDiscipline::new();let(mut p,mut e)=(Vec::new(),Vec::new());
            let enable=b"\x1b[?2004h";
            t.child_output(&enable[..split]);t.child_output(&enable[split..]);
            t.input(b"\x1b[200~first\n",&mut p,&mut e);
            assert_eq!(p,b"\x1b[200~first\n");
            t.child_output(b"\x1b[?2004l");t.set_prompt_mode(1);
            t.input(b"last\x1b[201~\n",&mut p,&mut e);
            assert_eq!(p,b"\x1b[200~first\nlast\x1b[201~\n");
            t.set_prompt_mode(0);p.clear();
            t.input(b"\x1b[200~plain\n\x1b[201~",&mut p,&mut e);
            assert_eq!(p,b"plain\n");
        }
    }
    #[test] fn a_new_application_does_not_inherit_the_prior_request_to_forward_markers() {
        let mut t=LineDiscipline::new();let(mut p,mut e)=(Vec::new(),Vec::new());
        t.child_output(b"\x1b[?2004h");t.set_prompt_mode(1);t.set_prompt_mode(0);
        t.input(b"\x1b[200~plain\n\x1b[201~",&mut p,&mut e);
        assert_eq!(p,b"plain\n");
    }
    #[test] fn application_paste_keeps_cooked_interrupt_and_discards_until_end() {
        let mut t=LineDiscipline::new();let(mut p,mut e)=(Vec::new(),Vec::new());
        let event=t.input(b"\x1b[200~draft\x03",&mut p,&mut e);
        assert!(event.interrupt && event.application_interrupt);assert!(t.input_refused());assert!(p.is_empty());
        t.set_prompt_mode(0);t.set_prompt_mode(1);
        t.input(b"tail\necho victim\n\x1b[201~",&mut p,&mut e);assert_eq!(p,b"\n");
        t.set_prompt_mode(0);p.clear();t.set_prompt_mode(1);
        t.input(b"echo fresh\n",&mut p,&mut e);assert_eq!(p,b"echo fresh\n");
    }
    #[test] fn application_mode_never_stages_bracketed_data_as_shell_source() {
        let mut t=LineDiscipline::new(); t.set_prompt_mode(0); let(mut p,mut e)=(Vec::new(),Vec::new());
        t.input(b"\x1b[200~echo app > /victim\r\x1b[201~\r",&mut p,&mut e);
        assert_eq!(p,b"echo app > /victim\n\n"); assert!(!t.staged_active); assert!(!t.capture);
    }
    #[test] fn fresh_code_recovers_across_every_split_without_ctrl_c_or_mode_shortcut() {
        for split in 0..=17 {
            let mut t=LineDiscipline::new(); t.set_prompt_mode(1); let(mut p,mut e)=(Vec::new(),Vec::new());
            t.input(b"\xff\x03echo victim\r",&mut p,&mut e); t.recovery_code([0x31;8],&mut e);
            t.set_prompt_mode(0); p.clear(); t.set_prompt_mode(1);
            t.input(b"stale-code\r\x03echo delayed\r",&mut p,&mut e); assert!(t.input_refused());
            let answer=b"3131313131313131\r";
            t.input(&answer[..split],&mut p,&mut e); t.input(&answer[split..],&mut p,&mut e);
            assert!(!t.input_refused()); assert!(t.input_cancelled());
            p.clear(); t.input(b"more stale\r",&mut p,&mut e); assert!(p.is_empty());
            t.set_prompt_mode(0); t.set_prompt_mode(1); t.input(b"fresh\r",&mut p,&mut e); assert_eq!(p,b"fresh\n");
        }
    }
}

#[cfg(test)]
mod cancellation_notice_tests {
    use super::*;
    const NOTICE: &[u8] = b"typed while input was cancelled";

    fn feed(t: &mut LineDiscipline, bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        t.input(bytes, &mut child, &mut echo);
        (child, echo)
    }
    fn notice(t: &mut LineDiscipline) -> Vec<u8> {
        let mut echo = Vec::new();
        t.cancellation_notice(&mut echo);
        echo
    }
    fn has(echo: &[u8], text: &[u8]) -> bool { echo.windows(text.len()).any(|w| w == text) }

    #[test] fn typeahead_dropped_after_interrupt_is_counted_and_shown_once_at_rearm() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        let (child, echo) = feed(&mut t, b"sleep\x03ok\r");
        assert!(child.is_empty() || child == b"\n"); assert!(!has(&echo, NOTICE), "nothing is lifted yet");
        assert!(feed(&mut t, b"echo hi\r").0.is_empty());
        assert!(notice(&mut t).is_empty(), "still cancelled: no count yet");
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        assert_eq!(notice(&mut t), b"terminal: discarded 11 bytes typed while input was cancelled; enter them again\r\n");
        assert!(notice(&mut t).is_empty(), "shown once");
        assert_eq!(feed(&mut t, b"fresh\r").0, b"fresh\n");
    }

    #[test] fn a_clean_interrupt_and_rearm_show_nothing() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        feed(&mut t, b"sleep\x03");
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        assert!(notice(&mut t).is_empty());
        let (child, echo) = feed(&mut t, b"x\r");
        assert_eq!(child, b"x\n"); assert!(!has(&echo, NOTICE));
    }

    #[test] fn one_byte_is_singular() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        feed(&mut t, b"\x03y");
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        assert_eq!(notice(&mut t), b"terminal: discarded 1 byte typed while input was cancelled; enter it again\r\n");
    }

    #[test] fn input_after_input_recovered_is_counted_until_the_prompt_returns() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        let (mut p, mut e) = (Vec::new(), Vec::new());
        t.input(b"\xff", &mut p, &mut e); t.recovery_code([0x31; 8], &mut e);
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        e.clear(); t.input(b"3131313131313131\r", &mut p, &mut e);
        assert!(has(&e, b"input recovered")); assert!(t.input_cancelled());
        // #179's native cell: the fresh command sent before the prompt rearmed.
        e.clear(); p.clear(); t.input(b"echo p179-pty-ok\r", &mut p, &mut e);
        assert!(p.is_empty() && e.is_empty());
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        assert_eq!(notice(&mut t), b"terminal: discarded 17 bytes typed while input was cancelled; enter them again\r\n");
    }

    #[test] fn the_next_input_shows_a_notice_its_owner_did_not() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        feed(&mut t, b"\x03ab\r");
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        let (child, echo) = feed(&mut t, b"c\r");
        assert_eq!(child, b"c\n");
        assert!(echo.starts_with(b"terminal: discarded 3 bytes typed while input was cancelled"), "{:?}", String::from_utf8_lossy(&echo));
    }

    #[test] fn an_application_resume_lifts_with_the_notice() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(0);
        feed(&mut t, b"\x03abc");
        t.resume_application_input();
        assert_eq!(notice(&mut t), b"terminal: discarded 3 bytes typed while input was cancelled; enter them again\r\n");
    }

    #[test] fn a_refusal_during_cancellation_absorbs_the_count_into_its_own() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        let (mut p, mut e) = (Vec::new(), Vec::new());
        t.input(b"\x03abcd", &mut p, &mut e);
        t.input(b"\xff", &mut p, &mut e); // still cancelled: dropped, counted
        t.refuse_input("test", &mut p, &mut e);
        t.recovery_code([0x31; 8], &mut e);
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        e.clear(); t.input(b"3131313131313131\r", &mut p, &mut e);
        assert!(has(&e, b"discarded at least 22 terminal bytes"), "{:?}", String::from_utf8_lossy(&e));
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        assert!(notice(&mut t).is_empty(), "never counted twice");
    }

    #[test] fn bytes_decoded_after_a_refusal_in_the_same_batch_are_counted_by_it() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        let (mut p, mut e) = (Vec::new(), Vec::new());
        // ESC [ x: the marker prefix is released as one decoded run; ESC
        // refuses the pending UTF-8 lead, and "[x" follow inside that run.
        t.input(b"\xc3\x1b[x", &mut p, &mut e);
        assert!(t.input_refused());
        t.recovery_code([0x31; 8], &mut e);
        t.set_prompt_mode(0); t.set_prompt_mode(1);
        e.clear(); t.input(b"3131313131313131\r", &mut p, &mut e);
        assert!(has(&e, b"discarded at least 19 terminal bytes"), "{:?}", String::from_utf8_lossy(&e));
    }

    #[test] fn session_end_reports_latched_and_unshown_counts_once() {
        let mut t = LineDiscipline::new(); t.set_prompt_mode(1);
        feed(&mut t, b"\x03ab\r");
        t.set_prompt_mode(0); t.set_prompt_mode(1); // lifted: 3, not yet shown
        let mut t2 = LineDiscipline::new(); t2.set_prompt_mode(1);
        feed(&mut t2, b"\x03z"); // still latched: 1
        let mut echo = Vec::new();
        assert_eq!(t.session_end_notice(&mut echo), 3);
        assert_eq!(echo, b"terminal: discarded 3 bytes typed while input was cancelled; the session ended before input resumed\r\n");
        echo.clear();
        assert_eq!(t2.session_end_notice(&mut echo), 1);
        assert!(echo.starts_with(b"terminal: discarded 1 byte typed"));
        assert_eq!(t.session_end_notice(&mut echo), 0);
        assert!(notice(&mut t).is_empty());
    }

    #[test] fn counts_survive_a_terminal_replacement() {
        let mut t = LineDiscipline::plain_lines(); t.set_prompt_mode(1);
        feed(&mut t, b"\x03zz"); // still latched
        let count = t.take_cancellation_count();
        assert_eq!(count, 2);
        let mut fresh = LineDiscipline::plain_lines(); fresh.restore_cancellation_count(count);
        fresh.set_prompt_mode(1);
        assert_eq!(notice(&mut fresh), b"terminal: discarded 2 bytes typed while input was cancelled; enter them again\r\n");
        feed(&mut t, b"\x03abc"); t.set_prompt_mode(0); t.set_prompt_mode(1); // lifted, not yet shown
        assert_eq!(t.take_cancellation_count(), 3);
        assert!(notice(&mut t).is_empty());
    }
}

#[cfg(test)]
mod suspend_tests {
    use super::*;

    // Hospitality baseline 2 F05: ^Z used to become the first byte of bg.
    #[test]
    fn suspend_key_reports_no_job_control_without_queuing_a_byte() {
        for mut tty in [LineDiscipline::new(), LineDiscipline::plain_lines()] {
            let (mut child, mut echo) = (Vec::new(), Vec::new());
            tty.input(b"ec\x1aho ok\r", &mut child, &mut echo);
            assert_eq!(child, b"echo ok\n");
            assert!(echo.windows(b"no job control".len()).any(|w| w == b"no job control"));
        }
    }
}

#[test]
fn ctrl_l_repaints_unsubmitted_input_and_cursor_only_at_a_prompt() {
    let mut tty = LineDiscipline::plain_lines();
    tty.set_prompt(true);
    let mut submitted = Vec::new();
    let mut echo = Vec::new();
    tty.input(b"ac\x1b[D\x0c", &mut submitted, &mut echo);
    assert!(submitted.is_empty());
    assert!(echo.ends_with(b"\x1b[2J\x1b[Habsd$ ac\x08"));
    tty.input(b"b\r", &mut submitted, &mut echo);
    assert_eq!(submitted,b"abc\n");
    echo.clear();
    tty.input(b"\x0c", &mut submitted, &mut echo);
    assert!(!echo.contains(&27));
}
