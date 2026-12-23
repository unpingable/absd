//! Two retained local terminals using the SSH session child and line discipline.
//! Physical input is owned by init, not by this service or any shell.
use crate::conn::{Command, ControlRequest, SessionChild, Spawner};
use crate::tty::LineDiscipline;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
#[path = "password.rs"]
mod password;
#[cfg(any(target_os = "absd", test))]
pub(crate) use password::Publication;

/// A local start refused only because a session start (or a refused one's
/// retirement) is already in flight (#288 R2-2). It is not a failure: the
/// backend takes this console's start ahead of every queued remote start at
/// its next idle point, and the console asks again on its next pass.
#[derive(Debug)]
pub struct StartBusy;
impl std::fmt::Display for StartBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another session is starting; the local console's session starts next")
    }
}
impl std::error::Error for StartBusy {}
/// Whether `error` is a [`StartBusy`] refusal.
pub fn start_busy(error: &std::io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<StartBusy>())
}

// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub const HISTORY: usize = 16 * 1024;
/// One plain line after every console sign-in, so the way to change the
/// password does not depend on the guide.
const SIGNED_IN_HINT: &[u8] = b"To change your password, type passwd. For commands, type help.\r\n";

/// The shown session's program output is read from its pipe only while the
/// queue holds at most `QUEUE - 2 * READ` bytes (a read can double under
/// LF -> CRLF). Otherwise the bytes wait in the pipe and the program's next
/// write blocks: a slow renderer pushes back, it never discards that output.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const QUEUE: usize = 8192;
/// One child read and one terminal write.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const READ: usize = 256;
// On the dedicated init presenter pipe these otherwise ignored C0 bytes
// mark lease activation and retirement. Only this manager emits them.
const FOREGROUND_ENTER: u8 = 0x11;
const FOREGROUND_EXIT: u8 = 0x13;
/// Echo, prompts and notices are not gated; they may run past `QUEUE` by this
/// much. Beyond it the newest such bytes are dropped and reported, so queued
/// program output is never evicted.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const SLACK: usize = 8192;
/// Program output moved per session per pass, so one flood cannot starve the
/// other session's output or the input path.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const PASS_READ: usize = 4096;
/// After its shell exits, a session's remaining output (queue and pipe tail)
/// is shown before teardown. The drain is abandoned, with a counted notice,
/// when nothing moves for `DRAIN_STALL` or it runs past `DRAIN_LIMIT`.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const DRAIN_STALL: Duration = Duration::from_secs(5);
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const DRAIN_LIMIT: Duration = Duration::from_secs(30);

/// A session whose shell has exited and whose output is still being shown.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
struct Ending {
    eof: [bool; 2],
    rendered: u64,
    progress: Instant,
    since: Instant,
}
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const ESCAPE: u8 = 0x1d;
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
const ESCAPE_TIMEOUT: Duration = Duration::from_secs(1);
const SWITCH_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct Selection {
    active: usize,
    maintenance: bool,
}

/// The shell arms input *before* writing its prompt. Count raw stdout
/// through that write, including any preceding bytes still in the pipe.
/// Never infer a prompt from command output that happens to look like one.
#[derive(Default)]
struct LocalEcho {
    between_lines: bool,
    consumed: bool,
    prompts: VecDeque<usize>,
    drained: usize,
    pending: VecDeque<u8>,
}

impl LocalEcho {
    fn input(&mut self, echo: &mut Vec<u8>, submitted: &[u8], application: bool, interrupt: bool) -> usize {
        if self.pending.is_empty() {
            self.consumed = false;
        }
        if !application && submitted.iter().filter(|&&b| b == b'\n').count() > 1 {
            self.consumed = true;
        }
        if interrupt {
            *self = Self::default();
            return 0;
        }
        let visible = if self.between_lines {
            0
        } else {
            // One batch can finish a command and start the next one.
            let lines = submitted.iter().filter(|&&b| b == b'\n').count();
            if lines == 0 {
                return 0;
            }
            self.between_lines = true;
            echo.iter()
                .enumerate()
                .rev()
                .filter(|&(_, &b)| b == b'\n')
                .nth(lines - 1)
                .map_or(echo.len(), |(i, _)| i + 1)
        };
        let held = &echo[visible..];
        let keep = held.len().min(SLACK - self.pending.len());
        self.pending.extend(&held[..keep]);
        let lost = held.len() - keep;
        echo.truncate(visible);
        lost
    }

    fn arm(&mut self, ahead: Option<usize>, output: &mut Vec<u8>) {
        if self.pending.is_empty() {
            self.consumed = false;
        }
        let Some(ahead) = ahead else {
            // No reliable boundary. Echo through this line in order, even
            // if earlier prompts are still outstanding. Never wait for
            // stdout to go idle before replying to the shell.
            while self.prompts.pop_front().is_some() {
                self.release_line(output);
            }
            self.drained = 0;
            self.release_line(output);
            return;
        };
        // A held display can have several prompt writes outstanding. Never
        // block child control replies on the renderer. Bound this queue by
        // the same budget as the echo (even an empty line costs one byte).
        if self.prompts.len() < SLACK {
            self.prompts.push_back(self.drained + ahead);
        }
        self.between_lines = true;
        self.stdout(&[], output, crate::tty::output);
    }

    fn release_line(&mut self, output: &mut Vec<u8>) {
        self.between_lines = !self.prompts.is_empty();
        while let Some(byte) = self.pending.pop_front() {
            output.push(byte);
            if byte == b'\n' {
                self.between_lines = true;
                break;
            }
        }
    }

    fn release_consumed(&mut self, output: &mut Vec<u8>, lines: usize) {
        if self.consumed || lines == 0 || self.pending.back() != Some(&b'\n') {
            return;
        }
        for _ in 0..lines {
            self.between_lines = true;
            while let Some(byte) = self.pending.pop_front() {
                output.push(byte);
                if byte == b'\n' {
                    break;
                }
            }
        }
        self.consumed = self.pending.back() != Some(&b'\n');
        self.between_lines = true;
    }

    fn stdout(&mut self, mut bytes: &[u8], output: &mut Vec<u8>, translate: impl Fn(&[u8], &mut Vec<u8>)) {
        while let Some(&end) = self.prompts.front() {
            let n = end.saturating_sub(self.drained).min(bytes.len());
            translate(&bytes[..n], output);
            bytes = &bytes[n..];
            self.drained += n;
            if self.drained < end {
                return;
            }
            self.prompts.pop_front();
            self.release_line(output);
        }
        self.drained = 0;
        translate(bytes, output);
    }
}

// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
struct Session<C> {
    child: Option<C>,
    terminal: LineDiscipline,
    // Presentation only. Input still reaches a foreground reader immediately.
    echo: LocalEcho,
    input: Vec<u8>,
    recovery: crate::plain_input::Recovery,
    foreground: crate::foreground::Foreground,
    graphics_interrupted: bool,
    wake_pending: bool,
    token: Vec<u8>,
    history: VecDeque<u8>,
    lost: u64,
    ending: Option<Ending>,
    next_login: Instant,
    failures: u32,
    /// Authenticated, and the start was refused only as busy (`StartBusy`):
    /// it is asked again on every pass until it runs or is refused.
    start_due: bool,
}
impl<C> Session<C> {
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn new(now: Instant) -> Self {
        Self {
            child: None,
            terminal: LineDiscipline::plain_lines(),
            echo: LocalEcho::default(),
            input: Vec::new(),
            recovery: crate::plain_input::Recovery::default(),
            foreground: crate::foreground::Foreground::default(),
            graphics_interrupted: false,
            wake_pending: false,
            token: Vec::with_capacity(128),
            history: VecDeque::new(),
            lost: 0,
            ending: None,
            next_login: now,
            failures: 0,
            start_due: false,
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn clear_input(&mut self) {
        self.token.fill(0);
        self.token.clear();
        self.input.fill(0);
        self.input.clear();
        self.terminal = LineDiscipline::plain_lines();
        self.echo = LocalEcho::default();
        self.recovery = crate::plain_input::Recovery::default();
        self.foreground = crate::foreground::Foreground::default();
        self.wake_pending = false;
    }
}

// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub struct Manager<C> {
    auth_pending: Option<usize>,
    change: Option<password::Change>,
    discard_password_tail: bool,
    enrolling: bool,
    passphrase: bool,
    confirmation: Vec<u8>,
    sessions: [Session<C>; 2],
    active: usize,
    escape: Option<Instant>,
    logout_pending: bool,
    output: VecDeque<u8>,
    output_lost: u64,
    presented_foreground: bool,
    /// Bytes the terminal has accepted, to observe drain progress.
    rendered: u64,
    auth_failures: u32,
    auth_after: Instant,
    enabled: bool,
    maintenance: bool,
    cell_size: Option<(u32, u32)>,
    seat_failed: bool,
    pending_selection: Option<(Selection, Instant)>,
}
impl<C: SessionChild> Manager<C> {
    /// A local shell or undisplayed output keeps the one-tick lifecycle
    /// cadence. Child output also participates in the common readiness wait.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn active(&self) -> bool {
        !self.output.is_empty() || self.sessions.iter().any(|s| s.child.is_some() || s.start_due)
    }
    #[allow(dead_code)]
    pub fn readiness_handles(&self) -> Vec<u64> {
        self.sessions.iter().flat_map(|session| {
            session.child.as_ref().map_or_else(Vec::new, |child| child.readiness_handles())
        }).collect()
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn notice(&mut self, text: &str) {
        // Presentation only. Preserve queued output, typeahead and token
        // entry. Never echo the token, even during a partial login.
        self.remember(self.active, format!("\r\n{text}\r\n").as_bytes());
        let active = &self.sessions[self.active];
        if active.child.is_none() {
            self.prompt();
        } else if active.foreground.cooked() {
            let mut echo = Vec::new();
            active.terminal.redraw_prompt(&mut echo);
            self.emit(&echo);
        }
    }
    #[allow(dead_code)]
    pub fn new(enabled: bool) -> Self {
        let now = Instant::now();
        let mut manager = Self {
            change: None, discard_password_tail: false,
            auth_pending:None, enrolling:false, passphrase:false, confirmation:Vec::new(),
            sessions: [Session::new(now), Session::new(now)],
            active: 0,
            escape: None,
            logout_pending: false,
            output: VecDeque::new(),
            output_lost: 0,
            presented_foreground: false,
            rendered: 0,
            auth_failures: 0,
            auth_after: now,
            enabled,
            maintenance: false,
            cell_size: None,
            seat_failed: false,
            pending_selection: None,
        };
        manager.redraw();
        manager
    }
    #[cfg(any(test, target_os = "absd"))]
    pub fn announce_offline(&mut self) {
        self.remember(0, b"Network off. Local console remains available.\r\n");
        self.redraw();
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn set_cell_size(&mut self, size: Option<(u32, u32)>) {
        self.cell_size = size;
    }

    fn emit(&mut self, bytes: &[u8]) {
        let mut room = (QUEUE + SLACK - 1).saturating_sub(self.output.len());
        for &byte in bytes {
            if matches!(byte, FOREGROUND_ENTER | FOREGROUND_EXIT) {
                continue;
            }
            if room == 0 {
                self.output_lost = self.output_lost.saturating_add(1);
            } else {
                room -= 1;
                self.output.push_back(byte);
            }
        }
    }

    fn present_foreground(&mut self, active: bool) {
        if self.output.len() >= QUEUE + SLACK {
            self.output.pop_back();
        }
        self.output.push_back(if active { FOREGROUND_ENTER } else { FOREGROUND_EXIT });
        self.presented_foreground = active;
    }

    fn sync_foreground(&mut self) {
        let active = !self.maintenance && self.sessions[self.active].foreground.terminal_mode();
        if self.cell_size.is_some() && active != self.presented_foreground {
            self.present_foreground(active);
        }
    }

    /// Whether one more program read fits below the gate.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn output_room(&self) -> bool {
        self.output.len() + 2 * READ <= QUEUE
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn login_mode(&mut self, enrolling: bool, passphrase:bool) {
        self.enrolling=enrolling;
        self.passphrase=passphrase;
        self.redraw();
    }

    fn cancel_confirmation(&mut self) {
        self.confirmation.fill(0);
        self.confirmation.clear();
    }

    fn prompt(&mut self) {
        if !self.enabled {
            self.emit(b"Local sign-in has not been set up.\r\n");
            self.emit(b"Press Ctrl-] then k to view system information.\r\n");
        } else {
            if self.enrolling {
                self.emit(b"Set a password (15-128 printable characters, hidden): ");
            } else if self.passphrase {
                self.emit(b"Password: ");
            } else {
                self.emit(b"operator token: ");
            }
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn redraw(&mut self) {
        // A switch replaces pending presentation with this view. Bound replay
        // below the output queue and show identity last, so a long history
        // cannot evict the banner or scroll it away before the operator sees it.
        self.output.clear();
        self.output_lost = 0;
        if self.cell_size.is_some() {
            self.present_foreground(false);
            self.sync_foreground();
        }
        let session = &self.sessions[self.active];
        if session.lost > 0 {
            self.emit(format!("[history truncated: {} bytes]\r\n", session.lost).as_bytes());
        }
        let history = &self.sessions[self.active].history;
        let skipped = history.len().saturating_sub(QUEUE - 512);
        let saved: Vec<u8> = history.iter().skip(skipped).copied().collect();
        if skipped > 0 {
            self.emit(format!("[history replay truncated: {skipped} bytes]\r\n").as_bytes());
        }
        self.emit(&saved);
        self.emit(
            format!(
                "\r\nConsole {}. Press Ctrl-] then ? for console options.\r\n",
                self.active + 1
            )
            .as_bytes(),
        );
        if self.sessions[self.active].child.is_none() {
            self.prompt();
        } else if self.sessions[self.active].foreground.cooked() {
            let mut echo = Vec::new();
            self.sessions[self.active].terminal.redraw_prompt(&mut echo);
            self.emit(&echo);
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn remember(&mut self, id: usize, bytes: &[u8]) {
        let s = &mut self.sessions[id];
        if !s.foreground.terminal_mode() {
            for &b in bytes {
                if s.history.len() == HISTORY {
                    s.history.pop_front();
                    s.lost = s.lost.saturating_add(1);
                }
                s.history.push_back(b);
            }
        }
        if id == self.active {
            self.emit(bytes);
        }
    }
    /// Hands queued bytes to the terminal in order until it takes less than it
    /// was offered (renderer behind); the rest waits for the next pass.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn output(&mut self, mut write: impl FnMut(&[u8]) -> usize) {
        if self.output_lost > 0 {
            let marker = format!("\r\n[terminal output lost: {} bytes]\r\n", self.output_lost);
            // Queue the marker only once and keep bounded output.
            self.output_lost = 0;
            for &b in marker.as_bytes().iter().rev() {
                self.output.push_front(b);
            }
        }
        while !self.output.is_empty() {
            let bytes = self.output.make_contiguous();
            let offered = bytes.len().min(READ);
            let n = write(&bytes[..offered]).min(offered);
            self.output.drain(..n);
            self.rendered += n as u64;
            if n < offered {
                break;
            }
        }
    }
    /// Teardown that abandons the shown session's undisplayed output: the
    /// queue and what remains in its pipes are counted and reported.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn logout(&mut self, id: usize, now: Instant) {
        let mut discarded = 0u64;
        if id == self.active {
            // Includes output an exited session left queued for display.
            discarded = self.output.len() as u64;
        }
        if id == self.active
            && let Some(child) = self.sessions[id].child.as_mut()
        {
            // A pipe holds at most 1 KiB; the bound only stops a writer that
            // outlived the shell from holding teardown.
            let mut left = 4 * PASS_READ;
            for stderr in [false, true] {
                while left > 0 {
                    let mut bytes = [0; READ];
                    let read = if stderr {
                        child.read_stderr(&mut bytes)
                    } else {
                        child.read_stdout(&mut bytes)
                    };
                    let Ok(Some(n @ 1..)) = read else { break };
                    let mut text = Vec::new();
                    crate::tty::output(&bytes[..n], &mut text);
                    discarded += text.len() as u64;
                    left = left.saturating_sub(n);
                }
            }
        }
        self.end_session(id, now, Some(discarded));
    }
    /// Starts showing what an exited shell left behind; `poll` tears the
    /// session down once its pipes reach end of file.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn begin_ending(
        &mut self,
        id: usize,
        now: Instant,
        seat: &mut Option<&mut dyn crate::foreground::PhysicalSeat>,
    ) -> Result<(), ()> {
        if self.sessions[id].ending.is_none() {
            // A surviving writer can keep the output drain open. Release
            // init's keyboard lease before touching that writer's output.
            if id == self.active
                && let Some(seat) = seat.as_mut().filter(|seat| seat.active())
            {
                seat.retire()?;
            }
            let session = &mut self.sessions[id];
            session.foreground.end(Some(&mut session.terminal), &mut Vec::new());
            session.ending = Some(Ending {
                eof: [false; 2],
                rendered: self.rendered,
                progress: now,
                since: now,
            });
        }
        self.sync_foreground();
        self.drain_ending(id, now);
        if id == self.active {
            self.finish_selection(now);
        }
        Ok(())
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn drain_ending(&mut self, id: usize, now: Instant) {
        let mut moved = 0;
        while moved < PASS_READ {
            let before = moved;
            for (k, stderr) in [false, true].into_iter().enumerate() {
                if self.sessions[id].ending.as_ref().is_some_and(|e| e.eof[k]) {
                    continue;
                }
                if id == self.active && !self.output_room() {
                    break;
                }
                let mut bytes = [0; READ];
                let child = self.sessions[id].child.as_mut().unwrap();
                let read = if stderr {
                    child.read_stderr(&mut bytes)
                } else {
                    child.read_stdout(&mut bytes)
                };
                match read {
                    Ok(Some(0)) | Err(_) => {
                        self.sessions[id].ending.as_mut().unwrap().eof[k] = true
                    }
                    Ok(Some(n)) => {
                        let mut text = Vec::new();
                        self.sessions[id].foreground.output(&bytes[..n], &mut text);
                        self.remember(id, &text);
                        moved += n;
                    }
                    Ok(None) => {}
                }
            }
            if moved == before {
                break;
            }
        }
        let rendered = self.rendered;
        let e = self.sessions[id].ending.as_mut().unwrap();
        if e.eof == [true, true] {
            self.end_session(id, now, None);
        } else if moved > 0 || e.rendered != rendered {
            e.rendered = rendered;
            e.progress = now;
            if now.saturating_duration_since(e.since) >= DRAIN_LIMIT {
                self.logout(id, now);
            }
        } else if now.saturating_duration_since(e.progress) >= DRAIN_STALL
            || now.saturating_duration_since(e.since) >= DRAIN_LIMIT
        {
            self.logout(id, now);
        }
    }
    /// `discarded`: None when the session's output was fully read, so queued
    /// bytes stay and are shown before the notice; otherwise the queue is
    /// dropped and the count `logout` took is reported.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn end_session(&mut self, id: usize, now: Instant, discarded: Option<u64>) {
        let s = &mut self.sessions[id];
        s.ending = None;
        if let Some(mut child) = s.child.take() {
            child.close_stdin();
            child.terminate();
        }
        s.foreground.end(Some(&mut s.terminal), &mut Vec::new());
        s.graphics_interrupted = false;
        let mut cancelled_notice = Vec::new();
        let cancelled = s.terminal.session_end_notice(&mut cancelled_notice);
        s.clear_input();
        s.history.iter_mut().for_each(|b| *b = 0);
        s.history.clear();
        s.lost = 0;
        s.next_login = now + Duration::from_secs(1);
        if self.seat_failed {
            return;
        }
        // Discard (counted) or show queued previous terminal bytes before a
        // new identity is admitted; the notice and prompt follow them.
        if id == self.active {
            self.escape = None;
            self.logout_pending = false;
            if let Some(discarded) = discarded {
                self.output.clear();
                self.sync_foreground();
                if discarded > 0 {
                    self.emit(
                        format!("\r\n[session output discarded: {discarded} bytes]").as_bytes(),
                    );
                }
            }
            self.sync_foreground();
            if cancelled != 0 {
                self.emit(b"\r\n");
                self.emit(&cancelled_notice);
            }
            self.emit(b"\r\nSession ended. Login available after one second.\r\n");
            self.prompt();
        } else if cancelled != 0 {
            crate::oplog::line(format!(
                "sshd: local console {}: terminal: {cancelled} typed bytes discarded while input was cancelled; session ended before input resumed",
                id + 1
            ));
        }
    }
    /// Start an authenticated console's shell. A start refused only as busy
    /// (`StartBusy`) is not a failure: it stays due and is asked again on the
    /// next pass (`retry_due`), without backoff. Any other refusal backs off
    /// as before and names its reason.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn start_session<S: Spawner<Child = C>>(&mut self, id: usize, now: Instant, spawner: &mut S) {
        let (columns, rows) = self.cell_size.unwrap_or((0, 0));
        let terminal = crate::tty::Terminal {
            size: crate::tty::terminal_wire::Size { columns, rows, source: crate::tty::terminal_wire::LOCAL },
            term: Some(if self.cell_size.is_some() { "absd-xterm" } else { "dumb" }.into()),
        };
        match spawner.spawn_local(&Command::Shell, Some(&terminal)) {
            Ok(child) => {
                self.sessions[id].start_due = false;
                self.sessions[id].clear_input();
                self.sessions[id].child = Some(child);
                self.sessions[id].failures = 0;
                self.auth_failures = 0;
                self.emit(b"Signed in.\r\n");
                self.emit(SIGNED_IN_HINT);
            }
            Err(error) if start_busy(&error) => {
                if !self.sessions[id].start_due {
                    self.sessions[id].start_due = true;
                    self.emit(b"Another session is starting; this console's session starts next.\r\n");
                }
            }
            Err(error) => {
                let s = &mut self.sessions[id];
                s.start_due = false;
                s.failures = s.failures.saturating_add(1);
                let delay = (1u64 << s.failures.min(5)).min(30);
                s.next_login = now + Duration::from_secs(delay);
                self.emit(format!("Session unavailable: {error}; retry in {delay}s.\r\n").as_bytes());
                self.prompt();
            }
        }
    }
    /// Ask again for every console start that is due (once per pass).
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn retry_due<S: Spawner<Child = C>>(&mut self, now: Instant, spawner: &mut S) {
        for id in 0..2 {
            if self.sessions[id].start_due && self.sessions[id].child.is_none() && self.enabled {
                self.start_session(id, now, spawner);
            }
        }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    /// Ends every session. Returns whether a start was due (refused as busy
    /// and waiting for its turn): the caller then tells the backend
    /// (`Spawner::cancel_local_start`), so remote starts are not held back.
    pub fn end_all(&mut self, now: Instant) -> bool {
        self.enabled = false;
        self.change = None;
        self.auth_pending = None;
        self.pending_selection = None;
        self.escape = None;
        self.logout_pending = false;
        let due = self.sessions.iter().any(|s| s.start_due);
        for id in 0..2 {
            self.sessions[id].start_due = false;
            if self.seat_failed {
                self.end_session(id, now, None);
            } else {
                self.logout(id, now);
            }
        }
        due
    }
    fn fail_seat<S: Spawner<Child = C>>(&mut self, now: Instant, spawner: &mut S) {
        // The relay may have closed before init received the request. Keep
        // local input and presentation closed for this worker's lifetime.
        self.seat_failed = true;
        self.output.clear();
        self.output_lost = 0;
        if self.end_all(now) {
            spawner.cancel_local_start();
        }
        crate::oplog::line("sshd: local graphical seat retirement unconfirmed".into());
    }
    fn selection(&self) -> Selection {
        self.pending_selection.map_or(
            Selection {
                active: self.active,
                maintenance: self.maintenance,
            },
            |(selection, _)| selection,
        )
    }

    fn apply_selection(&mut self, selection: Selection, now: Instant) {
        let ticks = crate::foreground::boot_ticks(now);
        let old = &mut self.sessions[self.active];
        old.foreground.producer.set_focus(false, ticks);
        if old.foreground.producer.phase() == crate::keyboard::Phase::Restoring {
            old.foreground.restore_local(&mut old.terminal, &mut Vec::new(), ticks);
        }
        self.active = selection.active;
        self.maintenance = selection.maintenance;
        self.sessions[self.active].foreground.producer.set_focus(!self.maintenance, ticks);
        if !self.maintenance {
            self.redraw();
        }
    }

    fn select<S: Spawner<Child = C>>(&mut self, selection: Selection, now: Instant, spawner: &mut S) {
        if let Some((pending, _)) = &mut self.pending_selection {
            *pending = selection;
            return;
        }
        let session = &mut self.sessions[self.active];
        if session.foreground.graphical() {
            if selection.maintenance || selection.active != self.active {
                // The shell owns the display controller. Its Retire request
                // follows joint kernel revoke, including PCM settlement.
                self.pending_selection = Some((selection, now));
                if !session.child.as_mut().is_some_and(SessionChild::interrupt) {
                    self.fail_seat(now, spawner);
                }
            }
        } else {
            self.apply_selection(selection, now);
        }
    }

    fn finish_selection(&mut self, now: Instant) -> bool {
        if let Some((selection, _)) = self.pending_selection.take() {
            self.apply_selection(selection, now);
            true
        } else {
            false
        }
    }

    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    #[cfg(test)]
    pub fn input<S: Spawner<Child = C>>(
        &mut self,
        data: &[u8],
        now: Instant,
        mut verify: impl FnMut(&[u8]) -> bool,
        spawner: &mut S,
    ) {
        self.input_step(data,now,|bytes| Some(verify(bytes)),spawner);
    }

    #[allow(dead_code)]
    fn input_step<S: Spawner<Child = C>>(
        &mut self,
        data: &[u8],
        now: Instant,
        mut verify: impl FnMut(&[u8]) -> Option<bool>,
        spawner: &mut S,
    ) {
        let input_ticks = crate::foreground::boot_ticks(now);
        let mut offset = 0;
        while offset < data.len() && !self.seat_failed {
            if matches!(self.escape, Some(since) if now.saturating_duration_since(since) >= ESCAPE_TIMEOUT) {
                self.escape = None;
            }
            let current = self.active;
            if self.sessions[current].recovery.paused() {
                // Only the kernel-owned maintenance notifications precede
                // quarantine. Other selectors remain rejected source.
                if self.escape.is_some() && matches!(data[offset], b'k' | b'r') {
                    // The ordinary selector decoder below consumes it.
                } else if self.escape.is_some() {
                    self.escape = None;
                    let notify = self.sessions[current].recovery.input(&[ESCAPE])
                        | self.sessions[current].recovery.input(&data[offset..offset+1]);
                    offset += 1;
                    if notify && let Some(child) = self.sessions[current].child.as_mut() { child.interrupt(); }
                    continue;
                } else if data[offset] == ESCAPE {
                    self.escape = Some(now); offset += 1; continue;
                } else {
                    let end = data[offset..].iter().position(|&byte| byte == ESCAPE).map_or(data.len(), |at|offset+at);
                    let notify = self.sessions[current].recovery.input(&data[offset..end]);
                    offset = end;
                    if notify && let Some(child) = self.sessions[current].child.as_mut() { child.interrupt(); }
                    continue;
                }
            }
            let start = offset;
            let byte = data[offset];
            offset += 1;
            // Restore unrecognized commands literally to the ordinary input
            // path. Prefix state never eats the next command's first byte.
            let mut literal_prefix = 0;
            if self.logout_pending {
                self.logout_pending = false;
                if matches!(byte, b'\r' | b'\n') {
                    self.logout(self.active, now);
                    continue;
                }
                self.emit(b"\r\nLogout cancelled.\r\n");
                // Ctrl-C cancels the pending console command and reaches the
                // existing interrupt path without restoring abandoned text.
                if byte != 3 { literal_prefix = 2; }
            }
            if self.escape.is_some() {
                self.escape = None;
                match byte {
                    b'1' | b'2' => {
                        // A partially typed token never crosses a switch.
                        self.sessions[self.active].token.fill(0);
                        self.sessions[self.active].token.clear();
                        self.select(
                            Selection { active: (byte - b'1') as usize, ..self.selection() },
                            now,
                            spawner,
                        );
                        continue;
                    }
                    b'l' if self.pending_selection.is_none() => {
                        self.logout_pending = true;
                        self.emit(b"\r\nEnter confirms logout; any other key cancels.\r\n");
                        continue;
                    }
                    b'k' | b'r' => {
                        self.select(
                            Selection { maintenance: byte == b'k', ..self.selection() },
                            now,
                            spawner,
                        );
                        continue;
                    }
                    3 => {},
                    _ => literal_prefix = 1,
                }
            }
            if byte == ESCAPE && literal_prefix == 0 {
                if self.enrolling {
                    self.cancel_confirmation();
                    self.sessions[current].clear_input();
                }
                self.escape = Some(now);
                continue;
            }
            let id = self.active;
            if self.maintenance || self.pending_selection.is_some() { continue; }
            if self.sessions[id].ending.is_some() {
                // The shell has exited; its output is still being shown.
                // Ctrl-C abandons that (counted); other input has no reader.
                if byte == 3 {
                    self.logout(id, now);
                }
                continue;
            }
            if self.sessions[id].child.is_none() {
                if self.sessions[id].start_due {
                    // Authenticated and waiting for its turn: Ctrl-C or
                    // Ctrl-U gives the start up; nothing else is read.
                    if matches!(byte, 3 | 21) {
                        self.sessions[id].start_due = false;
                        if !self.sessions.iter().any(|s| s.start_due) { spawner.cancel_local_start(); }
                        self.emit(b"Session start cancelled.\r\n");
                        self.prompt();
                    }
                    continue;
                }
                if !self.enabled || now < self.auth_after || now < self.sessions[id].next_login {
                    continue;
                }
                match byte {
                    b'\r' | b'\n' => {
                        // Ignore LF paired with CR: blank token never starts another attempt.
                        if self.sessions[id].token.is_empty() {
                            continue;
                        }
                        if self.enrolling && self.confirmation.is_empty() {
                            let token=&mut self.sessions[id].token;
                            if crate::local_auth::valid_password(token) {
                                self.confirmation.extend_from_slice(token);
                                token.fill(0);
                                token.clear();
                                self.emit(b"\r\nRepeat password: ");
                            } else {
                                token.fill(0);
                                token.clear();
                                self.emit(b"\r\nInvalid password. ");
                                self.prompt();
                            }
                            continue;
                        }
                        let matches = !self.enrolling || self.confirmation==self.sessions[id].token;
                        self.cancel_confirmation();
                        let decision = if matches { verify(&self.sessions[id].token) } else { Some(false) };
                        self.sessions[id].token.fill(0);
                        self.sessions[id].token.clear();
                        let Some(accepted) = decision else {
                            self.auth_pending = Some(id);
                            self.emit(absd_served_core::local_console::CHECKING_PASSWORD);
                            return;
                        };
                        let enrolling = self.enrolling;
                        self.auth_result(id,now,matches,accepted,spawner);
                        if enrolling { return; }
                    }
                    8 | 127 => {
                        let token = &mut self.sessions[id].token;
                        if !token.is_empty() {
                            let last = token.len() - 1;
                            token[last] = 0;
                            token.truncate(last);
                        }
                    }
                    3 | 21 => {
                        self.cancel_confirmation();
                        self.sessions[id].token.fill(0);
                        self.sessions[id].token.clear();
                    }
                    b if (b.is_ascii_graphic() || (b==b' ' && (self.enrolling || self.passphrase)))
                        && self.sessions[id].token.len() < 129 => {
                        self.sessions[id].token.push(b)
                    }
                    _ => {}
                }
                continue;
            }
            // Keep authentication/session boundaries, but redraw the tail once
            // for a contiguous terminal batch, as in the accepted SSH path.
            while offset < data.len() && data[offset] != ESCAPE {
                offset += 1;
            }
            let mut echo = Vec::new();
            let mut restored = Vec::new();
            let input = if literal_prefix == 0 {
                &data[start..offset]
            } else {
                restored.push(ESCAPE);
                if literal_prefix == 2 { restored.push(b'l'); }
                restored.extend_from_slice(&data[start..offset]);
                &restored
            };
            let s = &mut self.sessions[id];
            let interrupt_graphics = s.foreground.graphical() && input.contains(&3);
            let keys = s.child.as_mut().is_some_and(|child| s.foreground.input(child, &mut s.terminal, input, &mut echo, input_ticks));
            if keys {
                s.graphics_interrupted |= interrupt_graphics;
                if s.terminal.input_refused() { s.recovery.pause(); }
                self.remember(id, &echo); continue;
            }
            if self.cooked_input(id, input, &data[start..], input_ticks) { return; }
        }
    }

    // A completion answer may arrive after a console switch. The held keys
    // already passed selector decoding and belong to their original session.
    fn cooked_input(&mut self, id: usize, input: &[u8], discard_tail: &[u8], input_ticks: u64) -> bool {
        let (mut line, mut echo) = (Vec::new(), Vec::new());
        let s = &mut self.sessions[id];
        let was_refused = s.terminal.input_refused();
        let application = s.terminal.application_input();
        let events = s.terminal.input_with_completion(input, &mut line, &mut echo,
            |query| s.child.as_mut().is_some_and(|child| child.path_query(query)));
        let newly_refused = !was_refused && s.terminal.input_refused();
        let lost = s
            .echo
            .input(&mut echo, &line, application, events.interrupt || newly_refused);
        self.output_lost = self.output_lost.saturating_add(lost as u64);
        self.remember(id, &echo);
        let s = &mut self.sessions[id];
        let notify_interrupt = if newly_refused {
            s.recovery.pause();
            s.input.fill(0);
            s.input.clear();
            // This pre-acknowledgement wake contains no rejected source.
            // Every mode-0/4 pause reply clears/fences it before replying.
            assert!(line.is_empty() || line == b"\n");
            s.wake_pending = !line.is_empty();
            if id == self.active { self.escape = None; self.logout_pending = false; }
            // The remaining batch belongs to the new discard state,
            // including selectors and a cancellation after this line.
            s.recovery.input(discard_tail)
        } else {
            if events.interrupt {
                s.foreground.restore_local(&mut s.terminal, &mut echo, input_ticks);
                s.input.fill(0);
                s.input.clear();
                s.wake_pending = false;
            }
            events.interrupt
        };
        // At end of input, accepted bytes drain first; poll closes stdin.
        if s.input.len() + line.len() <= QUEUE {
            s.input.extend_from_slice(&line);
        } else {
            self.remember(id, b"\r\n[input queue full; line dropped]\r\n");
        }
        let s = &mut self.sessions[id];
        if notify_interrupt
            && let Some(child) = s.child.as_mut() {
                child.interrupt();
            }
        newly_refused
    }

    /// The live input consumer supplies its current upstream queue observation.
    /// A recovered session cannot reopen while rejected upstream bytes remain.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn poll<S: Spawner<Child = C>>(&mut self, now: Instant, spawner: &mut S, upstream_empty: bool) {
        self.poll_with_seat(now, spawner, upstream_empty, None);
    }

    fn poll_with_seat<S: Spawner<Child = C>>(
        &mut self,
        now: Instant,
        spawner: &mut S,
        upstream_empty: bool,
        mut seat: Option<&mut dyn crate::foreground::PhysicalSeat>,
    ) {
        if self.pending_selection.is_some_and(|(_, since)| {
            now.saturating_duration_since(since) >= SWITCH_TIMEOUT
        }) {
            self.fail_seat(now, spawner);
            return;
        }
        let mut redraw = false;
        let mut interrupted_redraw = false;
        let mut selection_ready = false;
        for id in 0..2 {
            if self.changing() && id == self.active {
                continue;
            }
            let prompt_fits = self.output_room();
            let start_pending = self.sessions.iter().any(|s| s.start_due);
            let mut foreground_echo = Vec::new();
            let session = &mut self.sessions[id];
            if session.child.is_none() {
                continue;
            }
            if session.ending.is_some() {
                self.sync_foreground();
                self.drain_ending(id, now);
                continue;
            }
            let child = session.child.as_mut().unwrap();
            if session.foreground.producer.tick(crate::foreground::boot_ticks(now)) {
                if id == self.active && self.pending_selection.is_some() {
                    self.fail_seat(now, spawner);
                    return;
                }
                self.logout(id, now); continue;
            }
            child.pump_control();
            let mut request = child.control_request(now);
            if request.is_err() {
                // A shell that exited closes its control endpoint too, and
                // its exit may not be due under try_wait's cadence yet: take
                // the final, undeferred look before choosing to end by force.
                if matches!(child.final_wait(), Ok(Some(_))) {
                    if self.begin_ending(id, now, &mut seat).is_err() {
                        self.fail_seat(now, spawner);
                        return;
                    }
                } else if id == self.active && self.pending_selection.is_some() {
                    self.fail_seat(now, spawner);
                    return;
                } else {
                    self.logout(id, now);
                }
                continue;
            }
            if let Ok(Some(ControlRequest::Foreground(bytes))) = &request {
                let ticks = crate::foreground::boot_ticks(now);
                let was_refused=session.terminal.input_refused();
                let graphical = session.foreground.graphical();
                let physical = if id == self.active {
                    seat.as_mut().map(|seat| &mut **seat as &mut dyn crate::foreground::PhysicalSeat)
                } else { None };
                let result = session.foreground.request_with_seat(bytes, child, Some(&mut session.terminal),
                    session.input.is_empty() && upstream_empty, &mut foreground_echo, ticks, physical);
                if result.is_err() {
                    if id == self.active && self.pending_selection.is_some() {
                        self.fail_seat(now, spawner);
                        return;
                    }
                    self.logout(id, now);
                    continue;
                }
                if graphical && !session.foreground.graphical() {
                    selection_ready |= id == self.active && self.pending_selection.is_some();
                    redraw = true;
                    interrupted_redraw |= std::mem::take(&mut session.graphics_interrupted);
                }
                if !was_refused && session.terminal.input_refused() { session.recovery.pause(); child.interrupt(); }
                request = Ok(None);
            }
            if matches!(request, Ok(Some(ControlRequest::ForegroundReleased))) {
                session.foreground.release(Some(&mut session.terminal), &mut foreground_echo);
                request = Ok(None);
            }
            if matches!(request, Ok(Some(ControlRequest::InputMode(1 | 2, _))))
                && !session.foreground.cooked()
            {
                self.logout(id, now);
                continue;
            }
            if let Ok(Some(request)) = request {
                let mut reply_status = 0;
                let reply = match request {
                    ControlRequest::Foreground(_) | ControlRequest::ForegroundReleased => unreachable!(),
                    ControlRequest::Network => Ok(spawner.network_status()),
                    ControlRequest::Passwd => {
                        if !self.enabled || !self.passphrase || self.enrolling {
                            Err("passwd: no local password available.\n".into())
                        } else if id != self.active || self.maintenance || self.pending_selection.is_some()
                            || start_pending || self.auth_pending.is_some() || self.escape.is_some() || self.logout_pending
                            || !session.foreground.cooked() || session.recovery.paused()
                            || !session.input.is_empty() || !upstream_empty || self.discard_password_tail
                            || !prompt_fits || !matches!(child.terminal_fifo_empty(), Ok(true))
                        {
                            Err("passwd: run at the active local prompt and wait for each question.\n".into())
                        } else if now < self.auth_after {
                            Err("passwd: wait before trying again.\n".into())
                        } else {
                            self.change = Some(password::Change::new());
                            self.emit(b"Current password (hidden, Ctrl-C cancels): ");
                            continue;
                        }
                    }
                    ControlRequest::Configuration(bytes)=>spawner.configuration_request(crate::config_owner::Origin{session:(id+1) as u64,generation:0,local:true},&bytes),
                    ControlRequest::InputMode(crate::control::INPUT_RESUME, _) => {
                        if !session.recovery.paused() && session.foreground.cooked() {
                            session
                                .terminal
                                .resume_ignored_interrupt(&mut foreground_echo);
                        }
                        self.remember(id, &foreground_echo);
                        continue;
                    }
                    ControlRequest::InputMode(mode, candidates) => {
                        if mode == 4 {
                            session.recovery.pause();
                            session.input.fill(0);
                            session.input.clear();
                            session.wake_pending = false;
                            session.terminal.reset_plain_lines();
                            if id == self.active { self.escape = None; self.logout_pending = false; }
                        } else if mode == 0 {
                            if session.recovery.paused() {
                                session.input.fill(0);
                                session.input.clear();
                                session.wake_pending = false;
                            }
                            session.recovery.acknowledge_pause();
                        } else if matches!(mode, 1 | 2) {
                            let was_paused = session.recovery.paused();
                            // Unpaused means the phase is already Open, where rearm() changes nothing.
                            if was_paused && upstream_empty && session.input.is_empty() && session.recovery.rearm() {
                                session.terminal.reset_plain_lines();
                            }
                        }
                        session.terminal.set_prompt_mode(if mode == 4 { 0 } else { mode });
                        if mode == 4 || session.recovery.paused() {
                            session.echo = LocalEcho::default();
                        } else if matches!(mode, 1 | 2) {
                            // The shell reads one line without read-ahead. If an
                            // application consumed the queued lines, don't replay
                            // them as commands at the next shell prompt.
                            if session.input.is_empty()
                                && session.echo.prompts.is_empty()
                                && let Some(end) =
                                    session.echo.pending.iter().rposition(|&b| b == b'\n')
                                && matches!(child.terminal_fifo_empty(), Ok(true))
                            {
                                foreground_echo.extend(session.echo.pending.drain(..=end));
                            }
                            let ahead = child
                                .queued_stdout()
                                .map(|queued| queued + session.terminal.prompt_bytes().len());
                            session.echo.arm(ahead, &mut foreground_echo);
                        }
                        session.terminal.set_command_candidates(&candidates);
                        session.terminal.enable_path_completion();
                        session.terminal.cancellation_notice(&mut foreground_echo);
                        reply_status = if (mode == 4 && session.recovery.paused()) || (mode == 0 && session.recovery.ready_to_rearm()) {
                            crate::control::INPUT_PAUSED
                        } else if session.recovery.paused() {
                            crate::control::INPUT_REFUSED
                        } else { 0 };
                        Ok(crate::plain_input::CAPABILITY.into())
                    }
                    ControlRequest::PromptText(text) => {
                        session.terminal.set_prompt_text(text);
                        Ok(String::new())
                    }
                    ControlRequest::PathAnswer(answer) => {
                        let held = session.terminal.complete_reply(answer, &mut foreground_echo);
                        self.remember(id, &foreground_echo);
                        if !held.is_empty() {
                            self.cooked_input(id, &held, &held, crate::foreground::boot_ticks(now));
                        }
                        continue;
                    }
                    ControlRequest::List => Ok(child.describe()),
                    ControlRequest::Clock(words) => {
                        if matches!(words.split_ascii_whitespace().next(), Some("set" | "sync")) {
                            let pid = child
                                .audit_pid()
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "unknown".into());
                            crate::oplog::line(format!(
                                "sshd: local console {} pid={pid}: clock request {words:?} from the enrolled session's shell",
                                id + 1
                            ));
                        }
                        spawner.clock_request(&words)
                    }
                    ControlRequest::Machine(words) => match crate::conn::machine_request(&words) {
                        Some(Ok(request)) => spawner.machine_request(request),
                        _ => Err("usage: shutdown [-h|-p|-r now] | reboot\n".into()),
                    },
                    // Session 0 names the local console in init's records.
                    ControlRequest::Service(bytes) => {
                        let (status, text) = spawner.service_request(0, &bytes);
                        reply_status = status;
                        Ok(text)
                    }
                };
                match reply {
                    Ok(text) => child.control_reply(reply_status, &text),
                    Err(text) => child.control_reply(1, &text),
                }
            }
            self.sync_foreground();
            self.remember(id, &foreground_echo);
            let s = &mut self.sessions[id];
            let child = s.child.as_mut().unwrap();
            let mut consumed_echo = Vec::new();
            let mut consumed_lines = None;
            if s.foreground.cooked() && !s.input.is_empty() && (!s.recovery.paused() || s.wake_pending) {
                match child.write_stdin(&s.input) {
                    Ok(Some(n)) if n > 0 => {
                        let queued = child.queued_stdout();
                        if s.echo.prompts.is_empty() && queued.is_some() {
                            let lines = s.input[..n].iter().filter(|&&b| b == b'\n').count();
                            consumed_lines = Some((lines, queued != Some(0)));
                        }
                        s.input.drain(..n);
                        if s.input.is_empty() {
                            s.wake_pending = false;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        s.input.fill(0);
                        s.input.clear();
                        child.close_stdin();
                    }
                }
            }
            if s.terminal.at_eof() && s.input.is_empty() {
                child.close_stdin();
            }
            // Drain a bounded amount per session so a flood cannot starve input.
            // The shown session reads only while its output fits (see QUEUE);
            // a hidden one keeps its bounded history and is never held back.
            let mut moved = 0;
            while moved < PASS_READ {
                let before = moved;
                for stderr in [false, true] {
                    if id == self.active && !self.output_room() {
                        break;
                    }
                    let mut bytes = [0; READ];
                    let child = self.sessions[id].child.as_mut().unwrap();
                    let count = if stderr {
                        child.read_stderr(&mut bytes)
                    } else {
                        child.read_stdout(&mut bytes)
                    };
                    if let Ok(Some(n)) = count {
                        let mut text = Vec::new();
                        let s = &mut self.sessions[id];
                        if stderr {
                            s.foreground.output(&bytes[..n], &mut text);
                        } else {
                            s.echo.stdout(&bytes[..n], &mut text, |bytes, text| s.foreground.output(bytes, text));
                        }
                        self.remember(id, &text);
                        moved += n;
                    }
                }
                if moved == before {
                    break;
                }
            }
            let s = &mut self.sessions[id];
            if let Some((lines, delayed)) = consumed_lines
                && (!delayed || s.echo.pending.back() == Some(&b'\n'))
                && s.echo.prompts.is_empty()
                && matches!(s.child.as_mut().unwrap().queued_stdout(), Some(0))
            {
                s.echo.release_consumed(&mut consumed_echo, lines);
            }
            self.remember(id, &consumed_echo);
            match self.sessions[id].child.as_mut().unwrap().try_wait() {
                Ok(None) => {}
                Ok(Some(_)) => {
                    if self.begin_ending(id, now, &mut seat).is_err() {
                        self.fail_seat(now, spawner);
                        return;
                    }
                }
                Err(_) if id == self.active && self.pending_selection.is_some() => {
                    self.fail_seat(now, spawner);
                    return;
                }
                Err(_) => self.logout(id, now),
            }
        }
        if selection_ready && self.finish_selection(now) {
            redraw = false;
        }
        if self.pending_selection.is_some() {
            return;
        }
        if let Some(seat) = seat.as_mut().filter(|seat| seat.active()) {
            let session = &mut self.sessions[self.active];
            if session.foreground.graphical() {
                if let Some(child) = session.child.as_mut() {
                    for _ in 0..8 {
                        match seat.edge() {
                            Ok(Some(edge)) if session.foreground.raw_edge(child, edge).is_ok() => {}
                            Ok(None) => break,
                            _ => {
                                if !child.interrupt() { child.terminate(); }
                                break;
                            }
                        }
                    }
                }
            } else if seat.retire().is_err() {
                self.logout(self.active, now);
            }
        }
        if redraw {
            self.redraw();
            if interrupted_redraw {
                // Presentation-only. A later history replay must not repeat
                // this witness, and mode 0 cannot synthesize a shell prompt.
                self.emit(b"LOCAL GRAPHICAL INTERRUPT RESTORED\r\n");
            }
        }
    }
    #[allow(dead_code)]
    fn auth_result<S: Spawner<Child = C>>(&mut self, id:usize, now:Instant, matches:bool, accepted:bool, spawner:&mut S) {
        self.emit(b"\r\n");
        if self.enrolling {
            if accepted {
                self.enrolling=false;
                self.passphrase=true;
                self.emit(b"Password saved. Sign in to continue.\r\n");
            } else if matches {
                self.enabled=false;
                self.emit(concat!(
                    "Could not verify that the password was saved.\r\n",
                    "Restart the machine. Follow any disk recovery prompts.\r\n",
                    "Sign in with the password you chose, or set a password if setup returns.\r\n",
                ).as_bytes());
            } else {
                self.emit(b"Passwords did not match.\r\n");
            }
            self.prompt();
            return;
        }
        if accepted {
            self.start_session(id, now, spawner);
        } else {
            let delay = self.failed_attempt(now);
            self.emit(
                format!("Authentication failed; retry in {delay}s.\r\n").as_bytes(),
            );
            self.prompt();
        }
    }

    fn failed_attempt(&mut self, now: Instant) -> u64 {
        self.auth_failures = self.auth_failures.saturating_add(1);
        let delay = (1u64 << self.auth_failures.min(5)).min(30);
        self.auth_after = now + Duration::from_secs(delay);
        delay
    }

    #[allow(dead_code)]
    pub fn checking_login(&self) -> bool {
        self.auth_pending.is_some() || self.change.as_ref().is_some_and(password::Change::deriving)
    }

    /// One server-loop pass over the console: typed bytes in, sessions
    /// polled, output shown.
    #[cfg(any(target_os = "absd", test))]
    pub fn pass<S: Spawner<Child = C>>(
        &mut self,
        now: Instant,
        mut verify: impl FnMut(Option<&[u8]>) -> Option<bool>,
        spawner: &mut S,
        console: &mut impl Console,
    ) {
        if self.seat_failed {
            return;
        }
        let mut bytes = [0; 128];
        // The bounded read waits a tick or two when the queue is empty, and this
        // runs in every pass of the server loop: with nothing typed it delayed
        // every session, pipe and network request by that much (#263). Read only
        // when there are bytes, an ended stream, or a queue that cannot be seen.
        let read = crate::pipe_read::worth_reading(console.info())
            .then(||console.read(&mut bytes).ok()).flatten();
        if self.discard_password_tail {
            bytes.fill(0);
            self.discard_password_tail = !console.info().is_ok_and(|info| info[0] == 0);
        } else if let Some(id) = self.auth_pending {
            // Ignore typeahead while the original seat is authenticating.
            // In particular it cannot select a different session.
            if let Some(accepted) = verify(None) {
                self.auth_pending = None;
                if id == self.active && self.enabled && !self.maintenance {
                    self.auth_result(id,now,true,accepted,spawner);
                }
            }
        } else if let Some(n) = read {
            self.input_step(&bytes[..n], now, |value|verify(Some(value)), spawner);
            if self.seat_failed {
                return;
            }
        }
        self.sync_foreground();
        self.retry_due(now, spawner);
        // Acquire the actual raw-input queue after the bounded read. Failure to
        // inspect it cannot authorize reopening a recovered input producer.
        let upstream_empty = console.info().is_ok_and(|info| info[0] == 0);
        self.poll_with_seat(now, spawner, upstream_empty, console.physical_seat());
        self.sync_foreground();
        self.output(|bytes| console.write(bytes));
    }
}

/// The console as one pass uses it: the raw-input queue's `pipe_info` words,
/// a one-tick read of that queue, and a one-tick write to the terminal.
#[cfg(any(target_os = "absd", test))]
pub trait Console {
    fn physical_seat(&mut self) -> Option<&mut dyn crate::foreground::PhysicalSeat> { None }
    fn info(&mut self) -> Result<[u64; 4], i64>;
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, i64>;
    fn write(&mut self, bytes: &[u8]) -> usize;
}

#[cfg(test)]
#[path = "local_console_tests.rs"]
mod tests;
