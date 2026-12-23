//! Init's bounded physical terminal relay. No filesystem or service RPCs.
#[path = "console_text.rs"]
mod console_text;
#[cfg(feature = "foreground-graphics")]
#[path = "local_graphics.rs"]
mod graphics;
#[path = "console_router.rs"]
mod router;
use absd_user::kernel_log as log;
use absd_user::{Console, Error, Pipe, RIGHT_READ, RIGHT_WRITE, close, duplicate};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};
#[path = "console_startup.rs"]
mod startup;
static STARTUP_CAPTURE_CLOSED: AtomicBool = AtomicBool::new(false);
#[path = "console_snapshot.rs"]
mod console_snapshot;
use console_snapshot::Snapshot;
use router::{Action, Relay, Router};

pub fn enabled() -> bool {
    matches!(option_env!("ABSD_LOCAL_CONSOLE"), Some("1"))
}

pub fn startup_capture_closed() -> bool {
    STARTUP_CAPTURE_CLOSED.load(Ordering::Relaxed)
}

pub fn claim(console: Console) -> Result<(), &'static str> {
    if enabled() {
        absd_user::set_console_presentation(console, true)
            .map_err(|_| "managed physical presentation refused")?;
    }
    Ok(())
}

/// The UI has ended; allow intentional terminal shutdown/reset diagnostics.
pub fn release(console: Console) {
    if enabled() && absd_user::set_console_presentation(console, false).is_err() {
        let _ = say(console, "init: physical presentation release refused\n");
    }
}

pub struct Terminal {
    reader: Pipe,
    writer: u64,
    router: Router,
    relay: Relay,
    snapshot: Snapshot,
    announce_maintenance: bool,
    startup: startup::Gate,
    #[cfg(all(absd_transport, feature = "fault-qualification"))]
    transport_fault: bool,
    #[cfg(feature = "foreground-graphics")]
    graphics: Option<graphics::Link>,
}
impl Terminal {
    pub fn new() -> Result<Self, &'static str> {
        Self::new_with(|| Pipe::create().map_err(|_| "local terminal pipe"))
    }
    pub fn new_with(
        create: impl FnOnce() -> Result<Pipe, &'static str>,
    ) -> Result<Self, &'static str> {
        // Framing cannot resume after intentionally omitted runtime bytes.
        if startup_capture_closed() {
            return Err("local startup capture already closed");
        }
        let both = create()?;
        let reader = duplicate(both.raw(), RIGHT_READ).map_err(|_| "local terminal reader")?;
        let writer = duplicate(both.raw(), RIGHT_WRITE).map_err(|_| "local terminal writer")?;
        close(both.raw()).map_err(|_| "local terminal split")?;
        Ok(Self {
            reader: Pipe::from_raw(reader),
            writer,
            router: Router::default(),
            relay: Relay::new(),
            snapshot: Snapshot::new(),
            announce_maintenance: false,
            startup: startup::Gate::new(),
            #[cfg(all(absd_transport, feature = "fault-qualification"))]
            transport_fault: false,
            #[cfg(feature = "foreground-graphics")]
            graphics: None,
        })
    }
    pub fn enable_graphics(
        &mut self,
        _split: impl FnMut() -> Result<(u64, u64), &'static str>,
    ) -> Result<(), &'static str> {
        #[cfg(feature = "foreground-graphics")]
        {
            self.graphics = Some(graphics::Link::open(_split)?);
        }
        Ok(())
    }

    pub fn graphics_grants(&self) -> [u64; 3] {
        #[cfg(feature = "foreground-graphics")]
        {
            self.graphics
                .as_ref()
                .map_or([0; 3], graphics::Link::grants)
        }
        #[cfg(not(feature = "foreground-graphics"))]
        {
            [0; 3]
        }
    }
    pub fn writer(&self) -> u64 {
        self.writer
    }
    pub fn spawned(&mut self) {
        let _ = close(self.writer);
        self.writer = 0;
        #[cfg(feature = "foreground-graphics")]
        if let Some(graphics) = self.graphics.as_mut() {
            graphics.spawned();
        }
    }
    pub fn capture_worker(&mut self, stream: usize, bytes: &[u8]) -> bool {
        self.startup.capture_worker(stream, bytes)
    }
    pub fn startup_ready(&self) -> bool {
        self.startup.ready()
    }
    pub fn startup_drained(&mut self, fsd_idle: bool) {
        self.startup.drained(fsd_idle);
        if self.startup.active() {
            STARTUP_CAPTURE_CLOSED.store(true, Ordering::Relaxed);
        }
    }
    #[cfg(feature = "foreground-graphics")]
    fn graphics_step(&mut self, console: Console) -> bool {
        let available = self.startup.active() && !self.router.maintenance && self.relay.count == 0;
        let Some(graphics) = self.graphics.as_mut() else {
            return false;
        };
        match graphics.step(available) {
            graphics::Step::Live => graphics.active(),
            graphics::Step::OrderlyClose => {
                self.graphics = None;
                false
            }
            graphics::Step::Failed(reason) => {
                self.graphics = None;
                let _ = say(console, "\n[local graphical custody channel closed: ");
                let _ = say(console, reason);
                let _ = say(console, "]\n");
                false
            }
        }
    }

    #[cfg(all(absd_transport, feature = "fault-qualification"))]
    pub fn take_transport_fault(&mut self) -> bool {
        core::mem::take(&mut self.transport_fault) && !self.router.maintenance
    }

    pub fn step(&mut self, console: Console, input: Pipe) {
        #[cfg(feature = "foreground-graphics")]
        let graphical = self.graphics_step(console);
        #[cfg(not(feature = "foreground-graphics"))]
        let graphical = false;
        let mut bytes = [0u8; 128];
        if let Ok(n) = console.read_timeout(&mut bytes, 1) {
            for &b in &bytes[..n] {
                match self.router.input_on_seat(b, absd_user::time(), graphical) {
                    Action::None => {}
                    Action::Forward(bytes, n) if self.startup.active() => {
                        self.relay.enqueue(&bytes[..n]);
                    }
                    Action::Forward(..) => {}
                    #[cfg(all(absd_transport, feature = "fault-qualification"))]
                    Action::TransportFault => self.transport_fault = self.startup.active(),
                    Action::Kernel => {
                        // The read-only escape stays available after captured
                        // publication is retired; it never revives that stream.
                        // No queued future input may cross the maintenance boundary.
                        foreground(console, false);
                        self.relay.enter_maintenance();
                        if !self.startup.active() {
                            self.relay.pending.fill(0);
                            self.relay.count = 0;
                        }
                        self.snapshot.restart();
                        self.announce_maintenance = true;
                    }
                    Action::Help => {
                        let _ = say(
                            console,
                            "\nConsole options. Press Ctrl-] before each choice.\n\
                             1 or 2: Switch consoles. l then Enter: Sign out.\n\
                             k: Show system diagnostics. r: Return to the local console.\n",
                        );
                    }
                    Action::Resume => {
                        if self.startup.active() {
                            self.relay.enqueue(&[0x1d, b'r']);
                        }
                    }
                }
            }
        }
        if self.relay.count > 0 && !self.relay.poisoned() {
            match input.info() {
                Ok(info) => self.relay.publish(
                    info.readers,
                    info.writers,
                    info.space.min(absd_user::MAX_WRITE as u64) as usize,
                    absd_user::MAX_WRITE,
                    |bytes| {
                        input.write_timeout(bytes, 1).map_err(|error| match error {
                            Error::Timeout => router::PublishError::Timeout,
                            _ => router::PublishError::Failed,
                        })
                    },
                ),
                Err(_) => self.relay.poison(),
            }
            if self.relay.poisoned() {
                let _ = say(
                    console,
                    "\n[local worker input stopped; kernel maintenance remains available]\n",
                );
            }
        }
        if self.relay.dropped > 0 {
            let mut line = absd_user::LineBuffer::new();
            let _ = writeln!(
                line,
                "\n[local input overrun: {} bytes dropped]",
                self.relay.dropped
            );
            let _ = write_lines(console, line.as_bytes());
            self.relay.dropped = 0;
        }
        if self.startup.active() {
            // Input above is relayed first in every pass. The console write is
            // the kernel's bounded write; nothing here waits on sshd, which
            // waits on this pipe (no cycle). Bytes left in the pipe hold sshd,
            // and through it the program, back: they are not discarded.
            let (reader, maintenance) = (self.reader, self.router.maintenance);
            router::drain_output(
                |buffer, first| {
                    if !first && !reader.info().is_ok_and(|info| info.available > 0) {
                        return 0;
                    }
                    reader.read_timeout(buffer, 1).unwrap_or(0)
                },
                |bytes| {
                    if !maintenance {
                        render(console, bytes);
                    }
                },
            );
        }
        if self.router.maintenance && !graphical {
            let _ = super::console_lines::boundary(console);
            if core::mem::take(&mut self.announce_maintenance) {
                let _ = say(
                    console,
                    "\nABSD kernel maintenance (read-only; no filesystem/network required)\nCtrl-] r returns to local login. Ctrl-] k restarts snapshot.\n",
                );
            }
            kernel_snapshot(console, &mut self.snapshot, true);
        }
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        self.relay.pending.fill(0);
        let _ = close(self.reader.raw());
        if self.writer != 0 {
            let _ = close(self.writer);
        }
    }
}

// Bytes 0x11 and 0x13 are private to the init-owned presenter pipe.
// The presenter excludes them from ordinary output and history replay.
fn render(console: Console, bytes: &[u8]) {
    let mut start = 0;
    for (i, &byte) in bytes.iter().enumerate() {
        if matches!(byte, 0x11 | 0x13) {
            let _ = console.write_all(&bytes[start..i]);
            foreground(console, byte == 0x11);
            start = i + 1;
        }
    }
    let _ = console.write_all(&bytes[start..]);
}

/// The managed screen moves down on LF without returning to column zero.
pub fn write_lines(console: Console, bytes: &[u8]) -> Result<(), Error> {
    for piece in bytes.split_inclusive(|&b| b == b'\n') {
        if let Some(text) = piece.strip_suffix(b"\n") {
            console.write_all(text)?;
            console.write_all(b"\r\n")?;
        } else {
            console.write_all(piece)?;
        }
    }
    Ok(())
}

fn say(console: Console, text: &str) -> Result<(), Error> {
    write_lines(console, text.as_bytes())
}

fn foreground(console: Console, active: bool) {
    if absd_user::set_console_foreground(console, active).is_err() {
        let _ = say(console, "\ninit: local foreground presentation refused\n");
    }
}

fn disk_problem(record: &[u8]) -> bool {
    let disk = [&b" driver=ahci "[..], b" driver=nvme "];
    record.starts_with(b"BLOCK PARTITION REFUSED ")
        || record.starts_with(b"DMA CONTAIN REFUSED ")
            && disk
                .iter()
                .any(|name| record.windows(name.len()).any(|w| w == *name))
}

/// Read only through init's inherited Diagnostics grant. Display writes bypass
/// the retained log, so rendering cannot recursively generate its own input.
fn kernel_snapshot(console: Console, snapshot: &mut Snapshot, requested: bool) {
    snapshot.step(
        |cursor| log::read_decoded(0, cursor),
        |bytes| {
            if requested {
                let _ = write_lines(console, bytes);
            } else {
                for chunk in bytes.chunks(absd_user::MAX_WRITE) {
                    if console.write_diagnostic(chunk) != Ok(chunk.len()) {
                        break;
                    }
                }
                // Serial has the whole log. The screen gets what stopped the disk.
                if disk_problem(bytes) {
                    let _ = say(console, "Disk problem: ");
                    let _ = write_lines(console, bytes);
                    let _ = say(console, "\n");
                }
            }
        },
    );
}

/// Before readiness or after recovery-budget exhaustion, retain this visible
/// route. This grants no shell, stop or restart authority.
pub fn hold(console: Console, reason: &str, storage_notice: Option<&str>) -> ! {
    hold_start(console);
    let _ = say(console, "\nABSD LOCAL MAINTENANCE: service failure: ");
    let _ = say(console, reason);
    let _ = say(
        console,
        if storage_notice.is_some() {
            "\nServices have stopped.\nPress Ctrl-] k to view kernel diagnostics.\n"
        } else {
            "\nServices have stopped. Restart the computer to bring them back.\nPress Ctrl-] k to view kernel diagnostics.\n"
        },
    );
    if let Some(notice) = storage_notice {
        let _ = say(console, notice);
    }
    // Keep the inspector's end state on screen until diagnostics are
    // explicitly requested. For a failure with no inspector, show them now.
    hold_loop(console, storage_notice.is_none())
}

/// The hold after an operator's deliberate `exit` from read-only
/// inspection: the notice alone says what happened and what to do next,
/// without the service-failure lines meant for an unexpected end.
pub fn hold_after_exit(console: Console, notice: &str) -> ! {
    hold_start(console);
    let _ = say(console, "\nPress Ctrl-] k to view kernel diagnostics.\n");
    let _ = say(console, notice);
    hold_loop(console, false)
}

fn hold_start(console: Console) {
    let _ = super::console_lines::boundary(console);
    if let Err(error) = claim(console) {
        let _ = say(console, error);
        let _ = say(console, "\n");
    }
    foreground(console, false);
}

fn hold_loop(console: Console, show_snapshot: bool) -> ! {
    let mut snapshot = Snapshot::new();
    let mut requested = false;
    let mut router = Router::default();
    router.maintenance = true;
    loop {
        let mut bytes = [0u8; 128];
        if let Ok(n) = console.read_timeout(&mut bytes, 20) {
            for &b in &bytes[..n] {
                if router.input(b, absd_user::time()) == Action::Kernel {
                    snapshot.restart();
                    requested = true;
                }
            }
        }
        if requested || show_snapshot {
            kernel_snapshot(console, &mut snapshot, requested);
        }
    }
}

pub enum Recovery {
    Resume,
    Shutdown,
}

/// Only before ordinary service, after the read-only check child has exited.
/// A retry starts a new consent window. Neither a late line nor the tail of
/// the read that changed prompts can authorize a writable start.
pub fn confirm_recovery(console: Console) -> Result<Recovery, &'static str> {
    const TIMEOUT: u64 = 60_000;
    const PROMPT: &str = concat!(
        "\r\nABSD LOCAL MAINTENANCE: interrupted shutdown.\r\n",
        "The latest committed filesystem passed validation.\r\n",
        "Unsynced changes may be lost.\r\n",
        "Type recover and press Enter within 60 seconds to resume.\r\n",
        "If time runs out, nothing is written. At diagnostics, type retry to try again.\r\n",
        "Type stop or wait for read-only diagnostics, retry or shutdown.\r\n",
        "recovery> ",
    );
    const MENU: &str = concat!(
        "Read-only kernel diagnostics. The disk still needs recovery.\r\n",
        "Type log for kernel messages, more for the next page,\r\n",
        "retry to return to recovery, or shutdown to switch off.\r\n",
        "To resume, type retry, then recover.\r\n",
        "diagnostics> ",
    );
    let show = |text: &str| {
        console
            .write_str(text)
            .map_err(|_| "recovery display unavailable")
    };
    show(PROMPT)?;
    let mut start = Some(absd_user::time());
    let mut snapshot = Snapshot::new();
    let mut router = Router::default();
    let mut line = [0u8; 9];
    let mut len = 0;
    'read: loop {
        let mut bytes = [0u8; 32];
        let remaining = start.map_or(100, |t| {
            TIMEOUT.saturating_sub(absd_user::time().wrapping_sub(t))
        });
        // Zero would wait indefinitely. Check again after the read, before
        // processing even a complete line returned at the deadline.
        let input = if remaining == 0 {
            Err(Error::Timeout)
        } else {
            console.read_timeout(&mut bytes, remaining.min(100))
        };
        if remaining == 0 || start.is_some_and(|t| absd_user::time().wrapping_sub(t) >= TIMEOUT) {
            start = None;
            len = 0;
            show("\r\nRecovery timed out. No writes.\r\n")?;
            show(MENU)?;
            continue;
        }
        let n = match input {
            Ok(n) => n,
            Err(Error::Timeout) => continue,
            Err(_) => return Err("recovery input unavailable"),
        };
        for &byte in &bytes[..n] {
            if start.is_none() {
                match router.input(byte, absd_user::time()) {
                    Action::Kernel => {
                        len = 0;
                        show("\r\n")?;
                        snapshot.restart();
                        kernel_snapshot(console, &mut snapshot, true);
                        router = Router::default();
                        show("\r\ndiagnostics> ")?;
                        continue;
                    }
                    Action::Forward(_, 1) => {}
                    _ => {
                        len = 0;
                        continue;
                    }
                }
            }
            match byte {
                b'\r' | b'\n' => {
                    let command = &line[..len];
                    len = 0;
                    if command.is_empty() {
                        continue;
                    }
                    show("\r\n")?;
                    // Echo can block. Never turn an expired line into consent.
                    if start.is_some_and(|t| absd_user::time().wrapping_sub(t) >= TIMEOUT) {
                        continue 'read;
                    }
                    match (start.is_some(), command) {
                        (true, b"recover") => return Ok(Recovery::Resume),
                        (true, b"stop") => {
                            start = None;
                            show("Recovery stopped. No writes.\r\n")?;
                            show(MENU)?;
                            continue 'read;
                        }
                        (true, _) => show("Type recover or stop, then Enter.\r\nrecovery> ")?,
                        (false, b"retry") => {
                            show(PROMPT)?;
                            start = Some(absd_user::time());
                            continue 'read;
                        }
                        (false, b"shutdown") => {
                            show("The disk still needs recovery.\r\n")?;
                            return Ok(Recovery::Shutdown);
                        }
                        (false, b"log" | b"more") => {
                            if command == b"log" {
                                snapshot.restart();
                            }
                            kernel_snapshot(console, &mut snapshot, true);
                            show("\r\ndiagnostics> ")?;
                        }
                        (false, _) => show(MENU)?,
                    }
                }
                8 | 127 => {
                    if len > 0 && len < line.len() {
                        len -= 1;
                        show("\x08 \x08")?;
                    }
                }
                _ if len < line.len() => {
                    line[len] = byte;
                    len += 1;
                    // Never interpret terminal controls supplied as input.
                    show(if byte.is_ascii_graphic() {
                        core::str::from_utf8(&line[len - 1..len]).unwrap_or("?")
                    } else {
                        "?"
                    })?;
                }
                _ => {}
            }
        }
    }
}

pub struct RecoveryInput(pub [u8; 128]);
impl Drop for RecoveryInput {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe {
                core::ptr::write_volatile(b, 0);
            }
        }
    }
}

pub fn rescue_line(
    console: Console,
    buf: &mut [u8; 128],
    hidden: bool,
) -> Result<&[u8], &'static str> {
    let mut n = 0;
    let mut input = RecoveryInput([0; 128]);
    loop {
        let count = console
            .read_timeout(&mut input.0, 120_000)
            .map_err(|_| "rescue input unavailable")?;
        if count == 0 {
            return Err("rescue input ended");
        }
        for &c in &input.0[..count] {
            match c {
                3 | 27 => return Ok(&[]),
                10 | 13 => {
                    console.write_str("\r\n").map_err(|_| "rescue display")?;
                    return Ok(&buf[..n]);
                }
                8 | 127 if n > 0 => {
                    n -= 1;
                    buf[n] = 0;
                    if !hidden {
                        let _ = console.write_str("\x08 \x08");
                    }
                }
                32..=126 => {
                    if n == buf.len() {
                        return Err("recovery line too long");
                    }
                    buf[n] = c;
                    if !hidden {
                        let _ = console.write_str(core::str::from_utf8(&buf[n..=n]).unwrap());
                    }
                    n += 1;
                }
                _ => {}
            }
        }
    }
}
