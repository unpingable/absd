//! Transport-neutral session construction, custody, and control types.

use std::io;
use std::time::{Duration, Instant};

use crate::tty::Terminal;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigurationReplyRetirement {
    Wait,
    Graceful,
    Abort,
}

/// What a session asks to run.
#[derive(Clone, Debug)]
pub enum Command {
    Shell,
    Exec(String),
    Sftp,
}

/// How a session's child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Exited with a status (reported as `exit-status`).
    Code(u32),
    /// Faulted, with the kernel's facts: reported on stderr in absd-sh's
    /// words, then `exit-status` 128 as absd-sh gives it.
    Fault(crate::fault::Fault),
    /// Ended without a status or a fault record (a reclaimed or forced
    /// child): no `exit-status` is sent, so the client reports a lost status.
    Abnormal,
}

/// absd-sh's status for a child that ended without an exit code
/// (`STATUS_ABNORMAL`): ABSD has no signals, so there is no 128+n.
pub const FAULT_STATUS: u32 = 128;

impl Exit {
    /// The `exit-status` sent to the client; none for an abnormal end.
    pub fn status(self) -> Option<u32> {
        match self {
            Exit::Code(code) => Some(code),
            Exit::Fault(_) => Some(FAULT_STATUS),
            Exit::Abnormal => None,
        }
    }
}

/// A session child's end from its exit code and the kernel's fault facts.
// Unused in the Linux host build; used on ABSD.
#[allow(dead_code)]
pub fn exit_of(code: Option<i32>, fault: Option<crate::fault::Fault>) -> Exit {
    match (code, fault) {
        (Some(code), _) => Exit::Code(code as u32),
        (None, Some(fault)) => Exit::Fault(fault),
        (None, None) => Exit::Abnormal,
    }
}

/// The name a fault report gives a session's program when the spawner
/// cannot say which argv[0] it runs.
pub fn program_name(command: &Command) -> String {
    match command {
        Command::Shell => "shell".into(),
        Command::Sftp => "sftp".into(),
        Command::Exec(line) => line.split_ascii_whitespace().next().unwrap_or("").into(),
    }
}

/// Diagnostic cause only; both cases keep the existing transport cleanup.
#[derive(Clone, Copy)]
pub enum InputClose {
    Eof,
    Failure,
}

/// A running session child. Reads and writes never block: `Ok(None)` means
/// "not now". `Ok(Some(0))` from a read is end of stream.
pub trait SessionChild {
    fn read_stdout(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;
    fn read_stderr(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;
    fn write_stdin(&mut self, buf: &[u8]) -> io::Result<Option<usize>>;
    fn close_stdin(&mut self);
    fn try_wait(&mut self) -> io::Result<Option<Exit>>;
    /// The last status query before the child is ended by force: no
    /// polling cadence may defer it, so an exit that already happened is
    /// reported rather than lost.
    fn final_wait(&mut self) -> io::Result<Option<Exit>> {
        self.try_wait()
    }
    /// Ends the child and reclaims it (client gone mid-command, idle
    /// timeout, shutdown grace over). A child holding a session control
    /// channel is told `END` and given a bounded time to end its own
    /// commands and exit before it is killed (the backend finishes that
    /// after the call returns); any other child is killed now.
    fn terminate(&mut self);
    /// Whether cancellation belongs to a shell controller's pause/prompt
    /// handshake. This is ownership, not success of an interrupt send; a
    /// controller pending retirement after channel loss still owns its fence.
    fn has_input_controller(&self) -> bool { false }
    /// ^C on this session's terminal, for a child that ends its own
    /// commands (a shell holding a session control channel, `control.rs`).
    /// `false`: it has no such channel.
    fn interrupt(&mut self) -> bool {
        false
    }
    /// Moves what waits on the control channel; whether anything moved.
    fn pump_control(&mut self) -> bool {
        false
    }
    /// A request the child made on its control channel, if one is whole.
    /// `Err` when the channel just ended (closed or malformed).
    fn control_request(&mut self, _now: Instant) -> Result<Option<ControlRequest>, String> {
        Ok(None)
    }
    /// Answers the child's request on its control channel.
    fn control_reply(&mut self, _status: u8, _text: &str) {}

    fn path_query(&mut self, _query: &crate::tty::completion::Query) -> bool { false }
    /// Publish a client-reported resize for this session's commands.
    fn terminal_changed(&mut self, _terminal: &Terminal) -> io::Result<()> { Ok(()) }
    /// The processes of this session the backend can name, and what it can
    /// only count, for the session's own listing.
    fn describe(&mut self) -> String {
        String::new()
    }
    /// The boot-local process incarnation already owned by this backend.
    fn audit_pid(&self) -> Option<u64> { None }
    /// Actual per-stream source observation, independent of terminal size.
    fn foreground_provenance(&self) -> crate::keyboard_wire::Provenance {
        crate::keyboard_wire::Provenance { stdin: crate::keyboard_wire::InputKind::Stream, stdout_terminal: false, stderr_terminal: false }
    }
    /// Nondestructive observation of this session's original terminal FIFO.
    fn terminal_fifo_empty(&self) -> io::Result<bool> { Err(io::ErrorKind::Unsupported.into()) }
    /// All framed bytes queued/in flight, and immediate writable pipe room.
    fn foreground_outstanding(&self) -> io::Result<(usize, usize)> { Err(io::ErrorKind::Unsupported.into()) }
    /// Accept one complete restricted frame without waiting. Keys must retain control headroom.
    fn foreground_event(&mut self, _bytes: &[u8], _key: bool) -> io::Result<bool> { Err(io::ErrorKind::Unsupported.into()) }
    /// Pipe handles whose readability can advance this child's owner.
    #[cfg_attr(not(target_os = "absd"), allow(dead_code))]
    fn readiness_handles(&self) -> Vec<u64> { Vec::new() }

}

/// What a session's shell may ask the worker on its control channel (only the
/// ABSD backend gives one).
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlRequest {
    /// The words of a `shutdown` or `reboot` command.
    Machine(String),
    Passwd,
    Network,
    Clock(String),
    /// This session's processes.
    List,
    InputMode(u8, Vec<String>),
    PathAnswer(crate::tty::completion::Answer),
    PromptText(String),
    Configuration(Vec<u8>),
    Foreground(Vec<u8>),
    /// A direct child closed its foreground endpoint cleanly. Its keyboard
    /// lease ends; the child, its output and its exit status do not.
    ForegroundReleased,
    /// An operator service-control frame (`service_request.rs`), relayed to
    /// init, which decides.
    Service(Vec<u8>),
}

/// What an operator asks of the machine from a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineRequest {
    Halt,
    Restart,
}

impl MachineRequest {
    pub fn word(self) -> &'static str {
        match self {
            MachineRequest::Halt => "halt",
            MachineRequest::Restart => "restart",
        }
    }
}

/// `Some(Ok(request))` for a machine request, `Some(Err(usage))` for one
/// of its words with other arguments, `None` for any other command.
pub fn machine_request(command: &str) -> Option<Result<MachineRequest, String>> {
    let words: Vec<&str> = command.split_ascii_whitespace().collect();
    match words.as_slice() {
        ["shutdown"] | ["shutdown", "now"] | ["shutdown", "-h" | "-p", "now"] => {
            Some(Ok(MachineRequest::Halt))
        }
        ["reboot"] | ["shutdown", "-r", "now"] => Some(Ok(MachineRequest::Restart)),
        ["shutdown" | "reboot", ..] => Some(Err(
            format!("usage: shutdown [-h|-p|-r now] | reboot (this {} takes no other form)\n", crate::presentation::NOUN),
        )),
        _ => None,
    }
}

/// #234: what cancelling an admitted start achieved, as the client is
/// told. Cancel initiates retirement; only `Retired` is evidence of it.
// Constructed on ABSD and by the host tests; the Linux backend only starts synchronously.
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancelled {
    /// Retired: nothing was started, or the partial child was aborted and
    /// what it held released, on the owner's evidence.
    Retired,
    /// Retirement is under way and continues after the session ends.
    Pending,
    /// A file-server request is unanswered past its deadline: whether its
    /// effect happened is not known; new starts are refused until it is.
    Uncertain,
}

/// A session start that was admitted and is still being constructed. The
/// owner advances it outside any one connection; dropping it cancels.
pub trait PendingStart<C> {
    /// `None` while pending; `Some(Ok)` the child; `Some(Err)` refused
    /// after admission. Never waits.
    fn poll(&mut self) -> Option<io::Result<C>>;
    /// Initiate retirement (idempotent). Never waits.
    fn cancel(&mut self) -> Cancelled;
}

/// [`Spawner::start`]: the child now, or a start that completes later.
// Constructed on ABSD and by the host tests; the Linux backend only starts synchronously.
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub enum Start<C> {
    Ready(C),
    Pending(Box<dyn PendingStart<C>>),
}

pub trait Spawner {
    type Child: SessionChild;
    /// Recheck configuration admission before an accepted connection can
    /// authenticate. Already authenticated independent sessions keep authority.
    fn configuration_authentication_allowed(&self) -> bool { true }
    /// The installed ABSD identity, already checked against the file
    /// server before listening. The Linux reference backend has none.
    fn release_id(&self) -> Option<&str> {
        None
    }
    /// The program `spawn` runs for `command`, named in a fault report.
    fn program(&self, command: &Command) -> String {
        program_name(command)
    }
    /// An authenticated operator's machine request. `Ok` carries the text
    /// the requesting session prints before it ends with status 0; `Err`
    /// the refusal it prints before status 1.
    fn machine_request(&mut self, request: MachineRequest) -> Result<String, String>;
    fn clock_request(&mut self,_words:&str)->Result<String,String>{Err("clock: no clock owner in this backend\n".into())}
    /// Starts `command`. On a `terminal` (PTY) session the child's stdout
    /// and stderr are one pipe, as they are one screen: `read_stderr` then
    /// only ever reports end of stream.
    fn spawn(&mut self, _command: &Command, _terminal: Option<&Terminal>) -> io::Result<Self::Child> {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "missing authenticated session context"))
    }
    /// Starts `command` without holding the caller's loop: a backend whose
    /// construction waits returns `Start::Pending` once it is admitted. An
    /// immediate refusal is `Err`, as from `spawn`.
    fn start(&mut self, command: &Command, terminal: Option<&Terminal>, session: crate::conn::RemoteSession) -> io::Result<Start<Self::Child>> {
        crate::launch::Source::Remote(session).prepare(command, crate::launch::Profile::default(), |_| {
            self.spawn(command, terminal).map(Start::Ready)
        })
    }
    /// A managed physical login uses the local partition, never a remote slot.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn spawn_local(&mut self, command: &Command, terminal: Option<&Terminal>) -> io::Result<Self::Child> {
        self.spawn(command, terminal)
    }
    /// The local console gave up a start that was refused as busy
    /// (`local_console::StartBusy`): it no longer holds the next turn.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    fn cancel_local_start(&mut self) {}
    fn network_status(&self) -> String { "Network status unavailable.\n".into() }
    fn configuration_request(&mut self,_origin:crate::config_owner::Origin,_bytes:&[u8])->Result<String,String>{Err("configuration administration is unavailable in this backend".into())}
    /// An authenticated session's service-control request: the exit status
    /// and text the shell prints (0 answered or dispatched, 1 refused, 3
    /// outcome unknown). Only the backend whose init gave it a service
    /// channel relays; it decides nothing itself.
    fn service_request(&mut self, _session: u64, _bytes: &[u8]) -> (u8, String) {
        (1, "svc: service control is unavailable in this backend\n".into())
    }

}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// From connection start until authentication succeeds.
    pub auth_timeout: Duration,
    /// Without traffic or child output, while no foreground command runs.
    pub idle_timeout: Duration,
    /// Rejected authentication requests before the connection is dropped.
    pub max_auth_failures: u32,
}
