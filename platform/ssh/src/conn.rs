//! One SSH connection: sunset's sans-IO `Runner` plus at most one session
//! channel bridged to one child process. Platform-independent; the caller
//! moves bytes between the network and `push_input`/`output`, and calls
//! `pump` whenever anything may have changed.
//!
//! Session policy: one authenticated operator identity, one session channel
//! per connection, `shell` or `exec`, optionally after `pty-req`, or the
//! non-PTY `sftp` subsystem (no environment or forwarding). A PTY session's bytes pass
//! through the line discipline in `tty`. When the child's stdout and stderr have ended and it has
//! exited, the server sends channel EOF, `exit-status`, and close, in that
//! order. Client EOF closes the child's stdin once everything received
//! before it has been delivered.
//!
//! Machine requests: an `exec` of exactly `shutdown` (or `shutdown now`,
//! `shutdown -h now`, `shutdown -p now`) or `reboot` (or `shutdown -r
//! now`) from the authenticated operator starts no program; it is handed
//! to the backend (`Spawner::machine_request`), which decides. Other
//! arguments to those words are refused with status 2.
//!
//! Session control: a backend may give a session's shell a control
//! channel (`control.rs`). Then ^C on the terminal is told to the shell,
//! which ends its own running command, and the shell's `shutdown`,
//! `reboot`, and `ps` come to sshd there: a machine request is decided as
//! the `exec` above, a listing covers the asking session only. Ending a
//! session (`SessionChild::terminate`) goes through the same channel: the
//! backend tells the shell first and kills it only if it has not ended its
//! commands and exited within a bound.

use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::tty::{self, LineDiscipline, Terminal};
use sunset::{ChanData, ChanFail};
#[cfg(not(target_os="absd"))]
use sunset::{ChanHandle, Event, PubKey, Runner, ServEvent, SignKey};
#[cfg(target_os="absd")]
use crate::split::{ChanHandle,Event,ServEvent,Remote as ServerRunner};

mod session_context;
use session_context::ConnectionIncarnation;
pub use session_context::RemoteSession;

#[cfg(not(target_os="absd"))]
pub type ServerRunner = Runner<'static, sunset::Server>;

#[cfg(any(target_os = "absd", test))]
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

fn subsystem_admitted(name: &str, terminal: bool, started: bool) -> bool {
    name == "sftp" && !terminal && !started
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
pub(crate) fn program_name(command: &Command) -> String {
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

enum ProtocolProgress {
    Running(bool),
    Closed,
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

    fn path_query(&mut self, _query: &tty::completion::Query) -> bool { false }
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
    /// Bytes ahead of a prompt the shell will write after our control reply.
    /// None means the queue depth could not be observed.
    fn queued_stdout(&self) -> Option<usize> {
        None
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

/// What a session's shell may ask sshd on its control channel (only the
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
    PathAnswer(tty::completion::Answer),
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
            "usage: shutdown [-h|-p|-r now] | reboot (this sshd takes no other form)\n".into(),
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

/// Cancel a pending start without a client report; whether there was one.
fn retire<C>(pending: &mut Option<Admitted<C>>, prefix: &str, why: &str) -> bool {
    let Some(mut admitted) = pending.take() else { return false };
    let outcome = admitted.job.cancel();
    info!("{prefix} pending start cancelled ({why}): {outcome:?}");
    true
}

/// A pending start and what its completion installs.
struct Admitted<C> {
    job: Box<dyn PendingStart<C>>,
    command: Command,
    /// The terminal size the child is constructed with.
    size: Option<(u32, u32)>,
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
    fn start(&mut self, command: &Command, terminal: Option<&Terminal>, session: RemoteSession) -> io::Result<Start<Self::Child>> {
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

pub struct Identity<'k> {
    #[cfg(not(target_os="absd"))]
    pub host_key: &'k SignKey,
    pub authorized: &'k [[u8; 32]],
}

struct Session<C> {
    chan: Option<ChanHandle>,
    child: Option<C>,
    /// #234: an admitted start still being constructed.
    pending: Option<Admitted<C>>,
    /// Client data read from the channel, not yet taken by the child.
    stdin: Vec<u8>,
    input_paused: bool,
    /// A controlled shell is waiting for prompt/recovery input, not a command.
    shell_waiting: bool,
    /// Prompt mode, candidates and bytes drained while waiting for earlier PTY output.
    pending_prompt: Option<(u8, usize, Vec<String>)>,
    foreground: crate::foreground::Foreground,
    record_write: tty::paste::RecordWrite,
    stdin_closed: bool,
    configuration_reply_draining: bool,
    out_eof: bool,
    err_eof: bool,
    exit: Option<Exit>,
    sent_eof: bool,
    sent_status: bool,
    sent_close: bool,
    /// An `exec` whose program could not be started, reported as a shell
    /// would: this message on stderr, then exit status 127 (not found) or
    /// 126 (not started).
    refusal: Option<Vec<u8>>,
    /// The terminal, once `pty-req` was accepted.
    tty: Option<LineDiscipline>,
    terminal: Option<Terminal>,
    /// Echo of the client's keystrokes, not yet sent.
    echo: Vec<u8>,
    /// Login banner, sent before terminal echo or child output.
    banner: Vec<u8>,
    /// Direct child rather than shell, including SFTP for terminal handling.
    /// Idle policy additionally distinguishes a subsystem below.
    exec: bool,
    /// A request/response subsystem uses traffic-based idle expiration.
    subsystem: bool,
    /// A reply sshd itself gives on stdout (a machine request's answer),
    /// sent like `refusal`.
    reply: Option<Vec<u8>>,
    /// The system-shutdown notice, not yet sent.
    notice: Vec<u8>,
    /// The session program's name, for a fault report.
    program: String,
    /// A faulted child's report has been queued on `notice`.
    fault_reported: bool,
    /// The system is going down: the child's stdin closes once what the
    /// client sent before is delivered.
    shutting_down: bool,
}

impl<C: SessionChild> Session<C> {
    /// A cancellation count still pending when the session ends is shown
    /// after the child's last output and before EOF (the orderly end waits
    /// for the echo to drain), and logged. Returns the count.
    fn end_cancellation_notice(&mut self, prefix: &str) -> u64 {
        if self.exit.is_none() || !self.out_eof || !self.err_eof {
            return 0;
        }
        let Some(tty) = self.tty.as_mut() else { return 0 };
        let count = tty.session_end_notice(&mut self.echo);
        if count != 0 {
            crate::oplog::info(format!("{prefix} terminal: {count} typed bytes discarded while input was cancelled; session ended before input resumed"));
        }
        count
    }

    /// #234: cancel an admitted start and tell the client exactly what is
    /// known about its retirement. The session then ends (status 130).
    fn cancel_pending(&mut self, prefix: &str, why: &str) {
        let Some(mut admitted) = self.pending.take() else { return };
        let outcome = admitted.job.cancel();
        let text = match outcome {
            Cancelled::Retired => "sshd: session start cancelled\n",
            Cancelled::Pending => "sshd: session start cancelled; its retirement is in progress\n",
            Cancelled::Uncertain => "sshd: session start cancelled; outcome uncertain: the file server has not answered\n",
        };
        info!("{prefix} pending start cancelled ({why}): {outcome:?}");
        self.stdin.clear();
        self.refusal = Some(if self.tty.is_some() {
            let mut out = Vec::new();
            tty::output(text.as_bytes(), &mut out);
            out
        } else {
            text.as_bytes().to_vec()
        });
        self.exit = Some(Exit::Code(130));
        self.out_eof = true;
    }

    /// Cancel without a client report (the session is ending anyway).
    fn retire_pending(&mut self, prefix: &str, why: &str) -> bool {
        retire(&mut self.pending, prefix, why)
    }

    fn fault_report_done(&self) -> bool {
        self.fault_reported || !matches!(self.exit, Some(Exit::Fault(_)))
    }

    /// Queue a faulted child's report once its own output is all sent:
    /// absd-sh's line on stderr (the screen on a PTY), before EOF and
    /// `exit-status`. The address goes only to this session's client.
    fn queue_fault_report(&mut self) -> bool {
        let Some(Exit::Fault(fault)) = self.exit else { return false };
        if self.fault_reported || !(self.out_eof && self.err_eof) {
            return false;
        }
        self.fault_reported = true;
        let text = format!(
            "sshd: {}: fault: {}\n",
            self.program,
            crate::fault::describe(crate::fault::Arch::NATIVE, &fault)
        );
        if self.tty.is_some() {
            tty::output(text.as_bytes(), &mut self.notice);
        } else {
            self.notice.extend_from_slice(text.as_bytes());
        }
        true
    }

    /// Actual PTY event handling, shared by channel bytes and channel EOF.
    fn terminal_input(&mut self, bytes: Option<&[u8]>, prefix: &str, now: u64) -> tty::Events {
        let Some(tty) = self.tty.as_mut() else { return tty::Events::default(); };
        if let Some(child) = self.child.as_mut()
            && self.foreground.input(child, tty, bytes.unwrap_or(&[]), &mut self.echo, now) {
                if bytes.is_none() { self.foreground.end(Some(tty), &mut self.echo); child.terminate(); self.exit = Some(Exit::Abnormal); }
                return tty::Events::default();
            }
        tty.pending_source_bytes(self.stdin.len());
        let was_refused = tty.input_refused();
        let padding = self.record_write.cancel_padding(&self.stdin);
        let event = match bytes {
            Some(bytes) => tty.input_with_completion(bytes, &mut self.stdin, &mut self.echo,
                |query| self.child.as_mut().is_some_and(|child| child.path_query(query))),
            None => tty.finish_input(&mut self.stdin, &mut self.echo),
        };
        if event.interrupt && !self.foreground.cooked() { self.foreground.restore_local(tty, &mut self.echo, now); }
        if event.interrupt {
            let wake = !self.stdin.is_empty();
            self.stdin.clear();
            if let Some((header, count)) = padding {
                self.stdin.extend_from_slice(&header);
                self.stdin.resize(header.len() + count, b'\n');
            }
            if wake { self.stdin.push(b'\n'); }
        }
        if event.interrupt && self.exit.is_none()
            && let Some(child) = self.child.as_mut() {
                let input_controller = child.has_input_controller();
                if child.interrupt() {
                    info!("{} interrupt: told the shell", prefix);
                } else if self.exec && event.application_interrupt {
                    child.terminate();
                    self.exit = Some(Exit::Abnormal);
                    info!("{} interrupt: exec application ended", prefix);
                } else if self.exec && tty.input_refused() {
                    // No controlled shell can acknowledge this pause. This
                    // single-threaded producer owns it and can confirm it
                    // directly; already consumed application data is not undone.
                    self.input_paused = true;
                    tty.set_prompt_mode(0);
                    // END may have arrived in the same channel packet as the
                    // refusal, before this producer could acknowledge its pause.
                    if tty.finish_recovery(&mut self.stdin, &mut self.echo) {
                        self.stdin.clear();
                        self.record_write = tty::paste::RecordWrite::default();
                        tty.resume_application_input();
                        self.input_paused = false;
                    }
                } else if self.exec && was_refused && self.input_paused {
                    self.stdin.clear();
                    self.record_write = tty::paste::RecordWrite::default();
                    tty.resume_application_input();
                    self.input_paused = false;
                } else if self.exec {
                    child.terminate();
                    self.exit = Some(Exit::Abnormal);
                    info!("{} interrupt: exec child ended", prefix);
                } else if !input_controller && !tty.input_refused() {
                    // No controller can acknowledge a pause for this shell.
                    // This sole producer retires its own queued bytes after
                    // the whole batch; same-packet and partial tails remain
                    // discarded by the discipline. Refused paste stays fenced.
                    self.stdin.clear();
                    self.record_write = tty::paste::RecordWrite::default();
                    tty.resume_application_input();
                }
            }
        tty.cancellation_notice(&mut self.echo);
        if event.interrupt && self.exit.is_none() && self.child.is_none() && self.pending.is_some() {
            self.cancel_pending(prefix, "interrupt");
        }
        let Some(tty) = self.tty.as_mut() else { return event; };
        if self.exit.is_none() && tty.needs_recovery_code() {
            let mut random = [0; 8];
            match getrandom::fill(&mut random) {
                Ok(()) => tty.recovery_code(random, &mut self.echo),
                Err(_) => tty.recovery_unavailable(&mut self.echo),
            }
        }
        event
    }
}

pub struct Connection<C: SessionChild> {
    pub(crate) runner: ServerRunner,
    started: Instant,
    pub(crate) reclaim_started: Option<Instant>,
    last_activity: Instant,
    authenticated: bool,
    auth_failures: u32,
    session: Session<C>,
    netin: Vec<u8>,
    net_eof: bool,
    input_failed: bool, // Diagnostic classification only, never transport policy.
    end: Option<String>,
    log_prefix: String,
    id: u64,
    configuration_generation:u64,
    /// #234 management keys (`/ssh/admin_keys`), set by the owner at accept.
    admin_keys: std::rc::Rc<[[u8; 32]]>,
    /// The class of the key whose signature was verified, set at that
    /// event only (never at a key query); adopted at `Authenticated`.
    verified: Option<crate::capacity::Class>,
    class: Option<crate::capacity::Class>,
    /// A random word naming this connection incarnation for management;
    /// `None` when entropy failed, and the connection is then refused.
    incarnation: Option<u32>,
    launch_incarnation: Option<Rc<ConnectionIncarnation>>,
    /// Authenticated over its class's capacity: every start is refused with
    /// this text and the connection ends at the deadline.
    capacity_refusal: Option<(String, Instant)>,
    management_request: Option<crate::management::Request>,
    /// The owner's class capacity, claimed at authentication (#234).
    ledger: Option<std::rc::Rc<std::cell::RefCell<crate::capacity::Ledger>>>,
}

const CHUNK: usize = 4096;
/// How long a connection refused at class capacity keeps its socket to
/// deliver the refusal (#234).
const CAPACITY_LINGER: Duration = Duration::from_secs(5);
// Generous relative to a resident pipe backlog, but finite even when a
// detached child writes continuously while the shell requests a prompt.
const PROMPT_DRAIN_LIMIT: usize = 1024 * 1024;

impl<C: SessionChild> Connection<C> {
    pub fn new(id: u64, now: Instant) -> Self {
        Connection {
            #[cfg(not(target_os="absd"))]
            runner: Runner::new_server_owned(),
            #[cfg(target_os="absd")]
            runner: ServerRunner::default(),
            started: now,
            reclaim_started: None,
            last_activity: now,
            authenticated: false,
            auth_failures: 0,
            session: Session {
                chan: None,
                child: None,
                pending: None,
                stdin: Vec::new(),
                input_paused: false,
                shell_waiting: false,
                pending_prompt: None,
                foreground: crate::foreground::Foreground::default(),
                record_write: tty::paste::RecordWrite::default(),
                stdin_closed: false,
                configuration_reply_draining: false,
                out_eof: false,
                err_eof: false,
                exit: None,
                sent_eof: false,
                sent_status: false,
                sent_close: false,
                refusal: None,
                tty: None,
                terminal: None,
                echo: Vec::new(),
                banner: Vec::new(),
                exec: false,
                subsystem: false,
                reply: None,
                notice: Vec::new(),
                program: String::new(),
                fault_reported: false,
                shutting_down: false,
            },
            netin: Vec::new(),
            net_eof: false,
            input_failed: false,
            end: None,
            log_prefix: format!("sshd: conn {id}:"),
            id,
            configuration_generation:0,
            admin_keys: std::rc::Rc::from(Vec::new()),
            verified: None,
            class: None,
            incarnation: entropy_incarnation(id, getrandom::fill),
            launch_incarnation: None,
            capacity_refusal: None,
            management_request: None,
            ledger: None,
        }
    }

    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn configuration_generation(&mut self,generation:u64){self.configuration_generation=generation;}

    /// #234: the management credential class's keys for this connection.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn admin_keys(&mut self, keys: std::rc::Rc<[[u8; 32]]>) { self.admin_keys = keys; }
    /// The class capacity this connection claims when it authenticates.
    #[allow(dead_code)]
    pub fn capacity_ledger(&mut self, ledger: std::rc::Rc<std::cell::RefCell<crate::capacity::Ledger>>) { self.ledger = Some(ledger); }
    /// The authenticated credential class; `None` before authentication.
    #[allow(dead_code)]
    pub fn class(&self) -> Option<crate::capacity::Class> { self.class }
    #[allow(dead_code)]
    pub fn age(&self, now: Instant) -> Duration { now.saturating_duration_since(self.started) }
    /// Over its class's capacity: refuse every start readably, and end at
    /// `deadline` (no child is ever started for this connection).
    #[allow(dead_code)]
    pub fn refuse_capacity(&mut self, text: String, deadline: Instant) {
        crate::oplog::line(format!("{} capacity refusal: {}", self.log_prefix, text.trim_end()));
        self.capacity_refusal = Some((text, deadline));
    }
    /// Refused at class capacity: holds no claim, only delivers its refusal.
    #[allow(dead_code)]
    pub fn capacity_refused(&self) -> bool { self.capacity_refusal.is_some() }
    /// Give this socket to the next arrival (#234): only a pre-auth
    /// connection past its allowance, or one refused at class capacity.
    #[allow(dead_code)]
    pub fn yield_socket(&mut self) {
        if !self.authenticated { self.finish("pre-auth handshake allowance used; socket given to the next arrival"); }
        else if self.capacity_refusal.is_some() { self.finish_normal("refused at class capacity; socket given to the next arrival"); }
    }

    /// Whether network input should be read now (the previous is consumed).
    #[cfg(target_os="absd")]
    pub fn wire(&mut self)->(u64,&mut ServerRunner){(self.id,&mut self.runner)}
    pub fn wants_input(&self) -> bool {
        self.end.is_none() && !self.net_eof && self.netin.is_empty()
    }

    pub fn push_input(&mut self, data: &[u8], now: Instant) {
        self.netin.extend_from_slice(data);
        self.last_activity = now;
    }

    /// The peer closed its sending direction or an I/O failure was observed.
    /// Keep the cause only for diagnostics; close/drain behavior is unchanged.
    pub fn input_closed(&mut self, cause: InputClose) {
        let late_failure = matches!(cause, InputClose::Failure)
            && !self.input_failed && self.end.is_some();
        self.input_failed |= matches!(cause, InputClose::Failure);
        if late_failure {
            crate::oplog::line(format!("{} I/O failure after connection end", self.log_prefix));
        }
        if !self.net_eof {
            self.net_eof = true;
            #[cfg(not(target_os="absd"))]
            self.runner.close_input();
        }
    }

    pub fn output(&mut self) -> &[u8] {
        self.runner.output_buf()
    }

    pub fn consume_output(&mut self, n: usize, now: Instant) {
        if n > 0 {
            self.runner.consume_output(n);
            self.last_activity = now;
        }
    }

    pub fn output_pending(&self) -> bool {
        self.runner.is_output_pending()
    }

    /// Why the connection ended, once it has. The caller then flushes
    /// output it can, closes the transport, and drops the connection
    /// (which reclaims any child).
    pub fn ended(&self) -> Option<&str> {
        self.end.as_deref()
    }

    /// Authentication releases this connection's per-source pre-auth slot;
    /// the global connection limit still applies.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    pub fn child_mut(&mut self) -> Option<&mut C> {
        self.session.child.as_mut()
    }

    /// Whether the child's output is wanted now (the channel has room).
    pub fn wants_child_output(&self) -> bool {
        self.session.child.is_some()
            && self.session.chan.is_some()
            && !(self.session.out_eof && self.session.err_eof)
    }

    /// The earliest instant at which `pump` has timer work to do.
    pub fn deadline(&self, limits: &Limits) -> Instant {
        let idle = self.last_activity + limits.idle_timeout;
        if self.authenticated {
            idle
        } else {
            idle.min(self.started + limits.auth_timeout)
        }
    }

    /// The system is going down. A session whose child runs is told so, and
    /// its child's stdin closes once what the client sent before has been
    /// delivered: a shell or a command reading its input sees end of file,
    /// finishes, and the session ends as it always does (EOF,
    /// `exit-status`, close). A connection with no session running ends
    /// now.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn begin_shutdown(&mut self, notice: &str) {
        if self.end.is_some() {
            return;
        }
        let s = &mut self.session;
        let pending = s.refusal.is_some() || s.reply.is_some() || s.exit.is_some();
        if s.chan.is_none() || (s.child.is_none() && !pending) {
            self.finish_normal("system shutdown");
            return;
        }
        if s.child.is_some() && s.exit.is_none() {
            let text = format!("\nsshd: {notice}\n");
            if s.tty.is_some() {
                tty::output(text.as_bytes(), &mut s.notice);
            } else {
                s.notice.extend_from_slice(text.as_bytes());
            }
            s.shutting_down = true;
        }
    }

    /// The shutdown grace is over: a child still running is ended now (no
    /// `exit-status`) and the channel closes without waiting for its
    /// streams, which a descendant it left may still hold open.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn force_end(&mut self) {
        if self.end.is_some() {
            return;
        }
        self.reclaim_started.get_or_insert_with(Instant::now);
        let s = &mut self.session;
        if s.retire_pending(&self.log_prefix, "shutdown grace over") && s.exit.is_none() {
            s.exit = Some(Exit::Abnormal);
        }
        s.foreground.end(s.tty.as_mut(), &mut s.echo);
        if let Some(child) = s.child.as_mut()
            && s.exit.is_none() {
                let (exit, ended) = end_by_force(child);
                if ended {
                    say!(
                        "{} shutdown grace over: session child ended",
                        self.log_prefix
                    );
                }
                s.exit = Some(exit);
            }
        s.out_eof = true;
        s.err_eof = true;
        s.refusal = None;
        s.reply = None;
        s.notice.clear();
        // Closing without waiting: no fault report either.
        s.fault_reported = true;
    }

    /// Retire this connection through the accepted child/END cleanup path.
    /// The native owner must still drain endings and fence transport before
    /// activating its candidate. A prior I/O failure keeps its warning severity.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn end_configuration_transition(&mut self) {
        self.finish_input_close("configuration generation transition");
    }

    /// Let the initiating child finish its reply without admitting more input.
    #[cfg(any(target_os = "absd", test))]
    pub fn begin_configuration_reply_drain(&mut self) {
        let s = &mut self.session;
        s.configuration_reply_draining = true;
        s.stdin.clear();
        if !s.stdin_closed {
            if let Some(child) = s.child.as_mut() {
                child.close_stdin();
            }
            s.stdin_closed = true;
        }
    }

    #[cfg(any(target_os = "absd", test))]
    pub fn configuration_reply_retirement(&self, now: Instant, deadline: Instant) -> ConfigurationReplyRetirement {
        if self.ended().is_some() || (self.session.sent_close && !self.output_pending()) {
            ConfigurationReplyRetirement::Graceful
        } else if now >= deadline {
            ConfigurationReplyRetirement::Abort
        } else {
            ConfigurationReplyRetirement::Wait
        }
    }

    /// Ends the connection now (the transport closes after what is queued).
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn end_shutdown(&mut self) {
        self.finish_normal("system shutdown");
    }

    #[cfg(any(target_os="absd",test))]
    pub fn transport_lost(&mut self){ self.finish("SSH transport lost"); }
    fn finish(&mut self, reason: impl Into<String>) {
        self.finish_classified(reason, false);
    }

    fn finish_normal(&mut self, reason: impl Into<String>) {
        self.finish_classified(reason, true);
    }

    fn finish_input_close(&mut self, reason: impl Into<String>) {
        if self.input_failed {
            self.finish(reason)
        } else {
            self.finish_normal(reason)
        }
    }

    fn finish_classified(&mut self, reason: impl Into<String>, normal: bool) {
        if self.end.is_none() {
            self.reclaim_started.get_or_insert_with(Instant::now);
            let reason = reason.into();
            let text = format!("{} end: {reason}", self.log_prefix);
            if normal { crate::oplog::info(text) } else { crate::oplog::line(text) }
            self.end = Some(reason);
            self.launch_incarnation = None;
            if let Some(child) = self.session.child.as_mut()
                && self.session.exit.is_none() {
                    child.terminate();
                    let text = format!("{} session child reclaimed", self.log_prefix);
                    if normal { crate::oplog::info(text) } else { crate::oplog::line(text) }
                }
            self.session.retire_pending(&self.log_prefix, "connection end");
            if let Some(ledger) = &self.ledger { ledger.borrow_mut().release(self.id); }
            self.session.foreground.end(self.session.tty.as_mut(), &mut self.session.echo);
            self.session.child = None;
        }
    }

    /// #234: install a completed start, or report its late refusal as a
    /// refused exec is reported (stderr, status 126/127, close).
    fn settle_pending(&mut self, release_id: Option<&str>) -> bool {
        let s = &mut self.session;
        let Some(admitted) = s.pending.as_mut() else { return false };
        let Some(result) = admitted.job.poll() else { return false };
        let Admitted { command, size, .. } = s.pending.take().expect("polled above");
        let prefix = &self.log_prefix;
        match result {
            Ok(mut child) => {
                // Resized while pending: the child learns the current size.
                if let Some(terminal) = s.terminal.as_ref()
                    && size.is_some_and(|size| size != (terminal.size.columns, terminal.size.rows))
                    && let Err(error) = child.terminal_changed(terminal) {
                        say!("{prefix} window update after start ignored: {error}");
                    }
                match &command {
                    Command::Shell => {
                        info!("{prefix} shell started");
                        let banner = crate::motd::for_session(&Command::Shell, s.tty.is_some(), release_id);
                        tty::output(&banner, &mut s.banner);
                    }
                    Command::Exec(text) => info!("{prefix} exec {text:?}"),
                    Command::Sftp => say!("{prefix} sftp subsystem started"),
                }
                s.child = Some(child);
            }
            Err(error) => {
                let (message, code) = match &command {
                    Command::Exec(text) => exec_refusal(text, &error),
                    Command::Shell => (format!("sshd: shell: {error}\n").into_bytes(), 126),
                    Command::Sftp => (format!("sshd: sftp: {error}\n").into_bytes(), 126),
                };
                say!("{prefix} admitted start refused: {error}");
                s.refusal = Some(if s.tty.is_some() {
                    let mut out = Vec::new();
                    tty::output(&message, &mut out);
                    out
                } else {
                    message
                });
                s.stdin.clear();
                s.exit = Some(Exit::Code(code));
                s.out_eof = true;
            }
        }
        true
    }

    /// Drives everything that can progress without blocking. Returns
    /// whether anything happened.
    pub fn pump<S: Spawner<Child = C>>(
        &mut self,
        spawner: &mut S,
        identity: &Identity,
        limits: &Limits,
        now: Instant,
    ) -> bool {
        // #234: no entropy, no incarnation: the stale-reclaim discriminator
        // would be predictable, so the connection is refused (fail closed).
        if self.incarnation.is_none() {
            self.finish("refused: no entropy for the connection incarnation");
            return true;
        }
        // Accepted TCP slots are not authenticated sessions. A configuration
        // Apply/unknown outcome must fence them at the protocol consumer too.
        if !self.authenticated && !spawner.configuration_authentication_allowed() {
            self.finish("configuration authentication fenced");
            return true;
        }
        let had_exit = self.session.exit.is_some();
        let mut any = false;
        loop {
            if self.end.is_some() {
                return any;
            }
            let mut progressed = false;
            if !self.netin.is_empty() && self.runner.is_input_ready() {
                match self.runner.input(&self.netin) {
                    Ok(n) => {
                        self.netin.drain(..n);
                        progressed |= n > 0;
                    }
                    Err(error) => {
                        self.finish(format!("input refused: {error:?}"));
                        return true;
                    }
                }
            }
            match self.drive_protocol(spawner, identity, limits) {
                Ok(ProtocolProgress::Running(p)) => progressed |= p,
                Ok(ProtocolProgress::Closed) => {
                    self.finish_input_close("connection closed (defunct)");
                    return true;
                }
                Err(reason) => {
                    self.finish(reason);
                    return true;
                }
            }
            progressed |= self.settle_pending(spawner.release_id());
            match self.bridge(now) {
                Ok(p) => progressed |= p,
                Err(reason) => {
                    self.finish(reason);
                    return true;
                }
            }
            progressed |= self.control(spawner, now);
            if !progressed {
                break;
            }
            any = true;
        }
        if self.net_eof && !self.runner.is_output_pending() {
            self.finish_input_close("client closed the connection");
            return true;
        }
        if !self.authenticated && now >= self.started + limits.auth_timeout {
            self.finish("authentication timeout");
            return true;
        }
        if self.capacity_refusal.as_ref().is_some_and(|(_, deadline)| now >= *deadline) && !self.runner.is_output_pending() {
            self.finish_normal("refused at class capacity");
            return true;
        }
        // A direct exec is the foreground child. A controlled shell lives
        // across commands; only its input-mode acknowledgements identify a
        // prompt. Keep the deadline ahead while busy and restart on observed
        // exit, including an exit on this very timeout tick.
        let running = self.session.pending.is_some() || !self.session.subsystem && self.session.exit.is_none() && self.session.child.as_ref().is_some_and(|child| {
            self.session.exec || (child.has_input_controller() && !self.session.shell_waiting)
        });
        if running || (!had_exit && self.session.exit.is_some()) {
            self.last_activity = now;
        }
        if now >= self.last_activity + limits.idle_timeout {
            self.finish("idle timeout");
            return true;
        }
        any
    }

    fn drive_protocol<S: Spawner<Child = C>>(
        &mut self,
        spawner: &mut S,
        identity: &Identity,
        limits: &Limits,
    ) -> Result<ProtocolProgress, String> {
        let mut progressed = false;
        loop {
            let event = self
                .runner
                .progress()
                .map_err(|e| format!("protocol: {e:?}"))?;
            match event {
                Event::None => return Ok(ProtocolProgress::Running(progressed)),
                #[cfg(not(target_os="absd"))]
                Event::Progressed => progressed = true,
                #[cfg(not(target_os="absd"))]
                Event::Cli(_) => return Err("client event on a server".into()),
                Event::Serv(event) => {
                    progressed = true;
                    let s = &mut self.session;
                    let prefix = &self.log_prefix;
                    let r = match event {
                        #[cfg(not(target_os="absd"))]
                        ServEvent::Hostkeys(h) => h.hostkeys(&[identity.host_key]),
                        #[cfg(not(target_os="absd"))]
                        ServEvent::FirstAuth(mut a) => {
                            info!("{prefix} user {:?}", a.username().unwrap_or("?"));
                            a.enable_password_auth(false)
                                .and_then(|()| a.enable_pubkey_auth(true))
                                .and_then(|()| a.reject())
                        }
                        #[cfg(not(target_os="absd"))]
                        ServEvent::PasswordAuth(a) => {
                            self.auth_failures += 1;
                            a.reject()
                        }
                        #[cfg(target_os="absd")]
                        ServEvent::Refused => { self.auth_failures += 1; Ok(()) }
                        ServEvent::PubkeyAuth(a) => {
                            #[cfg(target_os="absd")]
                            let class=key_class(&self.admin_keys,identity.authorized,a.key());
                            #[cfg(not(target_os="absd"))]
                            let class = match a.pubkey() {
                                Ok(PubKey::Ed25519(k)) => key_class(&self.admin_keys, identity.authorized, &k.key.0),
                                _ => None,
                            };
                            if let Some(class) = class {
                                self.verified = verified_class(class, a.signature_verified(), self.verified);
                                a.allow()
                            } else {
                                self.auth_failures += 1;
                                say!("{prefix} public key refused");
                                #[cfg(target_os="absd")]
                                 {a.fail()}
                                #[cfg(not(target_os="absd"))]
                                a.reject()
                            }
                        }
                        ServEvent::Authenticated => {
                            // Only a verified signature names the class; a
                            // query alone never does.
                            let Some(class) = self.verified else {
                                return Err("authenticated without a verified key signature".into());
                            };
                            self.class = Some(class);
                            self.authenticated = true;
                            // Claimed before any session request can be served.
                            if let Some(ledger) = &self.ledger {
                                let verdict = ledger.borrow_mut().claim(self.id, class);
                                let text = match verdict {
                                    crate::capacity::Verdict::Keep => None,
                                    crate::capacity::Verdict::OrdinaryFull => Some(format!(
                                        "sshd: ordinary session capacity is full ({}); end a session, or use a management key for recovery\n",
                                        ledger.borrow().max_connections)),
                                    crate::capacity::Verdict::ManagementFull => Some(
                                        "sshd: the management session slot is in use; reclaim or end it first\n".to_string()),
                                };
                                if let Some(text) = text {
                                    crate::oplog::line(format!("{prefix} capacity refusal class={class:?}"));
                                    self.capacity_refusal = Some((text, self.last_activity + CAPACITY_LINGER));
                                }
                            }
                            if self.capacity_refusal.is_none() {
                                self.launch_incarnation = Some(Rc::new(ConnectionIncarnation::new()));
                            }
                            info!("{prefix} authenticated class={class:?}");
                            Ok(())
                        }
                        ServEvent::OpenSession(o) => {
                            if s.chan.is_none() {
                                o.accept().map(|chan| s.chan = Some(chan))
                            } else {
                                o.reject(ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
                            }
                        }
                        ServEvent::SessionPty(p) => {
                            if s.chan.is_some()
                                && s.tty.is_none()
                                && s.child.is_none()
                                && s.pending.is_none()
                                && s.exit.is_none()
                            {
                                info!("{prefix} pty accepted");
                                let dimensions = p.dimensions().map_err(|e| format!("pty dimensions: {e:?}"))?;
                                let term = p.terminal().map_err(|e| format!("pty TERM: {e:?}"))?.unwrap_or("");
                                s.terminal = Some(Terminal::ssh(term, dimensions.0, dimensions.1));
                                s.tty = Some(LineDiscipline::new());
                                p.succeed()
                            } else {
                                say!("{prefix} pty refused");
                                p.fail()
                            }
                        }
                        ServEvent::SessionWindow(p) => {
                            if let Some(terminal) = s.terminal.as_mut() {
                                let dimensions = p.dimensions().map_err(|e| format!("window dimensions: {e:?}"));
                                match change_terminal_size(terminal, dimensions, s.child.as_mut()) {
                                    Ok(()) => p.succeed(),
                                    Err(error) => { say!("{prefix} window update ignored: {error}"); p.fail() }
                                }
                            } else { p.fail() }
                        }
                        #[cfg(not(target_os="absd"))]
                        ServEvent::SessionEnv(e) => e.fail(),
                        ServEvent::SessionSubsystem(r) if self.class == Some(crate::capacity::Class::Management) || self.capacity_refusal.is_some() => {
                            let text = self.capacity_refusal.as_ref().map_or(crate::management::USAGE.to_string(), |(text, _)| text.clone());
                            if s.child.is_some() || s.exit.is_some() || s.pending.is_some() { r.fail() } else { refuse_start(s, &text, 126); r.succeed() }
                        }
                        ServEvent::SessionSubsystem(r) => {
                            let admitted = r.command().is_ok_and(|name| {
                                subsystem_admitted(name, s.tty.is_some(), s.child.is_some() || s.exit.is_some() || s.pending.is_some())
                            });
                            if admitted {
                                match spawner.start(
                                    &Command::Sftp,
                                    None,
                                    RemoteSession::new(self.launch_incarnation.as_ref(), self.class, &Command::Sftp),
                                ) {
                                    Ok(Start::Ready(child)) => {
                                        say!("{prefix} sftp subsystem started");
                                        s.program = spawner.program(&Command::Sftp);
                                        s.child = Some(child);
                                        s.exec = true;
                                        s.subsystem = true;
                                        r.succeed()
                                    }
                                    Ok(Start::Pending(job)) => {
                                        say!("{prefix} sftp subsystem admitted; starting");
                                        s.program = spawner.program(&Command::Sftp);
                                        s.pending = Some(Admitted { job, command: Command::Sftp, size: None });
                                        s.exec = true;
                                        s.subsystem = true;
                                        r.succeed()
                                    }
                                    Err(error) => {
                                        say!("{prefix} sftp subsystem refused: {error}");
                                        r.fail()
                                    }
                                }
                            } else {
                                r.fail()
                            }
                        }
                        ServEvent::SessionShell(r) if self.class == Some(crate::capacity::Class::Management) || self.capacity_refusal.is_some() => {
                            let text = self.capacity_refusal.as_ref().map_or(crate::management::USAGE.to_string(), |(text, _)| text.clone());
                            if s.child.is_some() || s.exit.is_some() || s.pending.is_some() { r.fail() } else { refuse_start(s, &text, 126); r.succeed() }
                        }
                        ServEvent::SessionShell(r) => {
                            if s.child.is_some() || s.exit.is_some() || s.pending.is_some() {
                                r.fail()
                            } else {
                                match spawner.start(
                                    &Command::Shell,
                                    s.terminal.as_ref(),
                                    RemoteSession::new(self.launch_incarnation.as_ref(), self.class, &Command::Shell),
                                ) {
                                    Ok(Start::Pending(job)) => {
                                        info!("{prefix} shell admitted; starting");
                                        s.program = spawner.program(&Command::Shell);
                                        let size = s.terminal.as_ref().map(|t| (t.size.columns, t.size.rows));
                                        s.pending = Some(Admitted { job, command: Command::Shell, size });
                                        r.succeed()
                                    }
                                    Ok(Start::Ready(child)) => {
                                        info!("{prefix} shell started");
                                        s.program = spawner.program(&Command::Shell);
                                        s.child = Some(child);
                                        let banner = crate::motd::for_session(
                                            &Command::Shell,
                                            s.tty.is_some(),
                                            spawner.release_id(),
                                        );
                                        tty::output(&banner, &mut s.banner);
                                        r.succeed()
                                    }
                                    Err(error) => {
                                        say!("{prefix} shell refused: {error}");
                                        r.fail()
                                    }
                                }
                            }
                        }
                        ServEvent::SessionExec(r) if self.class == Some(crate::capacity::Class::Management) || self.capacity_refusal.is_some() => {
                            if s.child.is_some() || s.exit.is_some() || s.pending.is_some() || self.management_request.is_some() {
                                r.fail()
                            } else {
                                // No child is ever started: the owner answers management words.
                                match (&self.capacity_refusal, r.command().map(crate::management::parse)) {
                                    (Some((text, _)), _) => refuse_start(s, &text.clone(), 126),
                                    (None, Ok(Ok(request))) => { say!("{prefix} management request {request:?}"); self.management_request = Some(request); }
                                    (None, Ok(Err(usage))) => refuse_start(s, &usage, 126),
                                    (None, Err(_)) => refuse_start(s, crate::management::USAGE, 126),
                                }
                                r.succeed()
                            }
                        }
                        ServEvent::SessionExec(r) => {
                            if s.child.is_some() || s.exit.is_some() || s.pending.is_some() {
                                r.fail()
                            } else {
                                let command = r.command().map(str::to_owned);
                                match command {
                                    Err(e) => {
                                        say!("{prefix} exec command unreadable: {e:?}");
                                        r.fail()
                                    }
                                    Ok(command) if machine_request(&command).is_some() => {
                                        let answer = match machine_request(&command) {
                                            Some(Ok(request)) => {
                                                say!(
                                                    "{prefix} machine request {:?}",
                                                    request.word()
                                                );
                                                spawner.machine_request(request).map_err(|m| (m, 1))
                                            }
                                            Some(Err(usage)) => Err((usage, 2)),
                                            None => unreachable!("matched as a machine request"),
                                        };
                                        let tty_out = |text: &str| {
                                            let mut out = Vec::new();
                                            tty::output(text.as_bytes(), &mut out);
                                            out
                                        };
                                        match answer {
                                            Ok(text) => {
                                                s.reply = Some(if s.tty.is_some() {
                                                    tty_out(&text)
                                                } else {
                                                    text.into_bytes()
                                                });
                                                s.exit = Some(Exit::Code(0));
                                                s.err_eof = true;
                                            }
                                            Err((text, code)) => {
                                                s.refusal = Some(if s.tty.is_some() {
                                                    tty_out(&text)
                                                } else {
                                                    text.into_bytes()
                                                });
                                                s.exit = Some(Exit::Code(code));
                                                s.out_eof = true;
                                            }
                                        }
                                        r.succeed()
                                    }
                                    Ok(command) => {
                                        let requested = Command::Exec(command.clone());
                                        let session = RemoteSession::new(self.launch_incarnation.as_ref(), self.class, &requested);
                                        match spawner.start(&requested, s.terminal.as_ref(), session) {
                                            Ok(Start::Pending(job)) => {
                                                info!("{prefix} exec {command:?} admitted; starting");
                                                s.program = spawner.program(&Command::Exec(command.clone()));
                                                let size = s.terminal.as_ref().map(|t| (t.size.columns, t.size.rows));
                                                s.pending = Some(Admitted { job, command: Command::Exec(command), size });
                                                s.exec = true;
                                                r.succeed()
                                            }
                                            Ok(Start::Ready(child)) => {
                                                info!("{prefix} exec {command:?}");
                                                s.program = spawner.program(&Command::Exec(command.clone()));
                                                s.child = Some(child);
                                                s.exec = true;
                                                r.succeed()
                                            }
                                            Err(error) => {
                                                say!("{prefix} exec {command:?} refused: {error}");
                                                let (message, code) = exec_refusal(&command, &error);
                                                s.refusal = Some(if s.tty.is_some() {
                                                    let mut out = Vec::new();
                                                    tty::output(&message, &mut out);
                                                    out
                                                } else {
                                                    message
                                                });
                                                s.exit = Some(Exit::Code(code));
                                                s.out_eof = true;
                                                r.succeed()
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        ServEvent::Defunct => return Ok(ProtocolProgress::Closed),
                        #[cfg(not(target_os="absd"))]
                        ServEvent::PollAgain => Ok(()),
                    };
                    r.map_err(|e| format!("event response: {e:?}"))?;
                    if self.auth_failures >= limits.max_auth_failures {
                        return Err(format!("{} authentication failures", self.auth_failures));
                    }
                }
            }
        }
    }

    /// The session's control channel: ^C still on its way to the shell,
    /// and the shell's requests. A machine request is decided exactly as
    /// the same `exec` would be; a listing covers this session only, since
    /// the channel it arrives on is the session.
    fn control<S: Spawner<Child = C>>(&mut self, spawner: &mut S, now: Instant) -> bool {
        let s = &mut self.session;
        let Some(child) = s.child.as_mut().filter(|_| s.exit.is_none()) else {
            return false;
        };
        if s.foreground.producer.tick(crate::foreground::boot_ticks(now)) {
            s.foreground.end(s.tty.as_mut(), &mut s.echo);
            child.terminate(); s.exit = Some(Exit::Abnormal); return true;
        }
        let mut progressed = child.pump_control();
        let pending_prompt = s.pending_prompt.take();
        let resuming_prompt = pending_prompt.is_some();
        let drained = pending_prompt.as_ref().map_or(0, |(_, drained, _)| *drained);
        let next = if let Some((mode, _, candidates)) = pending_prompt {
            Ok(Some(ControlRequest::InputMode(mode, candidates)))
        } else {
            child.control_request(now)
        };
        let request = match next {
            Ok(Some(request)) => request,
            Ok(None) => return progressed,
            Err(reason) => {
                say!(
                    "{} session control channel ended: {reason}",
                    self.log_prefix
                );
                s.foreground.end(s.tty.as_mut(), &mut s.echo);
                // Endpoint closure can race a natural exit between cadence
                // polls. Keep an observed status; live or unknown still ends.
                let (exit, _) = end_by_force(child);
                crate::oplog::session_exit(&self.log_prefix, exit);
                s.exit = Some(exit);
                return true;
            }
        };
        if let ControlRequest::PathAnswer(answer) = request {
            if let Some(tty) = s.tty.as_mut() {
                let held = tty.complete_reply(answer, &mut s.echo);
                if !held.is_empty() {
                    s.terminal_input(Some(&held), &self.log_prefix, crate::foreground::boot_ticks(now));
                }
            }
            return true;
        }
        if matches!(request, ControlRequest::ForegroundReleased) {
            // The keyboard lease ends; the session does not. An endpoint
            // often closes because its child exited, so take an undeferred
            // status look: an exit is reported now, a live child keeps
            // running and its output and status arrive as usual. A child
            // whose status cannot be observed still ends, abnormally. Its
            // stdin keeps flowing: delivery is gated on cooked mode.
            s.foreground.release(s.tty.as_mut(), &mut s.echo);
            match child.final_wait() {
                Ok(Some(exit)) => {
                    crate::oplog::session_exit(&self.log_prefix, exit);
                    s.foreground.end(s.tty.as_mut(), &mut s.echo);
                    s.exit = Some(exit);
                }
                Ok(None) => {
                    info!("{} foreground endpoint released; session continues", self.log_prefix);
                }
                Err(error) => {
                    say!("{} foreground endpoint released; child status unobservable: {error}", self.log_prefix);
                    s.foreground.end(s.tty.as_mut(), &mut s.echo);
                    child.terminate();
                    crate::oplog::session_exit(&self.log_prefix, Exit::Abnormal);
                    s.exit = Some(Exit::Abnormal);
                }
            }
            return true;
        }
        if let ControlRequest::Foreground(bytes) = &request {
            let ticks = crate::foreground::boot_ticks(now);
            let was_refused=s.tty.as_ref().is_some_and(LineDiscipline::input_refused);
            if s.foreground.request(bytes, child, s.tty.as_mut(), s.stdin.is_empty(), &mut s.echo, ticks).is_err() {
                s.foreground.end(s.tty.as_mut(), &mut s.echo);
                child.terminate();
                s.exit = Some(Exit::Abnormal);
            }
            if let Some(tty)=s.tty.as_mut() {
                if !was_refused && tty.input_refused() { child.interrupt(); }
                if tty.needs_recovery_code() {
                    let mut random=[0;8];
                    if getrandom::fill(&mut random).is_ok() {tty.recovery_code(random,&mut s.echo);}else{tty.recovery_unavailable(&mut s.echo);}
                }
            }
            return true;
        }
        if matches!(request, ControlRequest::InputMode(1 | 2, _)) && !s.foreground.cooked() {
            s.foreground.end(s.tty.as_mut(), &mut s.echo);
            child.terminate(); s.exit = Some(Exit::Abnormal); return true;
        }
        if let ControlRequest::InputMode(mode @ (1 | 2), candidates) = &request
            && let Some(terminal) = s.tty.as_mut()
        {
            // The shell waits for this reply before writing its prompt.
            // Captured stdout must precede the public mode-enable, even
            // when the client cannot take a whole output chunk. Bound total
            // reads so a continuously writing detached child cannot hold
            // the shell's prompt reply forever.
            if resuming_prompt && !s.echo.is_empty() {
                s.pending_prompt = Some((*mode, drained, candidates.clone()));
                return progressed;
            }
            if !s.out_eof && drained < PROMPT_DRAIN_LIMIT {
                let mut bytes = [0; CHUNK];
                let want = CHUNK.min(PROMPT_DRAIN_LIMIT - drained);
                match child.read_stdout(&mut bytes[..want]) {
                    Ok(Some(0)) | Err(_) => s.out_eof = true,
                    Ok(None) => {}
                    Ok(Some(count)) => {
                        terminal.child_output(&bytes[..count]);
                        tty::output(&bytes[..count], &mut s.echo);
                        s.pending_prompt = Some((*mode, drained + count, candidates.clone()));
                        self.last_activity = now;
                        return true;
                    }
                }
            }
        }
        progressed = true;
        let (status, text) = match request {
            ControlRequest::Foreground(_) | ControlRequest::ForegroundReleased => unreachable!(),
            ControlRequest::Passwd => (1, "passwd: use the local console.\n".into()),
            ControlRequest::Network => (0, spawner.network_status()),
            ControlRequest::Clock(words) => {
                if matches!(words.split_ascii_whitespace().next(), Some("set" | "sync")) {
                    let pid = child.audit_pid().map(|n| n.to_string()).unwrap_or_else(|| "unknown".into());
                    say!("{} pid={pid}: clock request {words:?} from the authenticated session's shell", self.log_prefix);
                }
                match spawner.clock_request(&words) { Ok(t) => (0, t), Err(t) => (1, t) }
            },
            ControlRequest::Machine(words) => match machine_request(&words) {
                Some(Ok(request)) => {
                    say!(
                        "{} machine request {:?} from the session's shell",
                        self.log_prefix,
                        request.word()
                    );
                    match spawner.machine_request(request) {
                        Ok(text) => (0, text),
                        Err(text) => (1, text),
                    }
                }
                Some(Err(usage)) => (2, usage),
                None => (2, "sshd: not a machine request\n".to_string()),
            },
            ControlRequest::Configuration(bytes)=>{
                let origin=crate::config_owner::Origin{session:self.id,generation:self.configuration_generation,local:false};
                match spawner.configuration_request(origin,&bytes){Ok(text)=>(0,text),Err(text)=>(1,format!("config: {text}\n"))}
            }
            // Remote sessions are numbered from 1; 0 is the local console.
            ControlRequest::Service(bytes) => spawner.service_request(self.id.max(1), &bytes),
            ControlRequest::InputMode(crate::control::INPUT_RESUME, _) => {
                if !s.input_paused
                    && s.foreground.cooked()
                    && let Some(tty) = s.tty.as_mut()
                {
                    tty.resume_ignored_interrupt(&mut s.echo);
                }
                return true;
            }
            ControlRequest::InputMode(prompt, candidates) => {
                if matches!(prompt, 0..=4) {
                    let waiting = matches!(prompt, 1 | 2 | 4);
                    if waiting && !s.shell_waiting { self.last_activity = now; }
                    s.shell_waiting = waiting;
                }
                if prompt == 4 {
                    if let Some(tty) = s.tty.as_mut() {
                        tty.refuse_input("shell source exceeds 1 MiB", &mut s.stdin, &mut s.echo);
                        let mut random=[0;8];
                        if getrandom::fill(&mut random).is_ok() { tty.recovery_code(random, &mut s.echo); }
                        else { tty.recovery_unavailable(&mut s.echo); }
                    }
                    s.record_write = tty::paste::RecordWrite::default();
                    child.interrupt();
                }
                if matches!(prompt, 0 | 4) && s.tty.as_ref().is_some_and(LineDiscipline::input_cancelled) {
                    s.stdin.clear();
                    s.record_write = tty::paste::RecordWrite::default();
                    s.input_paused = true;
                } else if matches!(prompt, 1 | 2) && s.input_paused {
                    s.stdin.clear();
                    s.input_paused = false;
                }
                if matches!(prompt, 0 | 1 | 2 | 4) && s.tty.is_some() {
                    s.echo.extend_from_slice(if matches!(prompt, 1 | 2) { b"\x1b[?2004h" } else { b"\x1b[?2004l" });
                }
                let mut refused = false;
                if let Some(tty) = s.tty.as_mut() {
                    tty.set_prompt_mode(if prompt == 4 { 0 } else { prompt });
                    tty.set_command_candidates(&candidates);
                    // Ahead of the prompt the shell prints after this reply.
                    tty.cancellation_notice(&mut s.echo);
                    tty.enable_path_completion();
                    if matches!(prompt, 1 | 2) && tty.finish_recovery(&mut s.stdin, &mut s.echo) { child.interrupt(); }
                    refused = tty.input_refused();
                }
                (if matches!(prompt, 0 | 4) && s.input_paused { crate::control::INPUT_PAUSED }
                 else if refused { crate::control::INPUT_REFUSED } else { 0 },
                 if s.tty.is_some() { "paste-record-v2".into() } else { String::new() })
            }
            ControlRequest::PromptText(text) => {
                if let Some(tty) = s.tty.as_mut() { tty.set_prompt_text(text); }
                (0, String::new())
            }
            ControlRequest::PathAnswer(_) => unreachable!("completion handled before synchronous requests"),
            ControlRequest::List => {
                let age = now.saturating_duration_since(self.started).as_secs();
                let mut text = format!(
                    "session {} (this session), {}, connected {age} s\n",
                    self.id,
                    if s.tty.is_some() {
                        "terminal"
                    } else {
                        "no terminal"
                    }
                );
                text.push_str(&child.describe());
                info!("{} session listing", self.log_prefix);
                (0, text)
            }
        };
        child.control_reply(status, &text);
        progressed
    }

    /// Moves data between the channel and the child and ends the channel.
    fn bridge(&mut self, now: Instant) -> Result<bool, String> {
        let input_ticks = crate::foreground::boot_ticks(now);
        let mut progressed = false;
        let s = &mut self.session;
        let Some(chan) = s.chan.as_ref() else {
            return Ok(false);
        };
        let runner = &mut self.runner;

        // The client closed the channel: reclaim a running child.
        if runner.is_channel_closed(chan) && !s.sent_close {
            if retire(&mut s.pending, &self.log_prefix, "channel closed by client") {
                s.exit = Some(Exit::Abnormal);
            }
            if let Some(child) = s.child.as_mut()
                && s.exit.is_none() {
                    child.terminate();
                    say!(
                        "{} channel closed by client; session child reclaimed",
                        self.log_prefix
                    );
                    s.exit = Some(Exit::Abnormal);
                }
            s.foreground.end(s.tty.as_mut(), &mut s.echo);
            s.child = None;
            runner
                .close_channel(chan)
                .map_err(|e| format!("close: {e:?}"))?;
            s.sent_close = true;
            return Ok(true);
        }

        // PTY input has bounded backpressure. A nonreader may fill stdin
        // and delay an in-band Ctrl-C until space becomes available.
        if s.tty.is_some() {
            if !s.configuration_reply_draining && (s.child.is_some() || s.pending.is_some()) {
                if s.stdin.len() < CHUNK && s.echo.len() < CHUNK {
                    let mut buf = [0u8; CHUNK];
                    match runner.read_channel(chan, ChanData::Normal, &mut buf) {
                        Ok(0) | Err(sunset::Error::ChannelEOF) => {
                            if runner.is_channel_eof(chan) {
                                progressed |= s.terminal_input(None, &self.log_prefix, input_ticks).interrupt;
                            }
                        }
                        Ok(n) => {
                            s.terminal_input(Some(&buf[..n]), &self.log_prefix, input_ticks);
                            progressed = true;
                        }
                        Err(e) => return Err(format!("channel read: {e:?}")),
                    }
                }
            } else if runner.read_channel_ready().is_some() {
                runner.discard_read_channel(chan).map_err(|e| format!("discard: {e:?}"))?;
                progressed = true;
            }
            if s.stdin_closed { s.stdin.clear(); }
        }

        // A fault report is queued once the child's own output is sent;
        // the session cannot end before it is (`ended` below).
        progressed |= s.queue_fault_report();
        // The terminal handler mutates session input state, never the channel.
        let chan = s.chan.as_ref().expect("session channel remains owned");

        // Client -> child stdin.
        let typed_eof = s.tty.as_ref().is_some_and(LineDiscipline::at_eof);
        if let Some(child) = s.child.as_mut().filter(|_| !s.stdin_closed && !s.input_paused && s.foreground.cooked()) {
            if s.tty.is_none() && s.stdin.is_empty() {
                let mut buf = [0u8; CHUNK];
                match runner.read_channel(chan, ChanData::Normal, &mut buf) {
                    Ok(0) => {}
                    Ok(n) => {
                        s.stdin.extend_from_slice(&buf[..n]);
                        progressed = true;
                    }
                    Err(sunset::Error::ChannelEOF) => {}
                    Err(e) => return Err(format!("channel read: {e:?}")),
                }
            }
            if !s.stdin.is_empty() {
                match child.write_stdin(&s.stdin) {
                    Ok(Some(n)) if n > 0 => {
                        s.record_write.written(&s.stdin[..n]);
                        s.stdin.drain(..n);
                        progressed = true;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        // The child stopped reading; drop what it will not take.
                        s.stdin.clear();
                        child.close_stdin();
                        s.stdin_closed = true;
                        progressed = true;
                    }
                }
            }
            if s.stdin.is_empty()
                && (runner.is_channel_eof(chan) || typed_eof || s.shutting_down)
                && !s.stdin_closed
            {
                child.close_stdin();
                s.stdin_closed = true;
                progressed = true;
            }
        } else if s.tty.is_none() && s.pending.is_some() {
            // #234: kept for the child being constructed, up to CHUNK; the
            // rest waits in the channel window (SSH flow control).
            if s.stdin.len() < CHUNK {
                let mut buf = [0u8; CHUNK];
                let room = CHUNK - s.stdin.len();
                match runner.read_channel(chan, ChanData::Normal, &mut buf[..room]) {
                    Ok(0) | Err(sunset::Error::ChannelEOF) => {}
                    Ok(n) => {
                        s.stdin.extend_from_slice(&buf[..n]);
                        progressed = true;
                    }
                    Err(e) => return Err(format!("channel read: {e:?}")),
                }
            }
        } else if s.tty.is_none() && runner.read_channel_ready().is_some() {
            // No consumer: discard, so the connection keeps moving.
            runner
                .discard_read_channel(chan)
                .map_err(|e| format!("discard: {e:?}"))?;
            progressed = true;
        }

        if !s.stdin_closed && s.stdin.is_empty()
            && (runner.is_channel_eof(chan) || typed_eof || s.shutting_down)
            && let Some(child) = s.child.as_mut() {
                child.close_stdin();
                s.stdin_closed = true;
                progressed = true;
            }

        // A refused exec's message -> client stderr.
        if let Some(message) = s.refusal.as_mut() {
            match runner.write_channel_ready(chan, ChanData::Stderr) {
                Ok(Some(room)) if room > 0 => {
                    let n = runner
                        .write_channel(chan, ChanData::Stderr, &message[..room.min(message.len())])
                        .map_err(|e| format!("channel write: {e:?}"))?;
                    message.drain(..n);
                    progressed = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => message.clear(),
                Err(e) => return Err(format!("channel ready: {e:?}")),
            }
            if message.is_empty() {
                s.refusal = None;
                s.err_eof = true;
                progressed = true;
            }
        }

        // sshd's own reply -> client stdout (on a PTY, the one screen).
        if let Some(message) = s.reply.as_mut() {
            match runner.write_channel_ready(chan, ChanData::Normal) {
                Ok(Some(room)) if room > 0 => {
                    let n = runner
                        .write_channel(chan, ChanData::Normal, &message[..room.min(message.len())])
                        .map_err(|e| format!("channel write: {e:?}"))?;
                    message.drain(..n);
                    progressed = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => message.clear(),
                Err(e) => return Err(format!("channel ready: {e:?}")),
            }
            if message.is_empty() {
                s.reply = None;
                s.out_eof = true;
                progressed = true;
            }
        }

        // The shutdown notice or a fault report -> client (stderr, or the
        // screen on a PTY).
        if !s.notice.is_empty() {
            let dt = if s.tty.is_some() {
                ChanData::Normal
            } else {
                ChanData::Stderr
            };
            match runner.write_channel_ready(chan, dt) {
                Ok(Some(room)) if room > 0 => {
                    let n = runner
                        .write_channel(chan, dt, &s.notice[..room.min(s.notice.len())])
                        .map_err(|e| format!("channel write: {e:?}"))?;
                    s.notice.drain(..n);
                    progressed = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => s.notice.clear(),
                Err(e) => return Err(format!("channel ready: {e:?}")),
            }
        }

        // The interactive login banner precedes even a prompt from a
        // child that starts immediately. Preserve it across short writes.
        if !s.banner.is_empty() {
            match runner.write_channel_ready(chan, ChanData::Normal) {
                Ok(Some(room)) if room > 0 => {
                    let n = runner
                        .write_channel(chan, ChanData::Normal, &s.banner[..room.min(s.banner.len())])
                        .map_err(|e| format!("channel write: {e:?}"))?;
                    s.banner.drain(..n);
                    progressed = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => s.banner.clear(),
                Err(e) => return Err(format!("channel ready: {e:?}")),
            }
            if !s.banner.is_empty() {
                return Ok(progressed);
            }
        }

        // Echo of keystrokes -> client.
        if !s.echo.is_empty() {
            match runner.write_channel_ready(chan, ChanData::Normal) {
                Ok(Some(room)) if room > 0 => {
                    let n = runner
                        .write_channel(chan, ChanData::Normal, &s.echo[..room.min(s.echo.len())])
                        .map_err(|e| format!("channel write: {e:?}"))?;
                    s.echo.drain(..n);
                    progressed = true;
                }
                Ok(Some(_)) => {}
                Ok(None) => s.echo.clear(),
                Err(e) => return Err(format!("channel ready: {e:?}")),
            }
        }

        // Child stdout/stderr -> client, only as far as the channel has room.
        // On a PTY the child's stdout and stderr are one pipe (one screen,
        // in order) sent as ordinary data, and LF becomes CR LF (so at most
        // half the room is read).
        if let Some(child) = s.child.as_mut() {
            for dt in [ChanData::Normal, ChanData::Stderr] {
                // A live pending prompt owns stdout draining and its byte budget.
                // Preserve short-written prefixes and keep polling child exit
                // below. After exit, drain remaining output through normal EOF.
                if !s.echo.is_empty() || (s.pending_prompt.is_some() && s.exit.is_none()) {
                    break;
                }
                let eof = if dt == ChanData::Normal {
                    &mut s.out_eof
                } else {
                    &mut s.err_eof
                };
                if *eof {
                    continue;
                }
                let send = if s.tty.is_some() {
                    ChanData::Normal
                } else {
                    dt
                };
                // Everything the pipe holds now, not one fragment per call:
                // a child blocked writing a reply runs again only once
                // its pipe has room (absd-coord #227). Bounded per call.
                let mut buf = [0u8; CHUNK];
                let mut moved = 0;
                while moved < CHUNK {
                    let room = match runner.write_channel_ready(chan, send) {
                        Ok(Some(room)) => room,
                        Ok(None) => {
                            *eof = true;
                            break;
                        }
                        Err(e) => return Err(format!("channel ready: {e:?}")),
                    };
                    let want = if s.tty.is_some() { room / 2 } else { room }.min(CHUNK - moved);
                    if want == 0 {
                        break;
                    }
                    let r = if dt == ChanData::Normal {
                        child.read_stdout(&mut buf[..want])
                    } else {
                        child.read_stderr(&mut buf[..want])
                    };
                    match r {
                        Ok(None) => break,
                        Ok(Some(0)) | Err(_) => {
                            *eof = true;
                            progressed = true;
                            break;
                        }
                        Ok(Some(n)) => {
                            let mut translated = Vec::new();
                            let data = if let Some(terminal) = s.tty.as_mut() {
                                terminal.child_output(&buf[..n]);
                                s.foreground.output(&buf[..n], &mut translated);
                                &translated[..]
                            } else {
                                &buf[..n]
                            };
                            let written = runner
                                .write_channel(chan, send, data)
                                .map_err(|e| format!("channel write: {e:?}"))?;
                            if written != data.len() {
                                return Err(format!(
                                    "channel took {written} of {} ready bytes",
                                    data.len()
                                ));
                            }
                            self.last_activity = now;
                            progressed = true;
                            moved += n;
                        }
                    }
                }
            }
            if s.exit.is_none() {
                match child.try_wait() {
                    Ok(Some(exit)) => {
                        crate::oplog::session_exit(&self.log_prefix, exit);
                        s.foreground.end(s.tty.as_mut(), &mut s.echo);
                        s.exit = Some(exit);
                        progressed = true;
                    }
                    Ok(None) => {}
                    Err(error) => return Err(format!("wait: {error}")),
                }
            }
        }

        // The child's last EOF may have arrived in this pass.
        if s.queue_fault_report() {
            return Ok(true);
        }
        s.end_cancellation_notice(&self.log_prefix);
        let chan = s.chan.as_ref().expect("session channel remains owned");
        // End of session: EOF, exit-status, close, each once, in order.
        if let Some(exit) = s
            .exit
            .filter(|_| s.out_eof && s.err_eof && s.notice.is_empty() && s.echo.is_empty() && s.fault_report_done())
        {
            if !s.sent_eof {
                runner.send_eof(chan).map_err(|e| format!("eof: {e:?}"))?;
                s.sent_eof = true;
                progressed = true;
            }
            if !s.sent_status {
                match exit.status() {
                    Some(code) => match runner.send_exit_status(chan, code) {
                        Ok(()) => {
                            s.sent_status = true;
                            progressed = true;
                        }
                        // Output is congested: try again after it drains.
                        Err(sunset::Error::BusySend { .. }) => return Ok(progressed),
                        Err(e) => return Err(format!("exit-status: {e:?}")),
                    },
                    None => s.sent_status = true,
                }
            }
            if s.sent_status && !s.sent_close {
                runner
                    .close_channel(chan)
                    .map_err(|e| format!("close: {e:?}"))?;
                s.sent_close = true;
                s.foreground.end(s.tty.as_mut(), &mut s.echo);
            s.child = None;
                progressed = true;
            }
        }
        Ok(progressed)
    }
}

/// Fixed admission rule for accepted connections. The caller supplies only
/// live slots; recomputing from them avoids a separate counter that could
/// survive close or timeout. `source` is the peer IP, never its TCP port.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub(crate) fn preauth_source_has_room<'a, S: Eq + 'a>(
    source: &S,
    live: impl IntoIterator<Item = (&'a S, bool)>,
    limit: usize,
) -> bool {
    live.into_iter()
        .filter(|(peer, authenticated)| *peer == source && !*authenticated)
        .take(limit)
        .count()
        < limit
}

/// #234: the connection incarnation from entropy, or `None` (logged) when
/// entropy fails. No deterministic fallback: a predictable or repeating
/// incarnation would defeat stale-reclaim protection.
fn entropy_incarnation<E: std::fmt::Display>(id: u64, fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Option<u32> {
    let mut word = [0u8; 4];
    match fill(&mut word) {
        Ok(()) => Some(u32::from_le_bytes(word)),
        Err(error) => {
            crate::oplog::line(format!("sshd: conn {id}: refused: no entropy for the connection incarnation ({error})"));
            None
        }
    }
}

/// #234: a known key's credential class. A management key wins if it is in both lists.
fn key_class(admin: &[[u8; 32]], authorized: &[[u8; 32]], key: &[u8; 32]) -> Option<crate::capacity::Class> {
    if admin.contains(key) { Some(crate::capacity::Class::Management) }
    else if authorized.contains(key) { Some(crate::capacity::Class::Ordinary) }
    else { None }
}
/// The class a pubkey event leaves bound: only a verified signature binds;
/// a query keeps whatever an earlier verified signature bound.
fn verified_class(class: crate::capacity::Class, signature_verified: bool, earlier: Option<crate::capacity::Class>) -> Option<crate::capacity::Class> {
    if signature_verified { Some(class) } else { earlier }
}
/// A refused `exec`, reported as a shell would: a missing program is
/// `NAME: not found` with status 127; any other refusal names its error,
/// status 126. NAME is the command's first word.
fn exec_refusal(command: &str, error: &std::io::Error) -> (Vec<u8>, u32) {
    let word = command.split_ascii_whitespace().next().unwrap_or("");
    if error.kind() == std::io::ErrorKind::NotFound {
        (format!("sshd: {word}: not found\n").into_bytes(), 127)
    } else {
        (format!("sshd: {word}: {error}\n").into_bytes(), 126)
    }
}
/// Refuse a session start readably: text on stderr, then `code`, then close.
fn refuse_start<C>(s: &mut Session<C>, text: &str, code: u32) {
    s.refusal = Some(if s.tty.is_some() { let mut out = Vec::new(); tty::output(text.as_bytes(), &mut out); out } else { text.as_bytes().to_vec() });
    s.exit = Some(Exit::Code(code));
    s.out_eof = true;
}

impl<C: SessionChild> crate::management::Managed for Connection<C> {
    fn id(&self) -> u64 { self.id }
    // A connection without one is refused at its first pump and never matches.
    fn incarnation(&self) -> u32 { self.incarnation.unwrap_or(0) }
    fn class(&self) -> Option<crate::capacity::Class> { self.class }
    fn ending(&self) -> bool { self.end.is_some() }
    fn describe(&mut self, now: Instant) -> String {
        let class = match self.class { Some(crate::capacity::Class::Management) => "management", Some(crate::capacity::Class::Ordinary) => "ordinary", None => "-" };
        let state = if self.end.is_some() { "ending" } else if self.authenticated { "authenticated" } else { "pre-auth" };
        let program = self.session.program.clone();
        let detail = match (self.session.child.as_ref().and_then(|child| child.audit_pid()), self.session.pending.is_some()) {
            (Some(pid), _) => format!("{program} pid={pid}"),
            (None, true) => format!("{program} starting"),
            (None, false) if self.capacity_refusal.is_some() => "refused at capacity".into(),
            (None, false) => "-".into(),
        };
        format!("{} {:08x} {class} {state} {}s {detail}", self.id, self.incarnation.unwrap_or(0), self.age(now).as_secs())
    }
    fn take_request(&mut self) -> Option<crate::management::Request> { self.management_request.take() }
    fn answer(&mut self, text: String, code: u32) {
        let s = &mut self.session;
        if code == 0 {
            s.reply = Some(if s.tty.is_some() { let mut out = Vec::new(); tty::output(text.as_bytes(), &mut out); out } else { text.into_bytes() });
            s.exit = Some(Exit::Code(0));
            s.err_eof = true;
        } else {
            refuse_start(s, &text, code);
        }
    }
    fn reclaim(&mut self) { self.finish_normal("ended by management reclaim"); }
}

/// A resize failure is local to the update and cannot end a session.
fn change_terminal_size<C: SessionChild>(terminal: &mut Terminal, dimensions: Result<(u32,u32),String>, child: Option<&mut C>) -> Result<(),String> {
    let (columns,rows)=dimensions?;
    let mut next=terminal.clone();
    next.size.columns=columns; next.size.rows=rows;
    next.size=next.size.bounded();
    if let Some(child)=child { child.terminal_changed(&next).map_err(|e| format!("terminal update: {e}"))?; }
    *terminal=next;
    Ok(())
}

/// A child facing forced cleanup: a status it already
/// has is kept; otherwise it is ended and its exit is abnormal. Whether it
/// was ended is the second value.
fn end_by_force(child: &mut impl SessionChild) -> (Exit, bool) {
    if let Ok(Some(exit)) = child.final_wait() {
        return (exit, false);
    }
    child.terminate();
    (Exit::Abnormal, true)
}

impl<C: SessionChild> Drop for Connection<C> {
    fn drop(&mut self) {
        self.launch_incarnation = None;
        self.session.retire_pending(&self.log_prefix, "connection dropped");
        if let Some(ledger) = &self.ledger { ledger.borrow_mut().release(self.id); }
        if let Some(child) = self.session.child.as_mut()
            && self.session.exit.is_none() {
                child.terminate();
            }
        // A connection that ends without the orderly end above (peer gone)
        // cannot show the count; the log still records it.
        if let Some(tty) = self.session.tty.as_mut() {
            let count = tty.take_cancellation_count();
            if count != 0 {
                crate::oplog::line(format!("{} terminal: {count} typed bytes discarded while input was cancelled; connection ended before input resumed", self.log_prefix));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn exec_refusal_says_not_found_for_a_missing_program() {
        use std::io::{Error, ErrorKind};
        let missing = Error::new(ErrorKind::NotFound, "ABSD I/O syscall failed");
        assert_eq!(super::exec_refusal("why --verbose", &missing), (b"sshd: why: not found\n".to_vec(), 127));
        let refused = Error::new(ErrorKind::PermissionDenied, "ABSD I/O syscall failed");
        assert_eq!(super::exec_refusal("ls /", &refused), (b"sshd: ls: ABSD I/O syscall failed\n".to_vec(), 126));
        let directory = Error::new(ErrorKind::IsADirectory, "the program path is not a regular file");
        assert_eq!(super::exec_refusal("/bin", &directory).1, 126);
    }

    #[test]
    fn only_exact_sftp_without_a_terminal_or_started_session_is_admitted() {
        assert!(super::subsystem_admitted("sftp", false, false));
        for name in ["", "SFTP", "sftp ", "sftp-extra", "sftp\0"] {
            assert!(!super::subsystem_admitted(name, false, false));
        }
        assert!(!super::subsystem_admitted("sftp", true, false));
        assert!(!super::subsystem_admitted("sftp", false, true));
    }

    use super::{
        Exit, MachineRequest, SessionChild, end_by_force, machine_request, preauth_source_has_room,
    };
    use std::io;

    /// A child whose ordinary status query is deferred by a cadence, as the
    /// ABSD backend's is, while its final query is not.
    struct Deferred {
        exited: Option<Exit>,
        failing: bool,
        terminated: bool,
    }
    impl SessionChild for Deferred {
        fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(Some(0))
        }
        fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(Some(0))
        }
        fn write_stdin(&mut self, _: &[u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }
        fn close_stdin(&mut self) {}
        fn terminal_changed(&mut self, _: &super::Terminal) -> io::Result<()> {
            if self.failing {Err(io::Error::other("cell update failed"))} else {Ok(())}
        }
        fn try_wait(&mut self) -> io::Result<Option<Exit>> {
            Ok(None)
        }
        fn final_wait(&mut self) -> io::Result<Option<Exit>> {
            if self.failing {
                return Err(io::Error::other("wait failed"));
            }
            Ok(self.exited)
        }
        fn terminate(&mut self) {
            self.terminated = true;
        }
    }

    #[test]
    fn captured_connection_close_keeps_io_failure_warning_after_eof() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "conn::tests::emit_connection_close", "--nocapture"])
            .env("ABSD_CLOSE_TEST_CHILD", "1").output().unwrap();
        assert!(output.status.success());
        let out = String::from_utf8(output.stdout).unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(out.contains("known-eof"));
        assert!(!err.contains("known-eof"));
        assert!(err.contains("failed-after-eof"));
        assert!(!out.contains("failed-after-eof"));
        assert_eq!(out.lines().filter(|line| line.contains("known-eof")).count(), 1);
        assert!(!err.contains("sshd: conn 901:"));
        assert_eq!(err.lines().filter(|line| line.contains("sshd: conn 902:")).count(), 1);
        assert!(out.contains("normal-end-before-write-failure"));
        let late: Vec<_> = err.lines().filter(|line| line.contains("sshd: conn 903:")).collect();
        assert_eq!(late.len(), 1, "the first late I/O failure must warn exactly once");
        assert!(late[0].contains("I/O failure after connection end"));
        assert!(!out.contains("I/O failure after connection end"));
        assert_eq!(out.lines().filter(|line| line.contains("sshd: conn 904:")).count(), 1);
        assert!(!err.contains("sshd: conn 904:"));
        assert_eq!(err.lines().filter(|line| line.contains("sshd: conn 905:")).count(), 1);
        assert!(!out.contains("sshd: conn 905:"));
    }

    #[test]
    fn emit_connection_close() {
        if std::env::var_os("ABSD_CLOSE_TEST_CHILD").is_none() { return; }
        let mut clean = super::Connection::<Deferred>::new(901, std::time::Instant::now());
        clean.input_closed(super::InputClose::Eof);
        clean.finish_input_close("known-eof");
        clean.finish_input_close("ignored-clean-repeat");
        let mut failed = super::Connection::<Deferred>::new(902, std::time::Instant::now());
        failed.input_closed(super::InputClose::Eof);
        failed.input_closed(super::InputClose::Failure);
        failed.input_closed(super::InputClose::Failure);
        failed.input_closed(super::InputClose::Eof); // EOF cannot clear a failure.
        failed.finish_input_close("failed-after-eof");
        failed.finish_input_close("ignored-failure-repeat");
        let mut late = super::Connection::<Deferred>::new(903, std::time::Instant::now());
        late.input_closed(super::InputClose::Eof);
        late.finish_input_close("normal-end-before-write-failure");
        late.input_closed(super::InputClose::Failure);
        late.input_closed(super::InputClose::Failure);
        late.input_closed(super::InputClose::Eof);
        late.finish_input_close("ignored-late-repeat");
        assert_eq!(late.end.as_deref(), Some("normal-end-before-write-failure"));
        let mut config = super::Connection::<Deferred>::new(904, std::time::Instant::now());
        config.end_configuration_transition();
        config.end_configuration_transition();
        let mut failed_config = super::Connection::<Deferred>::new(905, std::time::Instant::now());
        failed_config.input_closed(super::InputClose::Failure);
        failed_config.end_configuration_transition();
        failed_config.end_configuration_transition();
    }

    #[test]
    fn resize_refusal_keeps_known_dimensions_and_live_child() {
        let mut terminal=super::Terminal::ssh("xterm",80,25);
        let mut child=Deferred{exited:None,failing:true,terminated:false};
        assert!(super::change_terminal_size(&mut terminal,Ok((120,40)),Some(&mut child)).is_err());
        assert_eq!((terminal.size.columns,terminal.size.rows),(80,25));
        assert!(!child.terminated);
        child.failing=false;
        assert!(super::change_terminal_size(&mut terminal,Err("bad dimensions".into()),Some(&mut child)).is_err());
        assert_eq!((terminal.size.columns,terminal.size.rows),(80,25));
        assert!(super::change_terminal_size(&mut terminal,Ok((120,40)),Some(&mut child)).is_ok());
        assert_eq!((terminal.size.columns,terminal.size.rows),(120,40));
    }

    #[test]
    fn shutdown_force_keeps_an_exit_the_cadence_had_not_yet_observed() {
        let mut child = Deferred {
            exited: Some(Exit::Code(7)),
            failing: false,
            terminated: false,
        };
        assert_eq!(end_by_force(&mut child), (Exit::Code(7), false));
        assert!(!child.terminated);
    }

    #[test]
    fn shutdown_force_ends_a_child_still_running() {
        let mut child = Deferred {
            exited: None,
            failing: false,
            terminated: false,
        };
        assert_eq!(end_by_force(&mut child), (Exit::Abnormal, true));
        assert!(child.terminated);
    }

    #[test]
    fn shutdown_force_ends_a_child_whose_final_query_fails() {
        let mut child = Deferred {
            exited: Some(Exit::Code(7)),
            failing: true,
            terminated: false,
        };
        assert_eq!(end_by_force(&mut child), (Exit::Abnormal, true));
        assert!(child.terminated);
    }

    #[test]
    fn per_source_pre_auth_admission_recomputes_live_slots() {
        let a = 1u8;
        let b = 2u8;
        let limit = 2;
        assert!(preauth_source_has_room(&a, [], limit));
        let one = [(&a, false)];
        assert!(preauth_source_has_room(&a, one, limit));
        let full = [(&a, false), (&a, false), (&b, false)];
        assert!(!preauth_source_has_room(&a, full, limit));
        assert!(preauth_source_has_room(&b, full, limit));
        // Authentication stops consuming a pre-auth source slot, even
        // though that connection still occupies a global session slot.
        let authenticated = [(&a, true), (&a, false), (&b, false)];
        assert!(preauth_source_has_room(&a, authenticated, limit));
        // Close and timeout remove slots before this pure check. Neither
        // can leave a stale per-source count behind.
        let after_close = [(&a, false), (&b, false)];
        assert!(preauth_source_has_room(&a, after_close, limit));
        let after_timeout = [(&b, false)];
        assert!(preauth_source_has_room(&a, after_timeout, limit));
    }

    #[test]
    fn machine_requests_are_exact_words() {
        for halt in [
            "shutdown",
            " shutdown now ",
            "shutdown -h now",
            "shutdown -p now",
        ] {
            assert_eq!(
                machine_request(halt),
                Some(Ok(MachineRequest::Halt)),
                "{halt}"
            );
        }
        for restart in ["reboot", "shutdown -r now"] {
            assert_eq!(
                machine_request(restart),
                Some(Ok(MachineRequest::Restart)),
                "{restart}"
            );
        }
        for usage in [
            "shutdown -r",
            "shutdown +5",
            "reboot now",
            "shutdown -h now please",
        ] {
            assert!(matches!(machine_request(usage), Some(Err(_))), "{usage}");
        }
        for other in ["/bin/shutdown", "ls", "", "echo shutdown", "shutdownx"] {
            assert_eq!(machine_request(other), None, "{other}");
        }
    }
}

#[cfg(test)]
mod proposed_typeahead_control_tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    // Test boundary is the real Connection control dispatcher and its TTY/
    // stdin queue, not encrypted channel transport or a simulated discipline.
    struct Child {
        request: Option<ControlRequest>,
        replies: Vec<(u8, String)>,
        retired: Rc<Cell<bool>>,
        controlled: bool,
        interrupt_failed: bool,
    }
    impl SessionChild for Child {
        fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { Ok(Some(bytes.len())) }
        fn close_stdin(&mut self) {}
        fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
        fn terminate(&mut self) { self.retired.set(true); }
        fn has_input_controller(&self) -> bool { self.controlled }
        fn interrupt(&mut self) -> bool { self.controlled && !self.interrupt_failed }
        fn path_query(&mut self, query: &tty::completion::Query) -> bool {
            if query.prefix != "ifc" { return false; }
            self.request = Some(ControlRequest::PathAnswer(tty::completion::Answer {
                id: query.id,
                matches: tty::completion::Matches::Unique { start: 0, word: "ifconfig".into() },
            }));
            true
        }
        fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> {
            Ok(self.request.take())
        }
        fn control_reply(&mut self, status: u8, text: &str) {
            self.replies.push((status, text.to_owned()));
        }
    }
    struct NoSpawn;
    impl Spawner for NoSpawn {
        type Child = Child;
        fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
            panic!("no machine request in this control test")
        }
        fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> {
            panic!("no spawn in this control test")
        }
    }
    fn connection() -> (Connection<Child>, Rc<Cell<bool>>) {
        let retired = Rc::new(Cell::new(false));
        let mut conn = Connection::new(149, Instant::now());
        conn.session.child = Some(Child { request: None, replies: Vec::new(), retired: retired.clone(), controlled: true, interrupt_failed: false });
        conn.session.tty = Some(LineDiscipline::new());
        (conn, retired)
    }
    fn mode(conn: &mut Connection<Child>, mode: u8) {
        conn.session.child.as_mut().unwrap().request = Some(ControlRequest::InputMode(mode, Vec::new()));
        assert!(conn.control(&mut NoSpawn, Instant::now()));
        let status=if matches!(mode,0|4) && conn.session.input_paused { crate::control::INPUT_PAUSED }
            else if conn.session.tty.as_ref().is_some_and(LineDiscipline::input_refused) { crate::control::INPUT_REFUSED } else {0};
        assert_eq!(conn.session.child.as_ref().unwrap().replies.last(), Some(&(status, "paste-record-v2".into())));
    }
    fn input(conn: &mut Connection<Child>, bytes: &[u8]) -> tty::Events {
        conn.session.terminal_input(Some(bytes), &conn.log_prefix, crate::foreground::boot_ticks(Instant::now()))
    }
    #[test]
    fn uncontrolled_shell_cancel_resumes_without_a_missing_controller_ack() {
        let (mut conn, retired) = connection();
        conn.session.child.as_mut().unwrap().controlled = false;
        assert!(!conn.session.exec);
        assert!(input(&mut conn, b"ech\x03stale tail\r").interrupt);
        assert!(conn.session.stdin.is_empty());
        input(&mut conn, b"echo in-shell\r");
        assert_eq!(conn.session.stdin, b"echo in-shell\n");
        assert!(!conn.session.tty.as_ref().unwrap().input_cancelled());
        assert!(!retired.get());
    }

    #[test]
    fn uncontrolled_shell_cancel_flushes_queued_lines_like_a_tty_and_keeps_listening() {
        // #236: ^C flushes the not yet delivered input queue (as ISIG does);
        // with no controller there is no wake to send, and later lines work.
        let (mut conn, retired) = connection();
        conn.session.child.as_mut().unwrap().controlled = false;
        input(&mut conn, b"echo queued\r");
        assert_eq!(conn.session.stdin, b"echo queued\n", "not yet written to the shell");
        assert!(input(&mut conn, b"\x03").interrupt);
        assert!(conn.session.stdin.is_empty(), "no queued line or wake reaches an uncontrolled shell");
        input(&mut conn, b"echo after\r");
        assert_eq!(conn.session.stdin, b"echo after\n");
        conn.session.stdin.clear();
        input(&mut conn, b"ech\x03");
        input(&mut conn, b"exit 3\r");
        assert_eq!(conn.session.stdin, b"exit 3\n");
        assert!(!retired.get());
    }

    #[test]
    fn controlled_shell_cancel_still_waits_for_its_real_pause_and_prompt_ack() {
        let (mut conn, retired) = connection();
        mode(&mut conn, 1);
        input(&mut conn, b"ech\x03");
        // The controlled shell consumes its cancellation wake before the ACK.
        assert_eq!(std::mem::take(&mut conn.session.stdin), b"\n");
        assert!(conn.session.tty.as_ref().unwrap().input_cancelled());
        input(&mut conn, b"discard until acknowledged\r");
        assert!(conn.session.stdin.is_empty());
        mode(&mut conn, 0);
        mode(&mut conn, 1);
        input(&mut conn, b"fresh\r");
        assert_eq!(conn.session.stdin, b"fresh\n");
        assert!(!retired.get());
    }

    #[test]
    fn controlled_shell_rearm_reports_input_dropped_while_cancelled_ahead_of_the_prompt() {
        let (mut conn, _) = connection();
        mode(&mut conn, 1);
        input(&mut conn, b"ech\x03");
        conn.session.stdin.clear();
        input(&mut conn, b"discard until acknowledged\r");
        mode(&mut conn, 0);
        conn.session.echo.clear();
        mode(&mut conn, 1);
        assert_eq!(conn.session.echo, b"\x1b[?2004hterminal: discarded 27 bytes typed while input was cancelled; enter them again\r\n");
        conn.session.echo.clear();
        mode(&mut conn, 0);
        mode(&mut conn, 1);
        assert_eq!(conn.session.echo, b"\x1b[?2004l\x1b[?2004h", "reported once");
    }

    #[test]
    fn uncontrolled_shell_resume_reports_the_same_batch_tail_it_dropped() {
        let (mut conn, _) = connection();
        conn.session.child.as_mut().unwrap().controlled = false;
        conn.session.echo.clear();
        input(&mut conn, b"ech\x03stale tail\r");
        assert!(conn.session.echo.ends_with(b"^C\r\nterminal: discarded 11 bytes typed while input was cancelled; enter them again\r\n"),
            "{:?}", String::from_utf8_lossy(&conn.session.echo));
    }

    #[test]
    fn a_count_pending_at_session_end_is_shown_before_eof_and_only_once() {
        let (mut conn, _) = connection();
        mode(&mut conn, 1);
        input(&mut conn, b"ech\x03ab\r");
        let s = &mut conn.session;
        s.echo.clear();
        assert_eq!(s.end_cancellation_notice("t"), 0, "the session has not ended");
        s.exit = Some(Exit::Code(0));
        assert_eq!(s.end_cancellation_notice("t"), 0, "child output not yet at EOF");
        s.out_eof = true;
        s.err_eof = true;
        assert_eq!(s.end_cancellation_notice("t"), 3);
        assert_eq!(s.echo, b"terminal: discarded 3 bytes typed while input was cancelled; the session ended before input resumed\r\n");
        assert_eq!(s.end_cancellation_notice("t"), 0);
    }

    #[test]
    fn r4_ignored_interrupt_resumes_only_ordinary_application_input() {
        let (mut conn, _) = connection();
        mode(&mut conn, 0);
        assert!(input(&mut conn, b"\x03discard this suffix\r").interrupt);
        assert!(conn.session.stdin.is_empty());
        let replies = conn.session.child.as_ref().unwrap().replies.len();
        conn.session.child.as_mut().unwrap().request = Some(ControlRequest::InputMode(
            crate::control::INPUT_RESUME,
            Vec::new(),
        ));
        assert!(conn.control(&mut NoSpawn, Instant::now()));
        assert_eq!(conn.session.child.as_ref().unwrap().replies.len(), replies);
        input(&mut conn, b"fresh\r");
        assert_eq!(conn.session.stdin, b"fresh\n");

        for (mode_before, bytes) in [(1, b"draft\x03".as_slice()), (0, b"\xff")] {
            let (mut conn, _) = connection();
            mode(&mut conn, mode_before);
            assert!(input(&mut conn, bytes).interrupt);
            let before = conn.session.stdin.clone();
            conn.session.child.as_mut().unwrap().request = Some(ControlRequest::InputMode(
                crate::control::INPUT_RESUME,
                Vec::new(),
            ));
            assert!(conn.control(&mut NoSpawn, Instant::now()));
            input(&mut conn, b"still fenced\r");
            assert_eq!(conn.session.stdin, before);
            assert!(conn.session.tty.as_ref().unwrap().input_cancelled());
        }
    }

    #[test]
    fn controlled_shell_interrupt_failure_does_not_grant_local_resume() {
        let (mut conn, _) = connection();
        conn.session.child.as_mut().unwrap().interrupt_failed = true;
        input(&mut conn, b"ech\x03");
        input(&mut conn, b"not authorized to resume\r");
        assert!(conn.session.tty.as_ref().unwrap().input_cancelled());
        assert!(conn.session.stdin.is_empty());
    }

    #[test]
    fn uncontrolled_cancel_keeps_partial_tail_and_paste_refusal_fenced() {
        let (mut conn, retired) = connection();
        conn.session.child.as_mut().unwrap().controlled = false;
        input(&mut conn, b"ech\x03stale partial");
        input(&mut conn, b"tail\r");
        assert!(conn.session.stdin.is_empty());
        input(&mut conn, b"fresh\r");
        assert_eq!(conn.session.stdin, b"fresh\n");
        conn.session.stdin.clear();
        input(&mut conn, b"\xff");
        input(&mut conn, b"\x03must not release refusal\r");
        assert!(conn.session.tty.as_ref().unwrap().input_refused());
        assert!(conn.session.stdin.is_empty());
        assert!(!retired.get());
    }

    #[test]
    fn configuration_transition_retires_current_child_once_and_refuses_stale_control() {
        let (mut conn, retired) = connection();
        conn.session.child.as_mut().unwrap().request = Some(ControlRequest::Configuration(
            crate::config_request::Request::Confirm(2).encode()));
        conn.end_configuration_transition();
        assert!(retired.get(), "configuration drain must use current child termination");
        assert!(conn.child_mut().is_none());
        assert_eq!(conn.ended(), Some("configuration generation transition"));
        assert!(!conn.control(&mut NoSpawn, Instant::now()), "retired control cannot dispatch");
        conn.end_configuration_transition();
        assert_eq!(conn.ended(), Some("configuration generation transition"));
        assert!(conn.child_mut().is_none());
    }

    #[test]
    fn path_answer_submits_queued_enter_without_a_further_key() {
        let keys = b"ifc\t --help\r";
        for split in 0..=keys.len() {
            let (mut conn, _) = connection();
            mode(&mut conn, 1);
            input(&mut conn, &keys[..split]);
            input(&mut conn, &keys[split..]);
            assert!(conn.session.stdin.is_empty());
            assert!(conn.control(&mut NoSpawn, Instant::now()));
            assert_eq!(conn.session.stdin, b"ifconfig --help\n");
            assert!(conn.session.echo.ends_with(b"ifconfig --help\r\n"));
        }
    }

    #[test]
    fn control_dispatch_preserves_observed_typeahead_across_segmentations() {
        let command = [b"echo ".to_vec(), vec![b'C'; 4090]].concat();
        for chunk in [1, 7, 128, 256, 4096] {
            let (mut conn, _) = connection(); mode(&mut conn, 1);
            input(&mut conn, b"echo B\r");
            for part in command[..3712].chunks(chunk) { input(&mut conn, part); }
            mode(&mut conn, 0); mode(&mut conn, 1);
            for part in command[3712..].chunks(chunk) { input(&mut conn, part); }
            input(&mut conn, b"\r");
            assert_eq!(conn.session.stdin, [b"echo B\n".to_vec(), command.clone(), vec![b'\n']].concat());
            assert!(conn.session.echo.ends_with(b"\r\n"));
            conn.session.stdin.clear(); mode(&mut conn, 1);
            input(&mut conn, b"\x1b[A\r");
            assert_eq!(conn.session.stdin, b"echo B\n", "application draft was promoted into history");
        }
    }
    #[test]
    fn unread_inherited_stdin_policy_and_actual_session_retirement_are_explicit() {
        let (mut conn, retired) = connection();
        mode(&mut conn, 0); input(&mut conn, b"unread complete\rpartial");
        mode(&mut conn, 1); input(&mut conn, b" tail\r");
        // Completed input was already queued in the accepted base. The
        // proposed policy additionally preserves the unfinished draft.
        assert_eq!(conn.session.stdin, b"unread complete\npartial tail\n");
        conn.session.stdin.clear(); mode(&mut conn, 1); input(&mut conn, b"\x1b[A\r");
        assert_eq!(conn.session.stdin, b"\n", "unread application text entered history");
        input(&mut conn, b"retired unfinished");
        conn.end_shutdown(); assert!(retired.get());
        drop(conn);
        let (mut fresh, _) = connection(); mode(&mut fresh, 1);
        input(&mut fresh, b"\x1b[A\r"); assert_eq!(fresh.session.stdin, b"\n");
    }
    #[test]
    fn cancel_discards_server_queue_and_batch_tail_then_pauses_before_rearm() {
        let (mut conn, _) = connection();
        mode(&mut conn, 1);
        let event = input(&mut conn, b"echo first\r\x03echo must-not-run\r");
        assert!(event.interrupt);
        // Submission disarmed collection, but the shell still owns the read.
        assert_eq!(conn.session.stdin, b"\n", "wake once, never deliver cancelled queued lines");
        input(&mut conn, b"more cancelled input\r");
        assert_eq!(conn.session.stdin, b"\n");
        mode(&mut conn, 0);
        assert!(conn.session.stdin.is_empty(), "pause ACK must clear the server queue");
        input(&mut conn, b"late cancelled input\r");
        assert!(conn.session.stdin.is_empty());
        mode(&mut conn, 1);
        input(&mut conn, b"fresh\r");
        assert_eq!(conn.session.stdin, b"fresh\n");
    }

    #[test]
    fn initial_prompt_cannot_release_cancelled_input_before_pause() {
        let (mut conn, _) = connection();
        input(&mut conn, b"echo 'body\recho must-not-run\r\x03tail\r");
        assert!(conn.session.stdin.is_empty());
        mode(&mut conn, 1);
        input(&mut conn, b"still cancelled\r");
        assert!(conn.session.stdin.is_empty());
        mode(&mut conn, 0);
        mode(&mut conn, 1);
        input(&mut conn, b"fresh\r");
        assert_eq!(conn.session.stdin, b"fresh\n");
    }
    #[test]
    fn malformed_input_keeps_its_session_and_cannot_rearm_by_mode_change() {
        let (mut conn, retired) = connection();
        mode(&mut conn, 1);
        let event = input(&mut conn, &vec![b'x'; tty::MAX_LINE + 1]);
        assert!(event.interrupt && !retired.get());
        assert_eq!(conn.session.exit, None);
        assert!(!conn.session.stdin_closed);
        assert!(String::from_utf8_lossy(&conn.session.echo).contains("recovery required"));
        mode(&mut conn, 0); mode(&mut conn, 1);
        conn.session.stdin.clear();
        input(&mut conn, b"\x03echo suffix > /victim\r");
        assert!(conn.session.stdin.is_empty());
        let (mut fresh, _) = connection(); mode(&mut fresh, 1);
        input(&mut fresh, b"fresh\r"); assert_eq!(fresh.session.stdin, b"fresh\n");
    }
    #[test]
    fn actual_session_pads_only_an_inflight_record_and_resets_after_the_drain() {
        let source=b"echo one\necho two\n";
        let expected=[tty::paste::record::header(source.len()),source.to_vec()].concat();
        for cut in 0..=expected.len() {
            let(mut conn,retired)=connection();mode(&mut conn,1);
            input(&mut conn,&[b"\x1b[200~".as_slice(),source,b"\x1b[201~\r"].concat());
            assert_eq!(conn.session.stdin,expected);
            conn.session.record_write.written(&expected[..cut]);conn.session.stdin.drain(..cut);
            let padding=conn.session.record_write.cancel_padding(&conn.session.stdin);
            input(&mut conn,b"\x03echo stale\r");
            if let Some((header,left))=padding {
                let mut want=header;want.resize(want.len()+left,b'\n');want.push(b'\n');assert_eq!(conn.session.stdin,want);
            } else {assert_eq!(conn.session.stdin,b"\n");}
            mode(&mut conn,0);assert!(conn.session.stdin.is_empty());
            assert!(conn.session.record_write.cancel_padding(b"").is_none());
            mode(&mut conn,1);input(&mut conn,b"fresh\r");assert_eq!(conn.session.stdin,b"fresh\n");assert!(!retired.get());
        }
    }
    #[test]
    fn shell_source_mode_four_stays_in_the_same_session_and_early_code_is_latched() {
        let(mut conn,retired)=connection();mode(&mut conn,1);mode(&mut conn,4);
        assert!(conn.session.input_paused);assert!(conn.session.tty.as_ref().unwrap().input_refused());
        let display=String::from_utf8_lossy(&conn.session.echo);
        let code=display.split("terminal: type ").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
        input(&mut conn,format!("{code}\recho stale\r").as_bytes());
        // Mode 4 already acknowledged pause; recovery remains cancelled until
        // a second pause/drain/rearm. A fresh command then uses the same child.
        mode(&mut conn,0);mode(&mut conn,1);input(&mut conn,b"fresh\r");
        assert_eq!(conn.session.stdin,b"fresh\n");assert_eq!(conn.session.exit,None);assert!(!retired.get());
    }
    #[test]
    fn direct_exec_refusal_code_recovers_without_terminating_the_child() {
        let(mut conn,retired)=connection();conn.session.exec=true;
        conn.session.child.as_mut().unwrap().controlled=false;
        input(&mut conn,b"\xff");
        let shown=String::from_utf8_lossy(&conn.session.echo);
        let code=shown.split("terminal: type ").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
        input(&mut conn,format!("{code}\r").as_bytes());
        assert!(!conn.session.tty.as_ref().unwrap().input_refused(),"direct exec has no shell handshake to release refusal");
        input(&mut conn,b"fresh application input\r");
        assert_eq!(conn.session.stdin,b"fresh application input\n");
        assert!(!retired.get());assert_eq!(conn.session.exit,None);
    }
    #[test]
    fn direct_exec_refused_paste_recovers_at_end_in_the_same_packet() {
        let(mut conn,retired)=connection();conn.session.exec=true;
        conn.session.child.as_mut().unwrap().controlled=false;
        input(&mut conn,b"\x1b[200~\xffignored\n\x1b[201~");
        assert!(!conn.session.tty.as_ref().unwrap().input_refused());
        input(&mut conn,b"fresh\n");assert_eq!(conn.session.stdin,b"fresh\n");
        assert!(!retired.get());assert_eq!(conn.session.exit,None);
    }
    #[test]
    fn actual_random_code_recovers_the_same_session_and_drops_stale_tail() {
        let (mut conn, retired)=connection(); mode(&mut conn,1);
        input(&mut conn,b"\xffecho victim\r\x03");
        let display=String::from_utf8_lossy(&conn.session.echo);
        let code=display.split("terminal: type ").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
        assert_eq!(code.len(),16); assert!(code.bytes().all(|b| b.is_ascii_hexdigit()));
        mode(&mut conn,0); mode(&mut conn,1); conn.session.stdin.clear();
        input(&mut conn,b"wrong\r\x03echo victim\r"); assert!(conn.session.stdin.is_empty());
        let reply=format!("{code}\r\necho stale > /victim\r"); input(&mut conn,reply.as_bytes());
        assert!(!conn.session.tty.as_ref().unwrap().input_refused());
        assert!(!conn.session.stdin.windows(5).any(|b| b==b"stale"));
        mode(&mut conn,0); mode(&mut conn,1); input(&mut conn,b"echo fresh\r");
        assert_eq!(conn.session.stdin,b"echo fresh\n"); assert!(!retired.get()); assert_eq!(conn.session.exit,None);
    }
    #[test]
    fn incomplete_utf8_at_actual_session_eof_is_visible_and_refused() {
        let (mut conn, retired) = connection(); mode(&mut conn, 1);
        input(&mut conn, b"echo prefix\xc3");
        let event = conn.session.terminal_input(None, &conn.log_prefix, crate::foreground::boot_ticks(Instant::now()));
        assert!(event.interrupt && !retired.get());
        assert_eq!(conn.session.exit, None);
        assert_eq!(conn.session.stdin, b"\n");
        assert!(String::from_utf8_lossy(&conn.session.echo).contains("incomplete UTF-8"));
    }
}

#[cfg(test)]
#[path = "review02_conn.rs"]
mod review02_conn;
#[cfg(test)]
#[path = "terminal_mode_tests.rs"]
mod terminal_mode_tests;
#[cfg(test)]
#[path = "sftp_backpressure_tests.rs"]
mod sftp_backpressure_tests;

#[cfg(all(test, unix))]
#[path = "prompt_output_tests.rs"]
mod prompt_output_tests;

#[cfg(test)]
mod configuration_origin_consumer_tests {
    use super::*;
    struct Child { request: Option<ControlRequest>, replied: bool }
    impl SessionChild for Child {
        fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { Ok(Some(bytes.len())) }
        fn close_stdin(&mut self) {}
        fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
        fn terminate(&mut self) {}
        fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> { Ok(self.request.take()) }
        fn control_reply(&mut self, status: u8, _: &str) { assert_eq!(status, 0); self.replied = true; }
    }
    #[derive(Default)]
    struct Capture { origins: Vec<crate::config_owner::Origin>, fenced:bool, services: Vec<(u64, Vec<u8>)> }
    impl Spawner for Capture {
        type Child = Child;
        fn configuration_authentication_allowed(&self)->bool{!self.fenced}
        fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("not a machine request") }
        fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> { panic!("not spawning") }
        fn configuration_request(&mut self, origin: crate::config_owner::Origin, bytes: &[u8]) -> Result<String, String> {
            assert_eq!(crate::config_request::Request::decode(bytes)?, crate::config_request::Request::Show(None));
            self.origins.push(origin); Ok(String::new())
        }
        fn service_request(&mut self, session: u64, bytes: &[u8]) -> (u8, String) {
            self.services.push((session, bytes.to_vec()));
            (0, String::new())
        }
    }
    #[test]
    fn an_unauthenticated_connection_never_reaches_the_service_relay() {
        // Before authentication there is no session child, so no control
        // channel exists to carry SERVICE; pumping it relays nothing.
        let now = Instant::now();
        let mut pending: Connection<Child> = Connection::new(41, now);
        let mut capture = Capture::default();
        let key = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
        let identity = Identity { host_key: &key, authorized: &[] };
        let limits = Limits { auth_timeout: Duration::from_secs(30), idle_timeout: Duration::from_secs(1800), max_auth_failures: 6 };
        pending.pump(&mut capture, &identity, &limits, now);
        assert!(!pending.is_authenticated());
        assert!(pending.session.child.is_none());
        assert!(!pending.control(&mut capture, now), "no child, no control channel");
        assert!(capture.services.is_empty());
    }
    #[test]
    fn a_service_request_is_relayed_with_this_sessions_number_only() {
        let now = Instant::now();
        let mut capture = Capture::default();
        let frame = vec![9u8; crate::control::SERVICE_PAYLOAD];
        let mut conn: Connection<Child> = Connection::new(41, now);
        conn.session.child = Some(Child { request: Some(ControlRequest::Service(frame.clone())), replied: false });
        assert!(conn.control(&mut capture, now));
        assert!(conn.session.child.as_ref().unwrap().replied);
        assert_eq!(capture.services, [(41, frame)]);
    }
    #[test]
    fn preaccepted_unauthenticated_connection_is_fenced_while_independent_session_survives() {
        let now=Instant::now();let mut pending:Connection<Child>=Connection::new(41,now);let mut independent:Connection<Child>=Connection::new(42,now);
        independent.authenticated=true;independent.session.child=Some(Child{request:None,replied:false});
        let mut capture=Capture{fenced:true,..Default::default()};
        let key=SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7;32]));let identity=Identity{host_key:&key,authorized:&[]};
        let limits=Limits{auth_timeout:Duration::from_secs(30),idle_timeout:Duration::from_secs(1800),max_auth_failures:6};
        pending.pump(&mut capture,&identity,&limits,now);
        assert!(pending.ended().is_some(),"already accepted unauthenticated connection must stop before protocol authentication");
        independent.pump(&mut capture,&identity,&limits,now);
        assert!(independent.ended().is_none());assert!(independent.session.child.is_some());
    }
    #[test]
    fn actual_connection_control_preserves_its_admission_generation_and_remote_basis() {
        let now = Instant::now(); let mut capture = Capture::default();
        let admitted = |session, generation| {
            let mut conn = Connection::new(session, now);
            conn.configuration_generation(generation);
            conn.session.child = Some(Child { request: Some(ControlRequest::Configuration(
                crate::config_request::Request::Show(None).encode())), replied: false });
            conn
        };
        let mut old = admitted(41, 1);
        assert!(old.control(&mut capture, now));
        let mut candidate = admitted(42, 2);
        assert!(candidate.control(&mut capture, now));
        // Reusing the old actual Connection cannot borrow the new one's stamp.
        old.session.child.as_mut().unwrap().request = Some(ControlRequest::Configuration(
            crate::config_request::Request::Show(None).encode()));
        assert!(old.control(&mut capture, now));
        assert!(old.session.child.as_ref().unwrap().replied);
        assert!(candidate.session.child.as_ref().unwrap().replied);
        assert_eq!(capture.origins, [
            crate::config_owner::Origin { session: 41, generation: 1, local: false },
            crate::config_owner::Origin { session: 42, generation: 2, local: false },
            crate::config_owner::Origin { session: 41, generation: 1, local: false },
        ]);
    }
}

#[cfg(test)]
mod foreground_owner_tests {
    use super::*;
    use crate::keyboard_wire::{self as wire, Frame, Kind};
    struct Child { request: Option<ControlRequest>, events: Vec<Frame>, fifo: bool, fifo_error: bool, terminal: bool, outstanding: usize, dead: bool, interrupts: usize }
    impl SessionChild for Child {
        fn read_stdout(&mut self,_:&mut[u8])->io::Result<Option<usize>>{Ok(None)}
        fn read_stderr(&mut self,_:&mut[u8])->io::Result<Option<usize>>{Ok(None)}
        fn write_stdin(&mut self,_:&[u8])->io::Result<Option<usize>>{panic!("keys never use stdin")}
        fn close_stdin(&mut self){}
        fn try_wait(&mut self)->io::Result<Option<Exit>>{Ok(self.dead.then_some(Exit::Abnormal))}
        fn terminate(&mut self){self.dead=true;}
        fn interrupt(&mut self)->bool{self.interrupts+=1;true}
        fn control_request(&mut self,_:Instant)->Result<Option<ControlRequest>,String>{Ok(self.request.take())}
        fn foreground_provenance(&self)->wire::Provenance{wire::Provenance{stdin:if self.terminal{wire::InputKind::Terminal}else{wire::InputKind::Stream},stdout_terminal:self.terminal,stderr_terminal:self.terminal}}
        fn terminal_fifo_empty(&self)->io::Result<bool>{if self.fifo_error{Err(io::ErrorKind::BrokenPipe.into())}else{Ok(self.fifo)}}
        fn foreground_outstanding(&self)->io::Result<(usize,usize)>{Ok((self.outstanding,4096))}
        fn foreground_event(&mut self,bytes:&[u8],_:bool)->io::Result<bool>{
            let mut d=wire::Decoder::new(wire::Direction::ProducerToOwner);
            for &b in bytes {if let Some(f)=d.push(b).unwrap(){self.events.push(f);}}
            Ok(true)
        }
    }
    struct Spawn;
    impl Spawner for Spawn {
        type Child=Child;
        fn machine_request(&mut self,_:MachineRequest)->Result<String,String>{panic!()}
        fn spawn(&mut self,_:&Command,_:Option<&Terminal>)->io::Result<Child>{panic!()}
    }
    fn connection()->Connection<Child>{
        let mut c=Connection::new(42,Instant::now());c.session.tty=Some(LineDiscipline::new());
        c.session.child=Some(Child{request:None,events:vec![],fifo:true,fifo_error:false,terminal:true,outstanding:0,dead:false,interrupts:0});c
    }
    fn request(c:&mut Connection<Child>,kind:Kind,correlation:u64){
        request_at(c,kind,correlation,Instant::now());
    }
    fn request_at(c:&mut Connection<Child>,kind:Kind,correlation:u64,now:Instant){
        let provenance=wire::Provenance{stdin:wire::InputKind::Terminal,stdout_terminal:true,stderr_terminal:true}.encode();
        let frame=Frame::new(kind,2,9,correlation,if kind==Kind::Prepare{&provenance}else{&[]}).unwrap();
        let mut bytes=[0;wire::MAX_FRAME];let n=frame.encode(&mut bytes).unwrap();
        c.session.child.as_mut().unwrap().request=Some(ControlRequest::Foreground(bytes[..n].to_vec()));
        assert!(c.control(&mut Spawn,now));
    }
    fn aged_connection_retirement_case(committed:bool,full_queue:bool) {
        let mut c=connection();let start=Instant::now();
        c.started=start-Duration::from_millis(120_000);
        request_at(&mut c,Kind::Prepare,1,start);
        if committed {request_at(&mut c,Kind::Commit,2,start+Duration::from_millis(1));}
        if full_queue {c.session.child.as_mut().unwrap().outstanding=512;}
        let input_at=start+Duration::from_millis(2);
        c.session.terminal_input(Some(if full_queue {b"x"} else {b"\x03"}),"",crate::foreground::boot_ticks(input_at));
        assert_eq!(c.session.foreground.producer.phase(),crate::keyboard::Phase::Restoring);
        let almost_expired=input_at+Duration::from_millis(59_999);
        c.control(&mut Spawn,almost_expired);
        assert!(!c.session.child.as_ref().unwrap().dead,"retirement deadline started at zero");
        assert_eq!(c.session.foreground.producer.phase(),crate::keyboard::Phase::Restoring);
        assert_eq!(c.session.child.as_ref().unwrap().interrupts,1);
        request_at(&mut c,Kind::Retire,3,almost_expired);assert!(c.session.foreground.cooked());
        for mode in [0,1] {
            c.session.child.as_mut().unwrap().request=Some(ControlRequest::InputMode(mode, Vec::new()));
            c.control(&mut Spawn,almost_expired+Duration::from_millis(mode as u64+1));
        }
        c.session.terminal_input(Some(b"fresh\r"),"",crate::foreground::boot_ticks(almost_expired+Duration::from_millis(3)));
        assert_eq!(c.session.stdin,b"fresh\n");
    }
    // #fg-ticks: one producer, one clock. The connection start is placed 200 s before the host booted, so an
    // interval from it runs 200 000 ticks ahead of `boot_ticks`: a call site on the wrong clock sets or checks
    // a deadline that is off by more than three transition deadlines.
    fn boot_clock_acquiring() -> (Connection<Child>, Instant) {
        let now = Instant::now();
        let mut c = connection();
        c.started = now - Duration::from_millis(crate::foreground::boot_ticks(now) + 200_000);
        request_at(&mut c, Kind::Prepare, 1, now);
        assert_eq!(c.session.foreground.producer.phase(), crate::keyboard::Phase::Acquiring);
        (c, now)
    }
    #[test] fn connection_tick_checks_the_deadline_on_the_boot_clock() {
        let (mut c, now) = boot_clock_acquiring();
        c.control(&mut Spawn, now + Duration::from_millis(59_999));
        assert!(!c.session.child.as_ref().unwrap().dead, "a deadline set on the boot clock expired at once on an interval clock");
        assert_eq!(c.session.foreground.producer.phase(), crate::keyboard::Phase::Acquiring);
    }
    #[test] fn connection_request_sets_its_deadline_on_the_boot_clock() {
        let (mut c, now) = boot_clock_acquiring();
        c.control(&mut Spawn, now + Duration::from_millis(60_000));
        assert!(c.session.child.as_ref().unwrap().dead, "a deadline set on an interval clock never expired on the boot clock");
        assert_eq!(c.session.foreground.producer.phase(), crate::keyboard::Phase::Ended);
    }
    #[test] fn aged_connection_cooked_acquire_ctrlc_restoration_gets_current_deadline() {aged_connection_retirement_case(false,false);}
    #[test] fn aged_connection_keys_ctrlc_restoration_gets_current_deadline() {aged_connection_retirement_case(true,false);}
    #[test] fn aged_connection_full_queue_restoration_gets_current_deadline() {aged_connection_retirement_case(true,true);}
    #[test] fn actual_connection_preserves_pending_draft_queue_and_fifo(){
        for pending in 0..3 {
            let mut c=connection();
            if pending==0{c.session.terminal_input(Some(b"draft"),"", crate::foreground::boot_ticks(Instant::now()));}
            if pending==1{c.session.stdin.extend_from_slice(b"queued\n");}
            if pending==2{c.session.child.as_mut().unwrap().fifo=false;}
            request(&mut c,Kind::Prepare,1);
            if pending==2 {assert_eq!(c.session.child.as_ref().unwrap().events.last().unwrap().kind,Kind::Prepared);request(&mut c,Kind::Commit,2);}
            assert_eq!(c.session.child.as_ref().unwrap().events.last().unwrap().payload(),&[wire::Refusal::PendingInput as u8]);
            assert!(c.session.foreground.cooked());
            if pending==0{c.session.terminal_input(Some(b"\r"),"", crate::foreground::boot_ticks(Instant::now()));assert_eq!(c.session.stdin,b"draft\n");}
            if pending==1{assert_eq!(c.session.stdin,b"queued\n");}
        }
    }
    #[test] fn actual_connection_pending_paste_stays_cooked_but_raw_paste_retirement_quarantines(){
        let mut c=connection();request(&mut c,Kind::Prepare,1);
        c.session.terminal_input(Some(b"\x1b[200~literal"),"", crate::foreground::boot_ticks(Instant::now()));
        let queued=c.session.stdin.clone();request(&mut c,Kind::Commit,2);
        assert!(c.session.foreground.cooked());assert_eq!(c.session.stdin,queued);
        assert!(!c.session.tty.as_ref().unwrap().input_refused(),"acquisition never entered raw mode");
        let mut c=connection();request(&mut c,Kind::Prepare,1);request(&mut c,Kind::Commit,2);
        c.session.terminal_input(Some(b"\x1b[200~literal"),"", crate::foreground::boot_ticks(Instant::now()));request(&mut c,Kind::Retire,3);
        assert!(c.session.tty.as_ref().unwrap().input_refused());
        assert_eq!(c.session.child.as_ref().unwrap().interrupts,1);
    }
    #[test] fn actual_connection_unknown_fifo_and_dead_peer_restore_locally_without_fake_ack(){
        let mut c=connection();request(&mut c,Kind::Prepare,1);c.session.child.as_mut().unwrap().fifo_error=true;
        request(&mut c,Kind::Commit,2);assert!(c.session.foreground.cooked());
        assert_eq!(c.session.child.as_ref().unwrap().events.last().unwrap().payload(),&[wire::Refusal::Unavailable as u8]);
        let mut c=connection();request(&mut c,Kind::Prepare,1);request(&mut c,Kind::Commit,2);
        c.session.terminal_input(None,"", crate::foreground::boot_ticks(Instant::now()));assert!(c.session.child.as_ref().unwrap().dead);
        assert_eq!(c.session.foreground.producer.phase(),crate::keyboard::Phase::Ended);
        assert!(!c.session.child.as_ref().unwrap().events.iter().any(|f|f.kind==Kind::Restored));
    }
    #[test] fn actual_connection_lost_commit_and_prompt_before_restoration_end_only_this_conversation(){
        let mut c=connection();request(&mut c,Kind::Prepare,1);
        let expired=c.started+Duration::from_millis(60_001);c.control(&mut Spawn,expired);
        assert!(c.session.child.as_ref().unwrap().dead);
        let mut c=connection();request(&mut c,Kind::Prepare,1);request(&mut c,Kind::Commit,2);
        c.session.child.as_mut().unwrap().request=Some(ControlRequest::InputMode(1, Vec::new()));
        c.control(&mut Spawn,Instant::now());assert!(c.session.child.as_ref().unwrap().dead);
    }
    #[test] fn actual_connection_keys_are_immediate_independent_and_restore_before_cooked(){
        let mut c=connection();request(&mut c,Kind::Prepare,1);request(&mut c,Kind::Commit,2);
        c.session.terminal_input(Some(b"q"),"", crate::foreground::boot_ticks(Instant::now()));
        assert!(c.session.stdin.is_empty());assert!(c.session.echo.is_empty());
        assert_eq!(c.session.child.as_ref().unwrap().events.last().unwrap().payload(),b"q");
        request(&mut c,Kind::Retire,3);assert!(c.session.foreground.cooked());
        c.session.terminal_input(Some(b"fresh\r"),"", crate::foreground::boot_ticks(Instant::now()));assert_eq!(c.session.stdin,b"fresh\n");
    }
    #[test] fn nonreading_child_cannot_block_interrupt_and_nonpty_cannot_acquire(){
        let mut c=connection();c.session.child.as_mut().unwrap().terminal=false;request(&mut c,Kind::Prepare,1);
        assert_eq!(c.session.child.as_ref().unwrap().events.last().unwrap().payload(),&[wire::Refusal::NonTerminal as u8]);
        let mut c=connection();request(&mut c,Kind::Prepare,1);request(&mut c,Kind::Commit,2);
        c.session.child.as_mut().unwrap().outstanding=512;
        c.session.terminal_input(Some(b"x\x03"),"", crate::foreground::boot_ticks(Instant::now()));
        assert_eq!(c.session.child.as_ref().unwrap().interrupts,1);
        assert_eq!(c.session.foreground.producer.phase(),crate::keyboard::Phase::Restoring);
        request(&mut c,Kind::Retire,3);assert!(c.session.foreground.cooked());
    }
}

#[cfg(test)]
#[path = "idle_timeout_tests.rs"]
mod idle_timeout_tests;

#[cfg(test)]
mod fault_report_tests {
    use super::*;
    use crate::fault::Fault;

    struct Child;
    impl SessionChild for Child {
        fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn write_stdin(&mut self, _: &[u8]) -> io::Result<Option<usize>> { Ok(None) }
        fn close_stdin(&mut self) {}
        fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
        fn terminate(&mut self) {}
    }

    const PAGE: Fault = Fault { vector: 14, address: Some(0x100_0000_0010), error: Some(6), pc: None };
    const LINE: &str =
        "sshd: /bin/fault: fault: page fault writing 0x10000000010 (not mapped, error 0x6), vector 14\n";

    fn ended(exit: Exit) -> Connection<Child> {
        let mut c = Connection::new(7, Instant::now());
        c.session.program = "/bin/fault".into();
        c.session.exit = Some(exit);
        c.session.out_eof = true;
        c.session.err_eof = true;
        c
    }

    #[test]
    fn a_fault_is_status_128_and_abnormal_sends_none() {
        assert_eq!(Exit::Code(3).status(), Some(3));
        assert_eq!(Exit::Fault(PAGE).status(), Some(128));
        assert_eq!(Exit::Abnormal.status(), None);
    }

    #[test]
    fn exit_of_prefers_a_code_then_a_fault() {
        assert_eq!(exit_of(Some(0), Some(PAGE)), Exit::Code(0));
        assert_eq!(exit_of(None, Some(PAGE)), Exit::Fault(PAGE));
        assert_eq!(exit_of(None, None), Exit::Abnormal);
    }

    #[test]
    fn a_faulted_child_is_reported_once_on_stderr() {
        let mut c = ended(Exit::Fault(PAGE));
        assert!(c.session.queue_fault_report());
        assert_eq!(String::from_utf8_lossy(&c.session.notice), LINE);
        assert!(!c.session.queue_fault_report());
        assert_eq!(String::from_utf8_lossy(&c.session.notice), LINE);
    }

    #[test]
    fn a_terminal_session_gets_the_line_cooked() {
        let mut c = ended(Exit::Fault(PAGE));
        c.session.tty = Some(LineDiscipline::new());
        assert!(c.session.queue_fault_report());
        assert_eq!(String::from_utf8_lossy(&c.session.notice), LINE.replace('\n', "\r\n"));
    }

    #[test]
    fn a_brokered_fault_never_invents_an_address() {
        let mut c = ended(Exit::Fault(Fault { vector: 14, address: None, error: None, pc: None }));
        assert!(c.session.queue_fault_report());
        assert_eq!(String::from_utf8_lossy(&c.session.notice), "sshd: /bin/fault: fault: page fault, vector 14\n");
    }

    #[test]
    fn codes_and_abnormal_ends_add_no_report() {
        for exit in [Exit::Code(0), Exit::Code(128), Exit::Abnormal] {
            let mut c = ended(exit);
            assert!(!c.session.queue_fault_report());
            assert!(c.session.notice.is_empty());
        }
    }

    #[test]
    fn the_report_waits_for_the_childs_own_output() {
        let mut c = ended(Exit::Fault(PAGE));
        c.session.err_eof = false;
        assert!(!c.session.queue_fault_report());
        c.session.err_eof = true;
        assert!(c.session.queue_fault_report());
    }

    #[test]
    fn a_fault_holds_the_session_end_until_reported() {
        let mut c = ended(Exit::Fault(PAGE));
        assert!(!c.session.fault_report_done());
        c.session.queue_fault_report();
        assert!(c.session.fault_report_done());
        assert!(ended(Exit::Abnormal).session.fault_report_done());
    }

    #[test]
    fn force_end_skips_the_report() {
        let mut c = ended(Exit::Fault(PAGE));
        c.session.child = Some(Child);
        c.force_end();
        assert!(c.session.fault_report_done());
        assert!(c.session.notice.is_empty());
    }

    #[test]
    fn the_reported_program_is_the_argv0_actually_run() {
        let mut config = crate::Config::defaults();
        config.exec_mode = crate::ExecMode::Argv;
        let shell = config.shell.to_string_lossy().into_owned();
        let bin = config.bin_dir.to_string_lossy().into_owned();
        assert_eq!(config.program(&Command::Exec("/bin/sshtest fault".into())), "/bin/sshtest");
        assert_eq!(config.program(&Command::Exec("sshtest fault".into())), format!("{bin}/sshtest"));
        // A line the shell parses is the shell's child: the shell is named.
        assert_eq!(config.program(&Command::Exec("FOO=1 /bin/sshtest fault".into())), shell);
        assert_eq!(config.program(&Command::Exec("/bin/sshtest fault | cat".into())), shell);
        assert_eq!(config.program(&Command::Shell), shell);
        config.exec_mode = crate::ExecMode::Shell;
        assert_eq!(config.program(&Command::Exec("/bin/sshtest fault".into())), shell);
    }

    #[test]
    fn the_exec_program_is_the_reported_name() {
        assert_eq!(program_name(&Command::Exec("/bin/fault page --x".into())), "/bin/fault");
        assert_eq!(program_name(&Command::Shell), "shell");
        assert_eq!(program_name(&Command::Sftp), "sftp");
    }

    #[test]
    fn close_records_reclaim_start_once() {
        let mut c: Connection<Child> = Connection::new(42, Instant::now());
        assert!(c.reclaim_started.is_none());
        c.finish_normal("first close");
        let first = c.reclaim_started.expect("close timestamp");
        c.finish_normal("ignored duplicate close");
        assert_eq!(c.reclaim_started, Some(first));
        let mut forced: Connection<Child> = Connection::new(43, Instant::now());
        forced.force_end();
        assert!(forced.reclaim_started.is_some());
    }
}

#[cfg(test)]
#[path = "spawn_liveness_tests.rs"]
mod spawn_liveness_tests;

#[cfg(test)]
#[path = "admin_tests.rs"]
mod admin_tests;

#[cfg(all(test,unix))]
#[test]
fn transport_loss_reaps_only_remote_children_and_preserves_a_live_local_process(){
    use std::process::{Child,Stdio};
    use std::io::{Read,Write};
    use absd_fsd::generation::{Generation,Peer};
    struct Echo(Child, Rc<std::cell::Cell<bool>>);
    impl SessionChild for Echo {
        fn read_stdout(&mut self, b:&mut[u8])->io::Result<Option<usize>>{ self.0.stdout.as_mut().unwrap().read(b).map(Some) }
        fn read_stderr(&mut self,_:&mut[u8])->io::Result<Option<usize>>{Ok(None)}
        fn write_stdin(&mut self,b:&[u8])->io::Result<Option<usize>>{self.0.stdin.as_mut().unwrap().write(b).map(Some)}
        fn close_stdin(&mut self){self.0.stdin.take();}
        fn try_wait(&mut self)->io::Result<Option<Exit>>{self.0.try_wait().map(|s|s.map(|_|Exit::Abnormal))}
        fn terminate(&mut self){self.0.kill().unwrap();self.0.wait().unwrap();self.1.set(true);}
    }
    impl Drop for Echo{
        fn drop(&mut self){if !self.1.get(){let _=self.0.kill(); let _=self.0.wait();}}
    }
    let echo=||Echo(std::process::Command::new("cat").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap(),Rc::default());
    let mut local=echo();
    let pid=local.0.id();
    let mut owner=absd_fsd::session::Owner::new(Some(Generation{boot:[b'a';32],service:1,number:1}));
    let mut conns=Vec::new();
    for id in 1..=2 {
        let mut conn=Connection::new(id,Instant::now());
        let child=echo();
        let seen=child.1.clone();
        conn.session.child=Some(child);
        conns.push((conn,owner.remote().unwrap(),seen));
    }
    let (mut app,mut unrelated)=std::os::unix::net::UnixStream::pair().unwrap();
    let mut buf=[0;4];
    let path=std::env::temp_dir().join(format!("served-local-{}",pid));
    let mut open=std::fs::OpenOptions::new().create_new(true).write(true).read(true).open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    open.write_all(b"live").unwrap();
    local.write_stdin(b"same").unwrap();
    app.write_all(b"live").unwrap();
    let mut ledger=crate::split::lost(&mut owner,Peer{pid:7,handle:33,endpoint:9,issuer:[2,1]},||{
        for (conn,permit,_) in &mut conns {assert!(!permit.live());conn.transport_lost();}
    }).unwrap();
    for (conn,permit,seen) in conns{
        assert!(seen.get() && conn.ended().is_some());
        assert!(ledger.process(&permit));
    }
    assert!(owner.remote().is_err());
    assert_eq!(local.0.id(),pid);
    assert_eq!(local.read_stdout(&mut buf).unwrap(),Some(4));
    assert_eq!(&buf,b"same");
    local.write_stdin(b"work").unwrap();
    assert_eq!(local.read_stdout(&mut buf).unwrap(),Some(4));
    assert_eq!(&buf,b"work");
    std::io::Seek::rewind(&mut open).unwrap();
    open.read_exact(&mut buf).unwrap();
    assert_eq!(&buf,b"live");
    unrelated.read_exact(&mut buf).unwrap();
    assert_eq!(&buf,b"live");
}
