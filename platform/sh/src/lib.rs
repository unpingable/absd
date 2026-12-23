//! Native ABSD shell: upstream conch grammar and a capability-aware executor.
//! Scripts and control flow use `language`; pipelines retain explicit process
//! handles, filesystem authority and bounded session interruption.

use std::io::{self, Write};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::cell::RefCell;
#[path = "../../ssh/terminal/src/input_record.rs"]
#[allow(dead_code)]
// Tests compile the real SSH producer beside the shell consumer in separate module scopes.
#[cfg_attr(test, allow(clippy::duplicate_mod))]
mod input_record;
pub use input_record::PREFIX as INPUT_RECORD_PREFIX;
mod enroll;
mod service_view;
mod config_view;
mod fault;
pub use fault::{Arch, Fault};

pub fn describe_native_fault(fault: &Fault) -> String {
    fault::describe(Arch::NATIVE, fault)
}
mod crash;
pub use crash::CrashRecord;
mod language;
#[cfg(any(target_os = "absd", test))]
#[path = "../../ssh/terminal/src/completion.rs"]
#[allow(dead_code)]
#[cfg_attr(test, allow(clippy::duplicate_mod))]
pub mod completion;
#[cfg(any(target_os = "absd", test))]
pub mod path_completion;
mod prompt;
mod streams;
use streams::{Destination, Endpoint, outer_streams};

/// The fixed directory searched for a bare command name.
pub const BIN_DIR: &str = "/bin";
#[path = "../../served-core/src/config_request.rs"]
#[allow(dead_code)]
pub mod config_request;
#[path = "../../served-core/src/service_request.rs"]
pub mod service_request;

/// The prompt written before each line read from standard input.
pub const PROMPT: &str = "absd$ ";
/// Status of a command that could not be found.
pub const STATUS_NOT_FOUND: i32 = 127;
/// Status of a command that was found but could not be started.
pub const STATUS_REFUSED: i32 = 126;
/// Status of a child that ended without an exit code: a fault, or killed.
/// ABSD has no signals, so there is no 128+n; the stderr line says why.
pub const STATUS_ABNORMAL: i32 = 128;
/// Status of a pipeline ended by ^C.
pub const STATUS_INTERRUPTED: i32 = 130;
/// Status of a usage error in the shell itself or a builtin.
pub const STATUS_USAGE: i32 = 2;
/// Status of a redirection the shell could not open or complete.
pub const STATUS_REDIRECT: i32 = 1;

/// How a child ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exit {
    Code(i32),
    /// Faulted: the kernel's vector, address and error code.
    Fault(Fault),
    /// Ended without an exit code for another reason (killed).
    Other,
    /// Ended by the shell on ^C.
    Interrupted,
    /// The supervisor withdrew display and input, then observed child reap.
    DisplayRevoked,
}

/// What the shell asks the server that started its session (sshd).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRequest<'a> {
    /// A `shutdown` or `reboot` command's words, decided by the server.
    Machine(&'a str),
    Passwd,
    Network,
    Clock(&'a str),
    /// This session's processes.
    List,
    Configuration(&'a [u8]),
    /// One operator service-control frame (`svc`), relayed to init.
    Service(&'a [u8]),
}

/// Where a started command's standard input comes from.
#[derive(Debug)]
pub enum Input<S> {
    /// The shell's own standard input.
    Inherit,
    /// End-of-file without borrowing the session's input.
    Null,
    /// The previous command's standard output (a pipe between them).
    Previous,
    /// Bytes the shell writes into a pipe and then closes (a builtin's
    /// output at the head of a pipeline).
    Bytes(Vec<u8>),
    /// A file the shell opened; the shell copies it into a pipe.
    File(S),
}

/// Where a started command's standard output or error goes.
#[derive(Debug)]
pub enum Output<W> {
    /// The shell's own stream.
    Inherit,
    /// Explicit inheritance across stdout and stderr slots.
    ParentStdout,
    ParentStderr,
    /// Child stderr shares the resolved stdout endpoint.
    SameAsStdout,
    /// Shell-provided /dev/null output, consumed without a filesystem object.
    Discard,
    /// The next command's standard input (either output stream).
    Next,
    /// Bounded stdout collected by command substitution.
    Capture(Capture),
    /// Stream inherited from an interpreted script or compound redirection.
    Shared(SharedSink<W>),
}

/// The filesystem authority a started command gets, never more than the
/// shell's own: the shell's, the shell's read-only (`ro CMD`), none
/// (`nofs CMD`), or an explicit narrower list (`access run`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Authority {
    Shell,
    ReadOnly,
    None,
    Mounts(Vec<(String, bool)>),
}

/// Leading `ro` / `nofs` words: the authority they ask for and the command
/// after them.
pub fn authority(words: &[String]) -> (Authority, &[String]) {
    match words.first().map(String::as_str) {
        Some("ro") => (Authority::ReadOnly, &words[1..]),
        Some("nofs") => (Authority::None, &words[1..]),
        _ => (Authority::Shell, words),
    }
}

/// A leading `net` word (#225): the command is handed one of the session's
/// network request channels (startup roles 26/27), on which it asks the
/// issuer in the NIC holder for outbound grants. Its standard streams are
/// untouched, so pipelines and redirections work as usual. Nothing is
/// granted by the word itself: the issuer's policy decides every request.
pub fn network(words: &[String]) -> (bool, &[String]) {
    match words.first().map(String::as_str) {
        Some("net") => (true, &words[1..]),
        _ => (false, words),
    }
}

fn graphical(words: &[String]) -> (bool, &[String]) {
    match words.split_first() {
        Some((word, rest)) if word == "graphical" => (true, rest),
        _ => (false, words),
    }
}

fn stage_authority<H: Host>(host: &mut H, words: &[String], cwd: &str) -> io::Result<(Authority, Vec<String>)> {
    if words.first().map(String::as_str) == Some("access") && words.get(1).map(String::as_str) == Some("run") {
        let (program, args, authority) = host.access_run(&words[2..], cwd)?;
        let mut command = vec![program];
        command.extend(args);
        Ok((authority, command))
    } else {
        let (authority, words) = authority(words);
        Ok((authority, words.to_vec()))
    }
}

/// `pkg run` needs one direct child; every other command keeps the ordinary
/// descendant-spawn narrowing. Package arguments do not widen this decision.
pub fn package_launch(program: &str, args: &[String]) -> bool {
    program == "/bin/pkg" && args.len() >= 2 && args[0] == "run"
}

/// One command of a pipeline, ready to start.
#[derive(Debug)]
pub struct Stage<S, W> {
    /// Absolute program path.
    pub program: String,
    pub lookup_error: Option<io::Error>,
    pub args: Vec<String>,
    pub cwd: String,
    /// Complete child environment, including command-local assignments.
    pub env: Vec<(String, String)>,
    /// What of the shell's filesystem authority the command gets: its own, a
    /// read-only or empty view, or an explicit narrower mount list.
    pub authority: Authority,
    /// Started with `net`: it receives one network request channel.
    pub network: bool,
    /// Started with `graphical` through an authorized local terminal.
    pub graphical: bool,
    pub stdin: Input<S>,
    pub stdout: Output<W>,
    pub stderr: Output<W>,
}

impl<S, W> Stage<S, W> {
    /// Whether stream copying uses this shell's filesystem channel concurrently
    /// with the child. Such a child must receive a spare, never borrow ours.
    pub fn copies_files(&self) -> bool {
        matches!(self.stdin, Input::File(_)) || matches!(self.stdout, Output::Shared(_)) || matches!(self.stderr, Output::Shared(_))
    }
}

/// What became of one stage.
#[derive(Debug)]
pub struct Ran {
    /// How it ended, or why it could not start.
    pub exit: io::Result<Exit>,
    /// A failure copying between its pipes and its redirection files.
    pub redirect: Option<io::Error>,
}

pub use absd_utils::authpath::Observation;

#[derive(Debug)]
pub struct Traced {
    pub ran: Ran,
    pub observation: Observation,
}

/// The shell's disposition for managed Ctrl-C during execution.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InterruptDisposition {
    #[default]
    Default,
    Trapped,
    Ignored,
}

/// A decimal process ID or a shell-local job number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobId {
    Pid(u32),
    Number(u32),
}

/// What the shell needs from the platform.
pub trait Host {
    /// A file opened for reading with the shell's own authority.
    type Source: io::Read;
    /// A file opened for writing with the shell's own authority; `flush`
    /// makes what was written durable.
    type Sink: io::Write;

    /// Opens `path` (absolute) for reading.
    fn open_read(&mut self, path: &str) -> io::Result<Self::Source>;
    /// Opens `path` (absolute) for writing: created if missing, truncated
    /// unless `append`.
    fn open_write(&mut self, path: &str, append: bool) -> io::Result<Self::Sink>;
    /// Starts every stage in order, connecting `Previous`/`Next` with a
    /// pipe whose ends go only to the two children (the shell keeps no
    /// copy once both have started), copies `Bytes`/`File` inputs and
    /// `File` outputs through pipes, and waits for all of them. One result
    /// per stage, in order.
    fn run(&mut self, stages: Vec<Stage<Self::Source, Self::Sink>>) -> Vec<Ran>;
    fn start_job(
        &mut self,
        _stages: Vec<Stage<Self::Source, Self::Sink>>,
        _label: String,
        _pipefail: bool,
    ) -> io::Result<u32> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Each listing contains the job number, the last stage PID and the label.
    fn jobs(&mut self) -> Vec<(u32, u32, String)> {
        Vec::new()
    }
    fn wait_job(&mut self, _id: Option<u32>, _err: &mut dyn Write) -> io::Result<i32> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn kill_job(&mut self, _id: JobId) -> io::Result<()> {
        Err(io::ErrorKind::NotFound.into())
    }
    fn report_job_faults(&mut self, _err: &mut dyn Write) {}
    fn end_jobs(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Resolve `access run` inside the shell, whose spawn right and current
    /// FSD channel are retained until the ordinary stage starts.
    fn access_run(&mut self, args: &[String], cwd: &str) -> io::Result<(String, Vec<String>, Authority)> {
        let _ = (args, cwd);
        Err(io::ErrorKind::Unsupported.into())
    }
    fn run_traced(&mut self, stages: Vec<Stage<Self::Source, Self::Sink>>) -> io::Result<Vec<Traced>> {
        let _ = stages;
        Err(io::ErrorKind::Unsupported.into())
    }
    fn graphical_pointer_source(&self) -> Option<&'static str> { None }
    fn graphical_ps2_resyncs(&self) -> Option<u64> { None }

    fn inspect(&mut self, pid: u64) -> io::Result<Observation> {
        let _ = pid;
        Err(io::ErrorKind::Unsupported.into())
    }
    fn check(&mut self, loss: bool) -> io::Result<Observation> {
        let _ = loss;
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Whether `path` (absolute) names a directory.
    fn is_dir(&mut self, path: &str) -> io::Result<bool>;
    /// Whether the caller's filesystem view contains a candidate program.
    fn is_executable(&mut self, path: &str) -> io::Result<bool> {
        self.is_dir(path).map(|directory| !directory)
    }
    /// Asks the server that started this session; its status and text.
    /// `Unsupported` when this shell has no session control channel.
    fn session_request(&mut self, request: SessionRequest) -> io::Result<(i32, String)>;
    /// Wait about `ticks` before asking again (`svc` polling an outcome).
    fn pause(&mut self, ticks: u64) {
        let _ = ticks;
    }
    /// The interactive loop read a whole line; collect pending control
    /// events before deciding whether its input may execute.
    fn line_read(&mut self) {}
    /// 1/2 arm primary/continuation reads; 3 acknowledges a completed read
    /// without transferring pending input to an application; 0 enters actual
    /// program input. Script/application input never enables command history.
    fn prompt_input(&mut self, _mode: u8) {}
    fn prompt_text(&mut self, _text: &str) {}
    /// Read one physical line or one complete approved paste source. Native
    /// controlled sessions keep source separate from inherited application stdin.
    fn read_interactive(&mut self, input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> { read_interactive_plain(input, text) }
    fn read_prompt(&mut self, input: &mut dyn io::BufRead, text: &mut String, _cwd: &str, _home: &str, _path: &str) -> io::Result<usize> {
        self.read_interactive(input, text)
    }
    fn input_limit_notice(&self) -> &'static str { "absd-sh: input exceeds 1 MiB" }
    /// A prompt interrupt wakes the input read and cancels accumulated syntax.
    fn prompt_cancelled(&mut self) -> bool { false }
    /// Pause the producer and discard pending interactive input after cancellation.
    fn discard_pending_input(&mut self) {}
    /// Enter bounded recovery only when this frontend can actually quarantine
    /// input. Other frontends retain their existing source-limit refusal.
    fn refuse_interactive_input(&mut self) -> bool { false }
    /// Whether this frontend owns an input quarantine (PTY paste records or
    /// local-console plain discard). Such a frontend that cannot enter it
    /// keeps the source-limit exit; the others get the shell's own discard.
    fn input_quarantine(&self) -> bool { false }
    /// Eight unpredictable bytes for the shell-owned discard's recovery code,
    /// or `None` when no entropy is available (the discard then persists).
    fn recovery_entropy(&mut self) -> Option<[u8; 8]> { None }
    /// Current observed terminal size; zero fields stay unknown.
    fn terminal_size(&self) -> Option<(u32, u32)> { None }
    /// Update the disposition before polling or supervising any further work.
    fn set_interrupt_disposition(&mut self, _disposition: InterruptDisposition) {}
    /// Poll control while executing builtins or loops. Only cooperative
    /// interrupts return true. The caller checks ended() for forced endings.
    fn interrupted(&mut self) -> bool { false }
    /// An explicit managed END notification, distinct from a lost channel.
    fn termination_requested(&self) -> bool {
        false
    }
    /// The session has ended (the server said so): every command this
    /// shell started is gone, and the shell exits without reading on.
    fn ended(&self) -> bool {
        false
    }
    /// Playback device observation through this shell's foreground permit.
    fn sound_device(&self) -> Option<&'static str> { None }
    fn sound_underruns(&self) -> Option<u64> { None }

    /// The most recent crash record of a child this shell started with
    /// crash records on (#231), for the explicit `lastcrash` builtin only.
    fn last_crash(&mut self) -> Option<CrashRecord> {
        None
    }
}

/// A redirection target as written (resolved against the working
/// directory when the line runs).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Redirect {
    File { fd: u8, path: String, append: bool },
    Dup { fd: u8, from: u8 },
}

/// One command of a parsed line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommandInput {
    File(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Command {
    pub words: Vec<String>,
    default_path: bool,
    stage_label: Option<String>,
    pub stdin: Option<CommandInput>,
    pub redirects: Vec<Redirect>,
}

pub fn resolve(cwd: &str, path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined = if path.starts_with('/') { path.to_string() } else { format!("{cwd}/{path}") };
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    if parts.is_empty() { "/".to_string() } else { format!("/{}", parts.join("/")) }
}

/// Whether the shell continues after a line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    Continue,
    Exit(i32),
}

pub struct Shell<H: Host> {
    #[cfg(not(feature="no-ssh"))]
    enrollment: Option<String>,
    pub host: H,
    pub cwd: String,
    /// The last command's status (`$?`).
    pub status: i32,
    graphical_end: Option<(String, &'static str, i32)>,
    vars: BTreeMap<String, String>,
    exported: BTreeSet<String>,
    positional: Vec<String>,
    functions: BTreeMap<String, language::Function>,
    function_source: Rc<BTreeMap<usize, String>>,
    aliases: BTreeMap<String, language::Alias>,
    loop_control: Option<bool>,
    loop_depth: usize,
    return_scope: language::ReturnScope,
    depth: usize,
    steps: usize,
    halted: bool,
    traps: BTreeMap<language::Trap, String>,
    handling_trap: bool,
    last_job: Option<u32>,
    job_notices: bool,
    substitution_status: Option<i32>,
    report_native_status: bool,
    errexit: bool,
    pipefail: bool,
    errexit_suppressed: usize,
    exited_on_error: bool,
    status_ignored: bool,
    output_context: [Endpoint<H::Sink>; 2],
}

/// Shared owned stream for script/compound redirections, borrowed only per write.
#[derive(Debug)]
pub struct SharedSink<W>(Rc<RefCell<W>>);
impl<W> Clone for SharedSink<W> { fn clone(&self) -> Self { Self(self.0.clone()) } }
impl<W> SharedSink<W> {
    pub(crate) fn with_mut<T>(&self, body: impl FnOnce(&mut W) -> T) -> T { body(&mut self.0.borrow_mut()) }
}
impl<W: Write> Write for SharedSink<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.with_mut(|writer| writer.write(bytes)) }
    fn flush(&mut self) -> io::Result<()> { self.with_mut(|writer| writer.flush()) }
}

/// Command substitution output stays bounded and is drained concurrently with pipes.
#[derive(Clone, Debug)]
pub struct Capture(Rc<RefCell<Vec<u8>>>, Rc<std::cell::Cell<bool>>);
pub const MAX_SCRIPT_BYTES: usize = 1024 * 1024;
impl Capture {
    pub fn new() -> Self { Self(Rc::new(RefCell::new(Vec::new())), Rc::new(std::cell::Cell::new(false))) }
    fn bytes(&self) -> Vec<u8> { self.0.borrow().clone() }
}
impl Default for Capture {
    fn default() -> Self { Self::new() }
}
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut buf = self.0.borrow_mut();
        if buf.len().saturating_add(bytes.len()) > MAX_SCRIPT_BYTES {
            self.1.set(true);
            return Err(io::Error::other("command substitution exceeds 1 MiB"));
        }
        buf.extend_from_slice(bytes); Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

/// Builtins that only write output, allowed at the head of a pipeline.
fn is_output_builtin(name: &str) -> bool {
    matches!(name, "which" | "pwd" | "clear" | "echo" | "status" | "ps" | "help" | "authpath" | "lastcrash")
}

/// Builtins that act on the session or the shell: alone on a line only.
fn is_control_builtin(name: &str) -> bool {
    matches!(name, "task" | "cd" | "exit" | "shutdown" | "reboot" | "passwd" | "network" | "clock" | "hostname" | "config" | "svc") || (cfg!(not(feature="no-ssh")) && name=="ssh-enroll")
}

fn is_builtin(name: &str) -> bool {
    is_output_builtin(name) || is_control_builtin(name)
}

/// A diagnostic for a redirection the shell could not open.
fn open_error(path: &str, writing: bool, error: &io::Error) -> String {
    match (writing, error.kind()) {
        (true, io::ErrorKind::ReadOnlyFilesystem) => {
            format!("absd-sh: {path}: cannot write: read-only here")
        }
        (_, io::ErrorKind::NotFound) => format!("absd-sh: {path}: not found"),
        (_, io::ErrorKind::IsADirectory) => format!("absd-sh: {path}: is a directory"),
        (true, _) => format!("absd-sh: {path}: cannot open for writing: {error}"),
        (false, _) => format!("absd-sh: {path}: cannot open: {error}"),
    }
}

impl<H: Host> Shell<H> {
    pub fn new(host: H, cwd: String) -> Self {
        Self { #[cfg(not(feature="no-ssh"))] enrollment: None, host, cwd: cwd.clone(), status: 0, graphical_end: None,
            vars: BTreeMap::from([("PATH".into(), "/bin".into()), ("HOME".into(), "/".into()), ("PWD".into(), cwd.clone())]),
            exported: BTreeSet::from(["PATH".into(), "HOME".into(), "PWD".into()]),
            positional: vec!["sh".into()], functions: BTreeMap::new(), function_source: Rc::default(), aliases: BTreeMap::new(),
            loop_control: None, loop_depth: 0, return_scope: language::ReturnScope::Outside,
            depth: 0, steps: 0, halted: false, traps: BTreeMap::new(), handling_trap: false, last_job: None, job_notices: false,
            substitution_status: None, report_native_status: true, errexit: false, pipefail: false, errexit_suppressed: 0, exited_on_error: false, status_ignored: false, output_context: outer_streams(),
        }
    }

    fn search_path(&self, default_path: bool) -> &str {
        if default_path {
            BIN_DIR
        } else {
            self.vars.get("PATH").map_or(BIN_DIR, String::as_str)
        }
    }

    fn locate(&mut self, name: &str, default_path: bool) -> io::Result<String> {
        if name.contains('/') {
            return Ok(resolve(&self.cwd, name));
        }
        let path = self.search_path(default_path).to_string();
        let mut refusal = None;
        for directory in path.split(':').filter(|_| !name.is_empty()) {
            let directory = resolve(&self.cwd, directory);
            let candidate = resolve(&directory, name);
            match self.host.is_executable(&candidate) {
                Ok(true) => return Ok(candidate),
                Ok(false) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(error) => {
                    refusal.get_or_insert(error);
                }
            }
        }
        Err(refusal.unwrap_or_else(|| io::ErrorKind::NotFound.into()))
    }

    /// Runs one line: its pipelines in order, each after the join before it
    /// allows (`&&` needs status 0, `||` needs another), until one exits
    /// the shell, is interrupted, or the session has ended. Builtin output
    /// goes to `out`, diagnostics to `err`.
    pub fn run_line(&mut self, line: &str, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        self.steps = 0;
        self.halted = false;
        self.eval_text(line, out, err)
    }

    fn eval_text(&mut self, line: &str, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        match language::parse_program(line) {
            Ok(program) => match self.eval_parsed(&program, out, err) {
                Ok(flow) => flow,
                Err(error) => {
                    let _ = writeln!(err, "absd-sh: {error}");
                    self.status = STATUS_USAGE;
                    Flow::Continue
                }
            },
            Err(error) => {
                let _ = writeln!(err, "absd-sh: {error}");
                self.status = STATUS_USAGE;
                Flow::Continue
            }
        }
    }

    fn execute(&mut self, commands: Vec<Command>, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        let (status, flow, interrupted) = match commands.as_slice() {
            [single] if single.words == ["why", "sound"] || single.words == ["why", "graphical"] => {
                let (status, flow) = self.builtin_line(single, out, err);
                (status, flow, false)
            }
            [single] if is_builtin(&single.words[0]) && !(single.words[0] == "ps" && single.words.len() > 1) => {
                let (status, flow) = self.builtin_line(single, out, err);
                (status, flow, false)
            }
            _ => {
                let (status, interrupted) = self.pipeline(commands, out, err);
                (status, Flow::Continue, interrupted)
            }
        };
        self.status = status;
        self.halted |= interrupted || (self.host.ended() && !self.handling_trap);
        let _ = out.flush();
        flow
    }

    /// Opens the shell's own redirections of a builtin run alone.
    fn builtin_line(&mut self, command: &Command, out: &mut dyn Write, err: &mut dyn Write) -> (i32, Flow) {
        let name = command.words[0].as_str();
        if !is_output_builtin(name)
            && (command.stdin.is_some() || !command.redirects.is_empty())
        {
            let _ = writeln!(err, "absd-sh: {name}: takes no redirection");
            return (STATUS_USAGE, Flow::Continue);
        }
        if matches!(command.stdin, Some(CommandInput::Bytes(_))) {
            let _ = writeln!(err, "absd-sh: heredocs require a native consuming command");
            return (STATUS_USAGE, Flow::Continue);
        }
        if let Some(CommandInput::File(path)) = &command.stdin
            && path != "/dev/null"
        {
            // Opened (and so checked) as any command's would be; unread.
            let path = resolve(&self.cwd, path);
            if let Err(error) = self.host.open_read(&path) {
                let _ = writeln!(err, "{}", open_error(&path, false, &error));
                return (STATUS_REDIRECT, Flow::Continue);
            }
        }
        let destinations = match self.resolve_outputs(command, false) {
            Ok(outputs) => outputs,
            Err(error) => {
                let _ = writeln!(err, "{error}");
                return (STATUS_REDIRECT, Flow::Continue);
            }
        };
        let context = self.output_context.clone();
        let (status, flow) = streams::with_writers(&destinations, &context, out, err, |out, err| {
            self.builtin(&command.words, out, err)
        });
        let status = match streams::flush(&destinations) {
            Ok(()) => status,
            Err(error) => { let _ = writeln!(err, "absd-sh: {error}"); STATUS_REDIRECT }
        };
        (status, flow)
    }

    fn builtin(&mut self, words: &[String], out: &mut dyn Write, err: &mut dyn Write) -> (i32, Flow) {
        let (name, args) = words.split_first().expect("non-empty");
        match name.as_str() {
            "exit" => match args {
                [] => (self.status, Flow::Exit(self.status)),
                [n] => match n.parse::<i32>() {
                    Ok(n) => (n, Flow::Exit(n)),
                    Err(_) => {
                        let _ = writeln!(err, "absd-sh: exit: {n}: not a number");
                        (STATUS_USAGE, Flow::Continue)
                    }
                },
                _ => {
                    let _ = writeln!(err, "absd-sh: exit: too many arguments");
                    (STATUS_USAGE, Flow::Continue)
                }
            },
            "cd" => (self.cd(args, err), Flow::Continue),
            "clear" if args.is_empty() => (write_text(out, err, "\x1b[2J\x1b[H"), Flow::Continue),
            "clear" => {
                let _ = writeln!(err, "usage: clear");
                (STATUS_USAGE, Flow::Continue)
            },
            "which" => {
                let names = match args {
                    [flag, rest @ ..] if flag == "--" => rest,
                    _ => args,
                };
                if names.is_empty() || (names.len() == args.len() && names[0].starts_with('-')) {
                    let _ = writeln!(err, "usage: which [--] NAME ...");
                    return (STATUS_USAGE, Flow::Continue);
                }
                let mut status = 0;
                for name in names {
                    match self.locate(name, false) {
                        Ok(path) if !name.contains('/') || matches!(self.host.is_executable(&path), Ok(true)) => {
                            let written = write_line(out, err, &path);
                            if written != 0 { return (written, Flow::Continue); }
                        }
                        _ => status = 1,
                    }
                }
                (status, Flow::Continue)
            }
            "pwd" => (write_line(out, err, &self.cwd.clone()), Flow::Continue),
            "echo" => match args.split_first() {
                Some((flag, rest)) if flag == "-n" => (write_text(out, err, &rest.join(" ")), Flow::Continue),
                _ => (write_line(out, err, &args.join(" ")), Flow::Continue),
            },
            "status" => (write_line(out, err, &self.status.to_string()), Flow::Continue),
            "why" if args == ["graphical"] => {
                let report = self.graphical_end.as_ref().map_or_else(
                    || "no graphical termination recorded".to_owned(),
                    |(name, reason, status)| format!("{name}: {reason} (status {status})"),
                );
                let mut report = match self.host.graphical_pointer_source() {
                    Some(source) => format!("{report}\npointer: {source} (foreground Session only)"),
                    None => report,
                };
                if let Some(count) = self.host.graphical_ps2_resyncs() {
                    report.push_str(&format!("\nPS/2 pointer resyncs: {count}"));
                }
                (write_line(out, err, &report), Flow::Continue)
            }
            "why" if args == ["sound"] => {
                let device = self.host.sound_device().unwrap_or("device state unavailable to this shell");
                let mut report = format!("sound: foreground graphical lease required; {device}");
                if let Some(count) = self.host.sound_underruns() {
                    report.push_str(&format!("; HDA underruns={count}"));
                }
                (write_line(out, err, &report), Flow::Continue)
            }
            "help" => match args {
                [] => {
                    let rc = write_text(out, err, HELP);
                    #[cfg(not(feature = "no-ssh"))]
                    let rc = if rc == 0 {
                        write_text(out, err, "  help ssh       Enable SSH from the local console.\n")
                    } else { rc };
                    (rc, Flow::Continue)
                }
                #[cfg(not(feature = "no-ssh"))]
                [topic] if topic == "ssh" => (write_text(out, err, enroll::HELP), Flow::Continue),
                [topic] if topic == "shell" => (write_text(out, err, HELP_SHELL), Flow::Continue),
                _ => {
                    let _ = writeln!(err, "Unknown help topic. Type help or help shell.");
                    (STATUS_USAGE, Flow::Continue)
                }
            },
            "authpath" => (self.authpath(args, out, err), Flow::Continue),
            "lastcrash" if !args.is_empty() => {
                let _ = writeln!(err, "absd-sh: lastcrash: takes no arguments");
                (STATUS_USAGE, Flow::Continue)
            }
            "lastcrash" => match self.host.last_crash() {
                Some(record) => (write_text(out, err, &crash::report(&record)), Flow::Continue),
                None => {
                    let _ = writeln!(err, "absd-sh: lastcrash: no crash record (no child of this shell has faulted with crash records on)");
                    (1, Flow::Continue)
                }
            },
            "ps" if !args.is_empty() => {
                let _ = writeln!(err, "absd-sh: ps: takes no arguments (it lists this session)");
                (STATUS_USAGE, Flow::Continue)
            }
            "ps" => (self.ask(name, SessionRequest::List, out, err), Flow::Continue),
            "network" if args == ["help"] => (write_text(out, err, NETWORK_HELP), Flow::Continue),
            "task" if args == ["help"] => (write_text(out, err, concat!(
                "task submit [--key NAME] [--read PATH] [--write-dir DIR] -- PROGRAM ARGS [:: PROGRAM ARGS]\n",
                "Use disjoint paths below /home/operator/Documents. Writes require a key.\n",
                "Shortcuts: task submit sleep SECONDS | wc FILE | sha256sum FILE\n",
                "task status [ID] | lookup NAME | output ID [OFFSET] | cancel ID\n",
                "task settle ID inspected | retry ID NEWKEY | forget ID\n",
                "After a lost reply, look up the key first. Inspect writes before retry.\n",
            )), Flow::Continue),
            "task" => {
                let request=format!("JOB1{}",args.join("\0"));
                (self.ask(name,SessionRequest::Configuration(request.as_bytes()),out,err), Flow::Continue)
            }
            "passwd" if args == ["recovery"] || args == ["revoke-recovery"] => {
                let body = if args[0] == "recovery" { b"RCV1+" } else { b"RCV1-" };
                (self.ask(name, SessionRequest::Configuration(body), out, err), Flow::Continue)
            }
            "passwd" | "network" if !args.is_empty() => {
                let _ = writeln!(err, "usage: {name}");
                (STATUS_USAGE, Flow::Continue)
            }
            "passwd" => (self.ask(name, SessionRequest::Passwd, out, err), Flow::Continue),
            "network" => {
                let status = self.ask(name, SessionRequest::Network, out, err);
                let hint = write_text(out, err, NETWORK_CHANGE);
                (if status == 0 { hint } else { status }, Flow::Continue)
            }
            "clock" => {let request=args.join(" ");(self.ask(name,SessionRequest::Clock(&request),out,err),Flow::Continue)},
            #[cfg(not(feature="no-ssh"))]
            "ssh-enroll" => (self.enroll(args,out,err),Flow::Continue),
            "hostname" => {
                let name = match args {
                    [] => None,
                    [name] if (1..=253).contains(&name.len()) => Some(name.as_bytes().to_vec()),
                    _ => {
                        let _ = writeln!(err, "usage: hostname [NAME]");
                        return (STATUS_USAGE, Flow::Continue);
                    }
                };
                let bytes = config_request::Request::Hostname(name).encode();
                (self.ask("hostname", SessionRequest::Configuration(&bytes), out, err), Flow::Continue)
            }
            "config" => (self.configuration(args,out,err),Flow::Continue),
            #[cfg(not(feature="no-ssh"))]
            "svc" if args.first().is_some_and(|a|a=="offer") => {
                let request=format!("WEB1{}",args[1..].join("\0"));
                (self.ask(name,SessionRequest::Configuration(request.as_bytes()),out,err),Flow::Continue)
            }
            "svc" => (self.service_command(args, out, err), Flow::Continue),
            "shutdown" | "reboot" => {
                let words = words.join(" ");
                (self.ask(name, SessionRequest::Machine(&words), out, err), Flow::Continue)
            }
            _ => unreachable!("not a builtin: {name}"),
        }
    }

    fn show_observation(&self, observation: Observation, verbose: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        match absd_utils::authpath::render(&observation, verbose) {
            Ok((bytes, exit)) => match out.write_all(&bytes) {
                Ok(()) => exit.code(),
                Err(error) => { let _ = writeln!(err, "authpath: output failed: {error}"); 74 }
            },
            Err(reason) => { let _ = writeln!(err, "authpath: {reason}"); 74 }
        }
    }

    fn authpath(&mut self, args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        let options = match absd_utils::authpath::parse(args) {
            Ok(options) => options,
            Err(reason) => {
                let _ = writeln!(err, "authpath: {reason}\n{}", absd_utils::authpath::HELP);
                return 64;
            }
        };
        use absd_utils::authpath::Options;
        match options {
            Options::Help | Options::Explain => write_text(out, err, absd_utils::authpath::HELP),
            Options::Check { loss } => match self.host.check(loss) {
                Ok(observation) => self.show_observation(observation, false, out, err),
                Err(error) => { let _ = writeln!(err, "authpath: observation unavailable: {error}"); 2 }
            },
            Options::Inspect { pid } => match self.host.inspect(pid) {
                Ok(observation) => self.show_observation(observation, false, out, err),
                Err(error) => { let _ = writeln!(err, "authpath: UNKNOWN: observation refused: {error}"); 2 }
            },
            Options::Run { verbose, program } => {
                let command = Command { words: program, ..Command::default() };
                let (status, _) = self.pipeline_with(vec![command], out, err, true, verbose, false);
                status
            }
        }
    }

    fn configuration(&mut self,args:&[String],out:&mut dyn Write,err:&mut dyn Write)->i32 {
        use config_request::{Request,COMPONENTS,MAX_FILE,MIN_TRIAL_SECONDS,MAX_TRIAL_SECONDS};
        use std::io::Read as _;
        let verbose = matches!(args, [verb, option, ..] if verb=="show" && matches!(option.as_str(), "-v"|"--verbose"));
        let usage="usage: config show [-v|--verbose] [COMPONENT] | check COMPONENT FILE | try REV COMPONENT FILE [SECONDS] | apply REV COMPONENT FILE [COMPONENT FILE ...] | confirm ID | rollback ID | migrate REV net-access";
        let result=(||{
            let component=|s:&str|COMPONENTS.iter().position(|&name|name==s).ok_or_else(||format!("unknown component {s}"));
            let number=|s:&str|s.parse::<u64>().map_err(|_|"expected a decimal generation or revision".to_string());
            let (name,rest)=args.split_first().ok_or_else(||usage.to_string())?;
            let request=match (name.as_str(),rest) {
                ("show",[_]) if verbose =>Request::Show(None),
                ("show",[_,part]) if verbose =>Request::Show(Some(component(part)?)),
                ("show",[])=>Request::Show(None),
                ("show",[part])=>Request::Show(Some(component(part)?)),
                ("confirm",[id])=>Request::Confirm(number(id)?),
                ("rollback",[id])=>Request::Rollback(number(id)?),
                ("migrate",[revision,part])=>Request::Migrate{revision:number(revision)?,component:component(part)?},
                ("apply", [revision, pairs @ ..]) => {
                    let revision = number(revision)?;
                    if pairs.is_empty() || pairs.len() % 2 != 0 || pairs.len() > 2 * COMPONENTS.len() {
                        return Err(usage.to_string());
                    }
                    let mut selected = Vec::new();
                    let mut seen = [false; COMPONENTS.len()];
                    for pair in pairs.chunks_exact(2) {
                        let index = component(&pair[0])?;
                        if seen[index] { return Err(format!("duplicate component {}", pair[0])); }
                        seen[index] = true;
                        selected.push((index, &pair[1]));
                    }
                    let mut replacements = Vec::new();
                    for (index, file) in selected {
                        let source = self.host.open_read(&resolve(&self.cwd, file)).map_err(|e| format!("{file}: {e}"))?;
                        let mut bytes = Vec::new();
                        io::Read::take(source, (MAX_FILE + 1) as u64).read_to_end(&mut bytes).map_err(|e| format!("{file}: {e}"))?;
                        if !(1..=MAX_FILE).contains(&bytes.len()) { return Err(format!("configuration file must contain 1..{MAX_FILE} bytes")); }
                        replacements.push((index, bytes));
                    }
                    replacements.sort_by_key(|(index, _)| *index);
                    Request::Apply { revision, replacements }
                }
                ("check",[part,file])|("try",[_,part,file])|("try",[_,part,file,_])=>{
                    let component=component(part)?;
                    let source=self.host.open_read(&resolve(&self.cwd,file)).map_err(|e|format!("{file}: {e}"))?;
                    let mut bytes=Vec::new();io::Read::take(source,(MAX_FILE+1) as u64).read_to_end(&mut bytes).map_err(|e|format!("{file}: {e}"))?;
                    if !(1..=MAX_FILE).contains(&bytes.len()){return Err(format!("configuration file must contain 1..{MAX_FILE} bytes"));}
                    if name=="check" {Request::Check{component,bytes}}
                    else {let seconds=if rest.len()==4 {rest[3].parse::<u16>().map_err(|_|"invalid trial seconds")?}else{60};
                        if !(MIN_TRIAL_SECONDS..=MAX_TRIAL_SECONDS).contains(&seconds){return Err(format!("trial window must be {MIN_TRIAL_SECONDS}..{MAX_TRIAL_SECONDS} seconds"));}
                        Request::Try{revision:number(&rest[0])?,component,seconds,bytes}}
                }
                _=>return Err(usage.to_string()),
            };Ok::<_,String>(request.encode())
        })();
        match result {
            Ok(bytes) if !verbose && args[0]=="show" && self.host.terminal_size().is_some()
                && matches!(self.output_context[0].as_ref(), Destination::Parent(0)) => {
                let mut buf=Vec::new();
                let status=self.ask("config",SessionRequest::Configuration(&bytes),&mut buf,err);
                if status!=0 {return status}
                let view=std::str::from_utf8(&buf).ok().and_then(config_view::render);
                match out.write_all(view.as_deref().map(str::as_bytes).unwrap_or(&buf)) {
                    Ok(())=>0,
                    Err(e)=>{let _=writeln!(err,"config: {e}");1}
                }
            }
            Ok(bytes)=>self.ask("config",SessionRequest::Configuration(&bytes),out,err),Err(error)=>{let _=writeln!(err,"config: {error}");STATUS_USAGE}}
    }

    /// `svc`: operator service control (svc(8)). The shell only sends the
    /// request on its session control channel and reads init's records back;
    /// sshd relays and init decides. A stop, kill or start waits for its
    /// outcome in init's history; restart is a graceful stop followed by a
    /// start naming the same incarnation.
    fn service(&mut self, args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        use service_request as svc;
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        #[cfg(not(feature="no-ssh"))]
        if words == ["start", "sshd"] {
            // Reuse enrollment's single status observation. The actual start
            // still carries the observed generation and is fenced by init.
            return self.start_enrolled(out, err).unwrap_or_else(|error| {
                let _ = writeln!(err, "svc: {error}");
                1
            });
        }
        let command = match svc::parse(&words) {
            Ok(command) => command,
            Err(usage) => {
                let _ = err.write_all(usage.as_bytes());
                return STATUS_USAGE;
            }
        };
        let mut request = command.request;
        if !request.mutating() {
            return self.ask("svc", SessionRequest::Service(&request.encode()), out, err);
        }
        // Name the kernel's process identity too: the pid init reports for
        // that generation. Init refuses the request if either does not match.
        // A failed SSH construction has a generation but no PID. Local
        // repair and disable can name that generation alone. Kill still
        // requires the observed PID of a live transport.
        if request.pid == 0 && (request.service!=1 || request.action==svc::KILL) {
            let status = svc::Request { action: svc::STATUS, generation: 0, pid: 0, ..request };
            match self.host.session_request(SessionRequest::Service(&status.encode())) {
                Ok((0, text)) => match svc::pid_for(&text, request.service, request.generation) {
                    // A pid of 0 names no process: treated as no pid at all.
                    Some(pid) if pid != 0 => request.pid = pid,
                    _ => {
                        let _ = err.write_all(svc::no_such_incarnation(&request).as_bytes());
                        return 1;
                    }
                },
                Ok((_, text)) => {
                    let _ = err.write_all(text.as_bytes());
                    let _ = writeln!(err, "svc: could not read init's status to name the pid; nothing sent");
                    return 1;
                }
                Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                    let _ = writeln!(err, "absd-sh: svc: no session control channel (only a session's shell has one)");
                    return 1;
                }
                Err(e) => {
                    let _ = writeln!(err, "absd-sh: svc: {e}; nothing sent");
                    return 1;
                }
            }
        }
        let status = self.service_action(request, out, err);
        if status != 0 || !command.restart {
            return status;
        }
        let start = svc::Request { action: svc::START, ..request };
        self.service_action(start, out, err)
    }

    /// One action and its outcome: 0 done, 1 refused, 3 outcome unknown.
    fn service_action(&mut self, request: service_request::Request, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        use service_request as svc;
        let (status, text) = match self.host.session_request(SessionRequest::Service(&request.encode())) {
            Ok(answer) => answer,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                let _ = writeln!(err, "absd-sh: svc: no session control channel (only a session's shell has one)");
                return 1;
            }
            Err(e) => {
                let _ = writeln!(err, "absd-sh: svc: {e}");
                return 3;
            }
        };
        if status != 0 {
            let _ = err.write_all(text.as_bytes());
            return status;
        }
        let _ = out.write_all(text.as_bytes());
        let Some(id) = svc::dispatched_id(&text) else {
            let _ = writeln!(err, "svc: init's answer names no dispatched request; outcome unknown");
            return 3;
        };
        // An immediate outcome-unknown (a refused kill) is final.
        if text.lines().any(|line| svc::field(line, "transition") == Some("outcome-unknown")) {
            return 3;
        }
        let history = svc::Request { action: svc::HISTORY, generation: 0, pid: 0, ..request }.encode();
        let mut shown = 0;
        for _ in 0..svc::OUTCOME_POLLS {
            self.host.pause(svc::OUTCOME_PAUSE_TICKS);
            let text = match self.host.session_request(SessionRequest::Service(&history)) {
                Ok((0, text)) => text,
                Ok((_, text)) => {
                    let _ = err.write_all(text.as_bytes());
                    break;
                }
                Err(e) => {
                    let _ = writeln!(err, "absd-sh: svc: {e}");
                    break;
                }
            };
            let (lines, result) = svc::outcome(&text, id, &request);
            for line in lines.iter().skip(shown) {
                let _ = writeln!(out, "{line}");
            }
            shown = shown.max(lines.len());
            match result {
                Some(svc::Final::Done) => return 0,
                // A stop keeps waiting for the reap after an unknown report;
                // a start's unknown is final.
                Some(svc::Final::OutcomeUnknown) if request.action == svc::START => return 3,
                Some(svc::Final::Unverified) => {
                    let _ = writeln!(err, "svc: init's end record for request id={id} is not a reaped end of this request; outcome unknown");
                    return 3;
                }
                _ => {}
            }
        }
        let _ = writeln!(err, "svc: no outcome recorded for request id={id} yet; it is unknown (see svc history)");
        3
    }

    /// Opens every redirection, then hands the stages to the host. Nothing
    /// starts unless every file opened. The status, and whether any stage
    /// was interrupted (^C), which ends the line whatever the status.
    fn pipeline(&mut self, commands: Vec<Command>, out: &mut dyn Write, err: &mut dyn Write) -> (i32, bool) {
        self.pipeline_with(commands, out, err, false, false, false)
    }

    fn pipeline_with(
        &mut self,
        commands: Vec<Command>,
        out: &mut dyn Write,
        err: &mut dyn Write,
        traced: bool,
        verbose: bool,
        background: bool,
    ) -> (i32, bool) {
        let graphical_job = commands.len() == 1 && graphical(&commands[0].words).0;
        let mut selected = Vec::with_capacity(commands.len());
        for (index, command) in commands.iter().enumerate() {
            let (graphical, words) = graphical(&command.words);
            let (network, words) = network(words);
            let (narrowed, words) = match stage_authority(&mut self.host, words, &self.cwd) {
                Ok(selected) => selected,
                Err(error) => {
                    let _ = writeln!(err, "access: {error}");
                    return (if error.kind() == io::ErrorKind::InvalidInput { STATUS_USAGE } else { 1 }, false);
                }
            };
            let Some(name) = words.first().map(String::as_str) else {
                let _ = writeln!(err, "absd-sh: {}: needs a program", command.words[0]);
                return (STATUS_USAGE, false);
            };
            if background && (graphical || matches!(name, "graphical" | "/bin/graphical")) {
                let _ = writeln!(err, "absd-sh: graphical: cannot run in the background");
                return (STATUS_USAGE, false);
            }
            let program = self.locate(name, command.default_path);
            if program
                .as_deref()
                .is_ok_and(|path| path == "/bin/https-document")
                && !(words.len() == 2 && words[1] == "--sample")
            {
                let _ = writeln!(err, "absd-sh: https-document: requires direct SSH exec");
                return (STATUS_REFUSED, false);
            }
            if graphical && (commands.len() != 1 || command.stdin.is_some()
                || !command.redirects.is_empty() || is_builtin(name))
            {
                let _ = writeln!(err, "graphical: needs one external foreground program with terminal streams");
                return (STATUS_USAGE, false);
            }
            if network && is_builtin(name) {
                let _ = writeln!(err, "absd-sh: net: applies to programs, not the builtin {name}");
                return (STATUS_USAGE, false);
            }
            if narrowed != Authority::Shell && is_builtin(name) && !(name == "ps" && words.len() > 1) {
                let _ = writeln!(err, "absd-sh: {}: applies to programs, not the builtin {name}", command.words[0]);
                return (STATUS_USAGE, false);
            }
            if background && is_builtin(name) && !(name == "ps" && words.len() > 1) {
                let _ = writeln!(err, "absd-sh: {name}: background launch requires a program");
                return (STATUS_USAGE, false);
            }
            if is_control_builtin(name) {
                let _ = writeln!(err, "absd-sh: {name}: cannot run in a pipeline");
                return (STATUS_USAGE, false);
            }
            if is_output_builtin(name) && !(name == "ps" && words.len() > 1) && index > 0 {
                let _ = writeln!(err, "absd-sh: {name}: a builtin can only start a pipeline");
                return (STATUS_USAGE, false);
            }
            if is_output_builtin(name) && !(name == "ps" && words.len() > 1) && (command.stdin.is_some() || !command.redirects.is_empty()) {
                let _ = writeln!(err, "absd-sh: {name}: a builtin in a pipeline takes no redirection");
                return (STATUS_USAGE, false);
            }
            selected.push((graphical, network, narrowed, words, program));
        }
        let mut stages = Vec::with_capacity(commands.len());
        let mut names = Vec::with_capacity(commands.len());
        let mut report_status = Vec::with_capacity(commands.len());
        let mut default_paths = Vec::with_capacity(commands.len());
        let mut head: Option<Vec<u8>> = None;
        let mut head_status = 0;
        let last = commands.len() - 1;
        for (index, (command, (graphical, network, narrowed, words, located))) in
            commands.iter().zip(selected).enumerate()
        {
            let (name, args) = words.split_first().expect("non-empty");
            if is_output_builtin(name) && !(name == "ps" && words.len() > 1) {
                // Only first, and never last (a lone builtin runs above):
                // its output is the next command's input.
                let mut bytes = Vec::new();
                head_status = self.builtin(&command.words, &mut bytes, err).0;
                head = Some(bytes);
                continue;
            }
            let stdin = match (&command.stdin, index, head.take()) {
                (_, _, Some(bytes)) => Input::Bytes(bytes),
                (Some(CommandInput::Bytes(bytes)), _, None) => Input::Bytes(bytes.clone()),
                (Some(CommandInput::File(path)), _, None) if path == "/dev/null" => Input::Bytes(Vec::new()),
                (Some(CommandInput::File(path)), _, None) => {
                    let path = resolve(&self.cwd, path);
                    match self.host.open_read(&path) {
                        Ok(source) => Input::File(source),
                        Err(error) => {
                            let _ = writeln!(err, "{}", open_error(&path, false, &error));
                            return (STATUS_REDIRECT, false);
                        }
                    }
                }
                (None, 0, None) if background => Input::Null,
                (None, 0, None) => Input::Inherit,
                (None, _, None) => Input::Previous,
            };
            let destinations = match self.resolve_outputs(command, index < last) {
                Ok(outputs) => outputs,
                Err(error) => {
                    let _ = writeln!(err, "{error}");
                    return (STATUS_REDIRECT, false);
                }
            };
            let [stdout, stderr] = streams::stage_outputs(&destinations);
            let explicit_stderr = command.redirects.iter().any(|redirect| matches!(redirect,
                Redirect::File { fd: 2, .. } | Redirect::Dup { fd: 2, .. }));
            let inherited_stderr = !matches!(self.output_context[1].as_ref(), Destination::Parent(1));
            report_status.push(command.stage_label.is_none() && !explicit_stderr && !inherited_stderr);
            names.push(command.stage_label.clone().unwrap_or_else(|| name.clone()));
            default_paths.push(command.default_path);
            let (program, lookup_error) = match located {
                Ok(path) => (path, None),
                Err(error) => {
                    let directory = self
                        .search_path(command.default_path)
                        .split(':')
                        .next()
                        .unwrap_or_default();
                    (resolve(&resolve(&self.cwd, directory), name), Some(error))
                }
            };
            stages.push(Stage {
                program,
                lookup_error,
                args: args.to_vec(),
                cwd: self.cwd.clone(),
                env: self.exported.iter().filter_map(|key| self.vars.get(key).map(|value| (key.clone(), value.clone()))).collect(),
                authority: narrowed,
                network,
                graphical,
                stdin,
                stdout,
                stderr,
            });
        }
        let _ = out.flush();
        let mut trace_status = None;
        let results = if background {
            let label = names.join(" | ").escape_debug().to_string();
            if let Some(index) = stages.iter().position(|stage| stage.lookup_error.is_some()) {
                let error = stages
                    .swap_remove(index)
                    .lookup_error
                    .expect("lookup failed");
                names.swap(0, index);
                default_paths.swap(0, index);
                vec![Ran {
                    exit: Err(error),
                    redirect: None,
                }]
            } else {
                match self.host.start_job(stages, label, self.pipefail) {
                Ok(id) => {
                    self.last_job = Some(id);
                    if self.job_notices && self.depth == 1 && !self.handling_trap {
                        let _ = writeln!(err, "{id}");
                        let _ = err.flush();
                    }
                    return (0, false);
                }
                Err(error) => vec![Ran {
                    exit: Err(error),
                    redirect: None,
                }],
                }
            }
        } else if traced {
            match self.host.run_traced(stages) {
                Ok(traced) => {
                    let mut results = Vec::new();
                    for item in traced {
                        let Traced { ran, observation } = item;
                        let status = self.show_observation(observation, verbose, out, err);
                        if status != 0 {
                            trace_status = Some(status);
                        }
                        results.push(ran);
                    }
                    results
                }
                Err(error) => {
                    let _ = writeln!(err, "authpath: observation unavailable: {error}");
                    trace_status = Some(2);
                    Vec::new()
                }
            }
        } else {
            self.host.run(stages)
        };
        let count = results.len();
        let mut status = if self.pipefail { head_status } else { 0 };
        let mut interrupted = false;
        for (index, (ran, name)) in results.into_iter().zip(&names).enumerate() {
            let is_last = index + 1 == count;
            let reason = match &ran.exit {
                Ok(Exit::DisplayRevoked) => "display authority revoked (forced end)",
                Ok(Exit::Interrupted) => "the child was interrupted",
                Ok(Exit::Code(0)) if ran.redirect.is_none() => "the child quit",
                _ => "the child failed",
            };
            let stage_status = match ran.exit {
                Ok(Exit::Code(0)) => 0,
                Ok(Exit::Code(STATUS_INTERRUPTED)) if graphical_job => {
                    let _ = writeln!(err, "absd-sh: {name}: unconfirmed graphical exit status 130");
                    STATUS_USAGE
                }
                Ok(Exit::Code(code)) => {
                    if is_last && report_status[index] && self.report_native_status {
                        let _ = writeln!(err, "absd-sh: {name}: exit status {code}");
                    }
                    code
                }
                // Every stage's fault is reported, not only the last's: a
                // faulted producer is otherwise only a short pipeline.
                Ok(Exit::Fault(fault)) => {
                    let _ = writeln!(
                        err,
                        "absd-sh: {name}: fault: {}",
                        describe_native_fault(&fault)
                    );
                    STATUS_ABNORMAL
                }
                Ok(Exit::Other) => {
                    if is_last {
                        let _ = writeln!(err, "absd-sh: {name}: ended abnormally");
                    }
                    STATUS_ABNORMAL
                }
                // The ^C on the screen says why; nothing more is printed.
                Ok(Exit::Interrupted | Exit::DisplayRevoked) => {
                    interrupted = true;
                    STATUS_INTERRUPTED
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if name.contains('/') {
                        let _ = writeln!(err, "absd-sh: {name}: not found");
                    } else {
                        let _ = writeln!(
                            err,
                            "absd-sh: {name}: not found (PATH={})",
                            self.search_path(default_paths[index])
                        );
                    }
                    STATUS_NOT_FOUND
                }
                // The kernel's refusal of a start without the spawn right
                // (a shell a command started has none).
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    let _ = writeln!(err, "absd-sh: {name}: cannot run: permission denied");
                    STATUS_REFUSED
                }
                Err(e) => {
                    let _ = writeln!(err, "absd-sh: {name}: cannot run: {e}");
                    STATUS_REFUSED
                }
            };
            let stage_status = match ran.redirect {
                Some(error) => {
                    let _ = writeln!(err, "absd-sh: {name}: redirection failed: {error}");
                    if stage_status == 0 { STATUS_REDIRECT } else { stage_status }
                }
                None => stage_status,
            };
            if (self.pipefail && stage_status != 0) || (!self.pipefail && is_last) {
                status = stage_status;
                if graphical_job {
                    self.graphical_end = Some((name.clone(), reason, status));
                }
            }
        }
        (trace_status.unwrap_or(status), interrupted)
    }

    /// A request to the session's server: its text to `out` on success, to
    /// `err` otherwise.
    fn ask(&mut self, name: &str, request: SessionRequest, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
        match self.host.session_request(request) {
            Ok((0, text)) => match enroll::reply(out, &text, name == "config") {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(err, "absd-sh: write: {e}");
                    1
                }
            },
            Ok((status, text)) => {
                let _ = enroll::reply(err, &text, name == "config");
                status
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                let _ = writeln!(err, "absd-sh: {name}: no session control channel (only a session's shell has one)");
                1
            }
            Err(e) => {
                let _ = writeln!(err, "absd-sh: {name}: {e}");
                1
            }
        }
    }

    fn cd(&mut self, args: &[String], err: &mut dyn Write) -> i32 {
        let target = match args {
            [] => self.vars.get("HOME").cloned().unwrap_or_else(|| "/".into()),
            [dir] => resolve(&self.cwd, dir),
            _ => {
                let _ = writeln!(err, "absd-sh: cd: too many arguments");
                return STATUS_USAGE;
            }
        };
        let requested = args.first().map(String::as_str).unwrap_or(&target).to_string();
        match self.host.is_dir(&target) {
            Ok(true) => {
                self.vars.insert("OLDPWD".into(), self.cwd.clone());
                self.vars.insert("PWD".into(), target.clone());
                self.cwd = target;
                0
            }
            Ok(false) => {
                let _ = writeln!(err, "absd-sh: cd: {}: not a directory", requested);
                1
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = writeln!(err, "absd-sh: cd: {}: not found", requested);
                1
            }
            Err(e) => {
                let _ = writeln!(err, "absd-sh: cd: {}: {e}", requested);
                1
            }
        }
    }
}

fn write_line(out: &mut dyn Write, err: &mut dyn Write, text: &str) -> i32 {
    match writeln!(out, "{text}") {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "absd-sh: write: {e}");
            1
        }
    }
}

const NETWORK_CHANGE: &str = "To change your network settings, type network help.\n";
const NETWORK_HELP: &str = concat!(
    "usage: network\n",
    "Use the revision number from config show in place of REV.\n",
    "Replace FILE with the name of your network settings file.\n",
    "Change: config show for REV, then config apply REV network FILE (FILE: mode dhcp)\n",
);

fn write_text(out: &mut dyn Write, err: &mut dyn Write, text: &str) -> i32 {
    match out.write_all(text.as_bytes()) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(err, "absd-sh: write: {e}");
            1
        }
    }
}

/// The everyday command list printed by `help`.
pub const HELP: &str = "\
Type a command and press Enter.
  passwd         Change your local sign-in password.
  network        Check your network connection.
  net-status     Show link, address and listener. Use -v for detail.
  man afterboot  Read the guide to this installation.
  man software   Find tools, build programs and install packages.
  Up / Ctrl-P    Recall a command. Left and Right move within the line.
  ls             List files in this folder.
  cat notes.txt  Read a file. Use your file's name in place of notes.txt.
  exit           Sign out.
  shutdown       Turn off this computer.
  reboot         Restart this computer.
  help shell     Get more help with commands and scripts.
";

/// The command and grammar reference printed by `help shell`.
const HELP_SHELL: &str = "\
sh: scripts: sh FILE [ARG...] | sh -c COMMAND [NAME [ARG...]] | sh -s
  lists: ; newline && || | ! ; if/for/while/until/case; functions and groups
  words: single/double quotes, escapes, $VAR ${VAR:-default} $1 $@ $? $(CMD)
  files: * ? [abc] ; < FILE > FILE >> FILE 2> FILE 2>> FILE
  streams: 2>&1 1>&2 (literal output descriptors 1 or 2); shell /dev/null
  native input: <<WORD <<-WORD heredocs (quoted delimiter keeps literal text)
builtins: cd pwd clear echo [-n] exit status help true false : export unset
  set -e | +e | -- [ARG...]; shift [N] break continue return [N] sh . FILE
  passwd (change your local password) ; network (show connection status)
  ps (session) ; ps ARGS (/bin/ps, if installed) ; which NAME ...
  why sound: inspect foreground PCM policy and device readiness
  lastcrash: registers of the last child that faulted (when recorded)
  shutdown -h|-p|-r now ; reboot
  clock [status | set UNIX_SECONDS | sync] (operator owner request)
  hostname [NAME]   Show or change the saved computer name
  config show|check|try|apply|confirm|rollback (config(8))
  svc status|history|stop|kill|start|restart (services init supervises, svc(8))
  ro CMD / nofs CMD narrow native filesystem authority; man absd-sh
limits: source and expanded heredoc 1 MiB
  jobs, wait [ID], kill ID, no stop/continue or raw screen mode
";

/// Parsed command line of the shell itself.
#[derive(Debug, Eq, PartialEq)]
pub enum Mode {
    /// Enable errexit before entering the selected execution mode.
    Errexit(Box<Mode>),
    /// Read lines from standard input, prompting before each.
    Interactive,
    /// Source the profile before entering the interactive loop.
    Login,
    /// Run one line and exit with its status (`-c LINE`).
    Command(String),
    CommandArgs(String, Vec<String>),
    Script(Vec<String>),
    Stdin(Vec<String>),
}

impl Mode {
    pub fn is_interactive(&self) -> bool {
        match self {
            Self::Errexit(inner) => inner.is_interactive(),
            Self::Interactive | Self::Login => true,
            _ => false,
        }
    }
}

pub fn parse_args(args: &[String]) -> Result<Mode, String> {
    let mut rest = args;
    let mut errexit = false;
    while let Some(flag) = rest.first() {
        if flag == "-e" { errexit = true; rest = &rest[1..]; }
        else if matches!(flag.as_str(), "-ec" | "-ce" | "-es" | "-se") {
            let mut expanded = vec![if flag.contains('c') { "-c".into() } else { "-s".into() }];
            expanded.extend_from_slice(&rest[1..]);
            return parse_args(&expanded).map(|mode| Mode::Errexit(Box::new(mode)));
        } else { break; }
    }
    let mode = parse_mode(rest)?;
    Ok(if errexit { Mode::Errexit(Box::new(mode)) } else { mode })
}

fn parse_mode(args: &[String]) -> Result<Mode, String> {
    match args {
        [] => Ok(Mode::Interactive),
        [flag] if flag == "-l" => Ok(Mode::Login),
        [flag, line] if flag == "-c" => Ok(Mode::Command(line.clone())),
        [flag, line, rest @ ..] if flag == "-c" => Ok(Mode::CommandArgs(line.clone(), rest.to_vec())),
        [flag, rest @ ..] if flag == "-s" => Ok(Mode::Stdin(rest.to_vec())),
        [path, ..] if !path.starts_with('-') => Ok(Mode::Script(args.to_vec())),
        _ => Err("usage: sh [-e] [-l | -c COMMAND [NAME [ARG...]] | -s [ARG...] | FILE [ARG...]]".to_string()),
    }
}

/// A bounded plain physical line, without consuming foreground-child input.
/// Classify overflow before decoding a potentially truncated UTF-8 prefix.
pub fn read_interactive_plain(input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> {
    use std::io::{BufRead, Read};
    let mut bytes = Vec::new();
    let n = input.take((MAX_SCRIPT_BYTES + 1) as u64).read_until(b'\n', &mut bytes)?;
    if bytes.len() > MAX_SCRIPT_BYTES {
        return Err(io::Error::new(io::ErrorKind::FileTooLarge, "interactive source exceeds 1 MiB"));
    }
    let line = String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    text.push_str(&line);
    Ok(n)
}

/// Matched native PTY protocol. ESC cannot be supplied as ordinary terminal
/// source. Read the entire approved source before a child inherits stdin.
/// A partial ordinary line may precede the record after a nonempty Ctrl-D.
pub fn read_interactive_record(input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> {
    let mut physical = String::new();
    let n = input.read_line(&mut physical)?;
    let Some(at) = physical.find(INPUT_RECORD_PREFIX) else { text.push_str(&physical); return Ok(n); };
    let length = physical[at + INPUT_RECORD_PREFIX.len()..].strip_suffix('\n').ok_or_else(|| io::Error::other("incomplete paste record header"))?;
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::other("invalid paste record length"));
    }
    let length: usize = length.parse().map_err(|_| io::Error::other("invalid paste record length"))?;
    if length > MAX_SCRIPT_BYTES { return Err(io::Error::other("paste record exceeds 1 MiB")); }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    let source=String::from_utf8(bytes).map_err(|_| io::Error::other("invalid paste record UTF-8"))?;
    text.push_str(&physical[..at]); text.push_str(&source);
    Ok(at + source.len())
}

/// How the shell-owned discard state (#179) ended.
enum Discarded { Recovered, Eof, Ended, Failed(io::Error) }

const RECOVERY_CODE_BYTES: usize = 16;

/// Draws and shows a fresh code. Only the first failure is reported; each
/// later line end retries silently, so stale lines cannot flood the client.
fn recovery_code<H: Host>(host: &mut H, err: &mut dyn Write, first: bool) -> Option<[u8; RECOVERY_CODE_BYTES]> {
    let code = host.recovery_entropy().map(|random| {
        let mut code = [0; RECOVERY_CODE_BYTES];
        for (i, b) in random.into_iter().enumerate() {
            code[i * 2] = b"0123456789abcdef"[usize::from(b >> 4)];
            code[i * 2 + 1] = b"0123456789abcdef"[usize::from(b & 15)];
        }
        code
    });
    let _ = match &code {
        Some(code) => writeln!(err, "absd-sh: command discarded; later input is discarded until you send a line containing only {}",
            std::str::from_utf8(code).unwrap_or_default()),
        None if first => writeln!(err, "absd-sh: recovery entropy unavailable; input remains discarded; send a line to retry"),
        None => Ok(()),
    };
    let _ = err.flush();
    code
}

/// #179: bounded discard for a frontend without an input quarantine
/// (non-PTY SSH has no ^C and no producer pause). Nothing read here runs.
/// A newline or heredoc delimiter is not a boundary, and buffered input
/// cannot be shown to be exhausted, but stale input cannot hold a code drawn
/// after it was sent. Only a whole line equal to that fresh code (an optional
/// CR before its LF) ends the state. Memory is the code length; bytes after
/// the code line stay unread for the next prompt.
fn discard_until_recovery<H: Host>(
    host: &mut H,
    input: &mut dyn io::BufRead,
    err: &mut dyn Write,
    at_line_start: bool,
) -> Discarded {
    let mut code = recovery_code(host, err, true);
    let mut eligible = at_line_start;
    let mut seen = [0u8; RECOVERY_CODE_BYTES + 1];
    let mut length = 0usize;
    let mut discarded = 0u64;
    loop {
        if host.ended() { return Discarded::Ended; }
        let chunk = match input.fill_buf() {
            Ok([]) => return Discarded::Eof,
            Ok(chunk) => chunk,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Discarded::Failed(error),
        };
        let mut used = 0;
        let mut recovered = false;
        for &byte in chunk {
            used += 1;
            if byte != b'\n' {
                if length < seen.len() { seen[length] = byte; }
                length = length.saturating_add(1);
                continue;
            }
            if eligible && length <= seen.len() && let Some(code) = &code {
                let text = &seen[..length];
                if text.strip_suffix(b"\r").unwrap_or(text) == code.as_slice() { recovered = true; break; }
            }
            discarded = discarded.saturating_add(length as u64 + 1);
            length = 0;
            eligible = true;
            if code.is_none() { code = recovery_code(host, err, false); }
        }
        input.consume(used);
        if recovered {
            let _ = writeln!(err, "absd-sh: discarded {discarded} further bytes; input recovered");
            let _ = err.flush();
            return Discarded::Recovered;
        }
    }
}

/// Internal argv entry for a pipeline or background shell stage. The
/// caller passes the snapshot separately from already expanded arguments.
pub const STAGE_OPTION: &str = "--pipeline-stage";

pub fn stage_session<H: Host>(
    shell: &mut Shell<H>,
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let result = (|| {
        let [status, declarations, count, rest @ ..] = args else {
            return Err("missing pipeline stage operands".to_string());
        };
        let status = status
            .parse::<i32>()
            .map_err(|_| "invalid pipeline stage status")?;
        let count = count
            .parse::<usize>()
            .map_err(|_| "invalid positional argument count")?;
        let Some((positional, words @ [_, ..])) = rest.split_at_checked(count) else {
            return Err("missing pipeline stage command".into());
        };
        let program = language::parse_program(declarations)?;
        if shell.eval_parsed(&program, out, err)? != Flow::Continue || shell.halted {
            return Err("pipeline stage declarations did not finish".into());
        }
        shell.positional = positional.to_vec();
        shell.status = status;
        let flow = shell.eval_expanded(
            Command {
                words: words.to_vec(),
                ..Command::default()
            },
            out,
            err,
        )?;
        Ok(match flow {
            Flow::Exit(code) => code,
            Flow::Continue => shell.status,
        })
    })();
    let status = match result {
        Ok(status) => status,
        Err(error) => {
            let _ = writeln!(err, "absd-sh: {error}");
            STATUS_USAGE
        }
    };
    finish_session(shell, status, out, err)
}

/// Runs the whole session over `input`. Returns the shell's exit status.
/// In interactive mode the prompt goes to `out` before each line; end of
/// input exits with the last status.
pub fn session<H: Host>(
    shell: &mut Shell<H>,
    mode: Mode,
    input: &mut dyn io::BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let status = run_session(shell, mode, input, out, err);
    finish_session(shell, status, out, err)
}

fn finish_session<H: Host>(
    shell: &mut Shell<H>,
    mut status: i32,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if shell.host.termination_requested() {
        status = shell.finish_trap(language::Trap::Term, status, out, err);
    }
    status = shell.finish_trap(language::Trap::Exit, status, out, err);
    if let Err(error) = shell.host.end_jobs() {
        let _ = writeln!(err, "absd-sh: background cleanup unresolved: {error}");
        if status == 0 {
            return STATUS_ABNORMAL;
        }
    }
    status
}

fn run_session<H: Host>(
    shell: &mut Shell<H>,
    mode: Mode,
    input: &mut dyn io::BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match mode {
        Mode::Errexit(mode) => {
            shell.errexit = true;
            session(shell, *mode, input, out, err)
        }
        Mode::CommandArgs(line, args) => {
            shell.set_positional(args);
            session(shell, Mode::Command(line), input, out, err)
        }
        Mode::Script(args) => {
            match shell.invoke_entry_script(&args, out, err) {
                Ok(_) => shell.status,
                Err(error) => { let _ = writeln!(err, "absd-sh: {error}"); STATUS_USAGE }
            }
        }
        Mode::Stdin(args) => {
            use std::io::Read;
            shell.set_positional(std::iter::once("sh".into()).chain(args).collect());
            let mut text = String::new();
            match input.take((MAX_SCRIPT_BYTES + 1) as u64).read_to_string(&mut text) {
                Ok(_) => run_session(shell, Mode::Command(text), input, out, err),
                Err(error) => { let _ = writeln!(err, "absd-sh: {error}"); STATUS_USAGE }
            }
        }
        Mode::Command(line) => match shell.run_line(&line, out, err) {
            _ if shell.host.ended() => STATUS_INTERRUPTED,
            Flow::Exit(code) => code,
            Flow::Continue => shell.status,
        },
        Mode::Login => {
            // Optional display only. Never block recovery on naming.
            let query = config_request::Request::Hostname(None).encode();
            if let Ok((0, name)) = shell.host.session_request(SessionRequest::Configuration(&query)) {
                let _ = writeln!(out, "Computer name: {}", name.trim_end());
            }
            match shell.login_profile(out, err) {
                _ if shell.host.ended() => STATUS_INTERRUPTED,
                Flow::Exit(code) => code,
                Flow::Continue => run_session(shell, Mode::Interactive, input, out, err),
            }
        },
        Mode::Interactive => {
            let mut line = String::new();
            let mut pending = language::Continuation::Complete;
            let mut prompt_error = None;
            loop {
                if let Some((columns, rows)) = shell.host.terminal_size() {
                    for (key, value) in [("COLUMNS", columns), ("LINES", rows)] {
                        if value == 0 { shell.vars.remove(key); shell.exported.remove(key); }
                        else { shell.vars.insert(key.into(), value.to_string()); shell.exported.insert(key.into()); }
                    }
                }
                let primary = line.is_empty();
                let mut expanded = String::new();
                let prompt = if primary {
                    shell.host.report_job_faults(err);
                    match shell.expand_prompt(&mut expanded) {
                        Ok(()) => {
                            prompt_error = None;
                            &expanded
                        }
                        Err(reason) => {
                            if prompt_error != Some(reason) {
                                let _ = writeln!(
                                    err,
                                    "absd-sh: PS1: {reason}; using the default prompt"
                                );
                            }
                            prompt_error = Some(reason);
                            PROMPT
                        }
                    }
                } else {
                    "> "
                };
                if primary {
                    shell.host.prompt_text(prompt);
                }
                shell.host.prompt_input(if primary { 1 } else { 2 });
                if shell.host.ended() { return STATUS_INTERRUPTED; }
                if shell.host.prompt_cancelled() {
                    line.clear();
                    pending = language::Continuation::Complete;
                    shell.host.discard_pending_input();
                    if shell.host.ended() { return STATUS_INTERRUPTED; }
                    if let Flow::Exit(code) = shell.handle_interrupt(out, err) { return code; }
                    continue;
                }
                let _ = out.write_all(prompt.as_bytes());
                let _ = out.flush();
                let mut more = String::new();
                let home = shell.vars.get("HOME").map_or("~", String::as_str);
                let path = shell.vars.get("PATH").map_or(BIN_DIR, String::as_str);
                let read = shell
                    .host
                    .read_prompt(input, &mut more, &shell.cwd, home, path);
                shell.host.prompt_input(3);
                if shell.host.ended() { return STATUS_INTERRUPTED; }
                // Padding a cancelled record can split its last UTF-8 code
                // point. Cancellation owns that input before decode errors.
                if shell.host.prompt_cancelled() {
                    line.clear();
                    pending = language::Continuation::Complete;
                    shell.host.discard_pending_input();
                    if shell.host.ended() { return STATUS_INTERRUPTED; }
                    if let Flow::Exit(code) = shell.handle_interrupt(out, err) { return code; }
                    continue;
                }
                let overflow = matches!(&read, Err(error) if error.kind() == io::ErrorKind::FileTooLarge)
                    || line.len().saturating_add(more.len()) > MAX_SCRIPT_BYTES;
                if overflow {
                    let _ = writeln!(err, "{}", shell.host.input_limit_notice());
                    // A reader refusal drops its partial line: the rest of
                    // that physical line is still the refused command.
                    let at_line_start = read.is_ok() && more.ends_with('\n');
                    line.clear();
                    more.clear();
                    pending = language::Continuation::Complete;
                    if !shell.host.refuse_interactive_input() {
                        if shell.host.input_quarantine() { return STATUS_USAGE; }
                        if shell.host.ended() { return STATUS_INTERRUPTED; }
                        shell.host.prompt_input(1);
                        match discard_until_recovery(&mut shell.host, input, err, at_line_start) {
                            Discarded::Recovered => { shell.status = STATUS_USAGE; continue; }
                            Discarded::Ended => return STATUS_INTERRUPTED,
                            Discarded::Eof => {
                                let _ = writeln!(err, "absd-sh: input ended while discarding; nothing ran");
                                return STATUS_USAGE;
                            }
                            Discarded::Failed(e) => {
                                let _ = writeln!(err, "absd-sh: read: {e}");
                                return STATUS_USAGE;
                            }
                        }
                    }
                    shell.host.discard_pending_input();
                    if shell.host.ended() { return STATUS_INTERRUPTED; }
                    shell.status = STATUS_USAGE;
                    continue;
                }
                match read {
                    Ok(0) => {
                        shell.host.prompt_input(0);
                        if shell.host.ended() || shell.host.prompt_cancelled() {
                            shell.host.discard_pending_input();
                            return match shell.handle_interrupt(out, err) {
                                Flow::Exit(code) => code,
                                Flow::Continue => STATUS_INTERRUPTED,
                            };
                        }
                        if matches!(pending, language::Continuation::LineJoin) {
                            let _ = writeln!(err, "absd-sh: unexpected EOF after backslash-newline");
                            return STATUS_USAGE;
                        }
                        if !line.is_empty() {
                            let (_, source) = language::interactive_source(&line);
                            if let Flow::Exit(code) = shell.run_line(&source, out, err) {
                                return code;
                            }
                        }
                        return shell.status;
                    },
                    Ok(_) if more.ends_with('\n') => shell.host.line_read(),
                    Ok(_) => {}
                    Err(e) => {
                        let _ = writeln!(err, "absd-sh: read: {e}");
                        return STATUS_USAGE;
                    }
                }
                if shell.host.ended() {
                    return STATUS_INTERRUPTED;
                }
                if shell.host.prompt_cancelled() {
                    line.clear();
                    pending = language::Continuation::Complete;
                    shell.host.discard_pending_input();
                    if shell.host.ended() { return STATUS_INTERRUPTED; }
                    if let Flow::Exit(code) = shell.handle_interrupt(out, err) { return code; }
                    continue;
                }
                line.push_str(&more);
                if !pending.may_finish(&more) {
                    continue;
                }
                let (state, source) = language::interactive_source(&line);
                pending = state;
                if !matches!(pending, language::Continuation::Complete) {
                    continue;
                }
                shell.host.prompt_input(0);
                if shell.host.ended() { return STATUS_INTERRUPTED; }
                // The final acknowledgement can itself receive an interrupt.
                // Nothing in this command has executed or opened output yet.
                if shell.host.prompt_cancelled() {
                    line.clear();
                    shell.host.discard_pending_input();
                    if shell.host.ended() { return STATUS_INTERRUPTED; }
                    if let Flow::Exit(code) = shell.handle_interrupt(out, err) { return code; }
                    continue;
                }
                shell.job_notices = true;
                let flow = shell.run_line(&source, out, err);
                shell.job_notices = false;
                // Only a standalone interactive status gets the operator summary.
                // Scripts, pipelines, redirections and $? retain numeric semantics.
                if source.trim() == "status"
                    && let Ok((0, text)) = shell.host.session_request(SessionRequest::Network)
                {
                    let _ = out.write_all(text.as_bytes());
                }
                line.clear();
                if shell.host.ended() {
                    return STATUS_INTERRUPTED;
                }
                if let Flow::Exit(code) = flow {
                    return code;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod throughput_tests;
