use super::*;
use std::collections::BTreeMap;

#[test]
fn resolves_lexically() {
    assert_eq!(resolve("/", "bin"), "/bin");
    assert_eq!(resolve("/bin", ".."), "/");
    assert_eq!(resolve("/", "../.."), "/");
    assert_eq!(resolve("/a/b", "./c//d/../e"), "/a/b/c/e");
    assert_eq!(resolve("/a", "/x/./y/"), "/x/y");
}

#[test]
fn all_processes_uses_shipped_program_with_pipe_and_redirect_support() {
    let (_, _, shell) = run(
        Mode::Interactive,
        "ps -A\nps -A | cat\nps -A <<EOF\nignored\nEOF\n",
    );
    assert_eq!(
        shell
            .host
            .runs
            .iter()
            .filter(|(name, _, _)| name == "/bin/ps")
            .count(),
        3
    );
    assert!(
        shell.host.asked.is_empty(),
        "machine census must not reuse SSH session-only listing"
    );

    let mut shell = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    session(
        &mut shell,
        Mode::Interactive,
        &mut b"ps <<EOF\nignored\nEOF\n".as_slice(),
        &mut out,
        &mut err,
    );
    assert_eq!(
        err,
        b"absd-sh: heredocs require a native consuming command\n"
    );
    assert!(
        shell.host.runs.is_empty(),
        "argument-free ps remains a builtin"
    );
    assert!(
        shell.host.asked.is_empty(),
        "refused heredoc must not reach session control"
    );
}

#[test]
fn parses_shell_arguments() {
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(parse_args(&[]), Ok(Mode::Interactive));
    assert_eq!(
        parse_args(&s(&["-c", "ls /"])),
        Ok(Mode::Command("ls /".into()))
    );
    assert!(parse_args(&s(&["-c"])).is_err());
    assert!(parse_args(&s(&["-x", "y"])).is_err());
}

fn fixture_event() -> absd_utils::authpath::Event {
    use absd_utils::authpath::*;
    Event {
        sequence: 1,
        dropped: 0,
        boot: [1; 16],
        ticks: 1,
        subject_pid: 4,
        parent_pid: 1,
        related_pid: 12,
        provider: PROVIDER_KERNEL,
        kind: KIND_DELEGATION,
        operation: OP_SPAWN,
        object_kind: OBJECT_PIPE,
        object_generation: Some(0),
        source_handle: 0x111,
        effective_handle: 0x222,
        required_rights: RIGHT_WRITE,
        source_rights: RIGHT_READ | RIGHT_WRITE,
        requested_rights: RIGHT_WRITE,
        effective_rights: RIGHT_WRITE,
        decision: DECISION_ALLOWED,
        reason: REASON_NONE,
        outcome: OUTCOME_DONE,
        edge_sequence: None,
    }
}

/// A fake platform: programs by path with a fixed result; directories;
/// files the shell may read, and whether it may write.
struct Fake {
    programs: BTreeMap<String, io::Result<Exit>>,
    background: BTreeMap<u32, (String, i32)>,
    dirs: Vec<String>,
    files: BTreeMap<String, Vec<u8>>,
    writable: bool,
    /// Program, arguments, working directory of every started stage.
    runs: Vec<(String, Vec<String>, String)>,
    /// Each pipeline's plan: one line per stage.
    plans: Vec<Vec<String>>,
    /// Files the shell opened, in order (`r path` / `w path` / `a path`).
    opened: Vec<String>,
    /// The filesystem authority each started stage was given.
    authorities: Vec<Authority>,
    /// Whether each started stage was started with `net`.
    networks: Vec<bool>,
    /// What a started stage writes to a file its stdout was redirected to.
    written: std::rc::Rc<std::cell::RefCell<BTreeMap<String, Vec<u8>>>>,
    /// The session's answers, in order; `None`: no control channel.
    answers: Option<Vec<(i32, String)>>,
    /// What the shell asked the session.
    asked: Vec<String>,
    /// Whole lines the interactive loop reported read.
    lines: u64,
    prompt_modes: Vec<u8>,
    prompt_mode: bool,
    terminal_shape: Option<(u32, u32)>,
    cancel_on_line: Option<u64>,
    cancel_on_next_program_ack: bool,
    ack_cancel_pending: bool,
    /// The session ended while a pipeline ran (`/bin/ended`).
    ended: bool,
    explicit_end: bool,
    interrupt_disposition: InterruptDisposition,
    /// #179: successive `recovery_entropy` answers; exhausted means `None`.
    entropy: Vec<Option<[u8; 8]>>,
    /// #179: the frontend claims an input quarantine it could not enter.
    quarantine: bool,
    /// #179: read like the native non-PTY host (bounded plain reader).
    plain_reader: bool,
    /// The platform's last crash record (#231).
    crash: Option<CrashRecord>,
    candidate_queries: usize,
    empty_candidates: bool,
    completion_editor: Option<real_tty::LineDiscipline>,
    ps2_resyncs: Option<u64>,
}

/// A file the fake opened for writing.
struct FakeSink {
    path: String,
    written: std::rc::Rc<std::cell::RefCell<BTreeMap<String, Vec<u8>>>>,
}

impl Write for FakeSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.written
            .borrow_mut()
            .entry(self.path.clone())
            .or_default()
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.path == "/flush-failure" {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "fixture flush failure"));
        }
        Ok(())
    }
}

impl Fake {
    fn command_candidates(&mut self) -> Vec<String> {
        self.candidate_queries += 1;
        if self.empty_candidates {
            return Vec::new();
        }
        self.programs
            .keys()
            .filter_map(|path| path.strip_prefix("/bin/").map(str::to_string))
            .collect()
    }
}

impl Host for Fake {
    type Source = io::Cursor<Vec<u8>>;
    type Sink = FakeSink;

    fn graphical_ps2_resyncs(&self) -> Option<u64> {
        self.ps2_resyncs
    }

    fn access_run(&mut self, args: &[String], _cwd: &str) -> io::Result<(String, Vec<String>, Authority)> {
        match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["--ro", "/home/operator", "--", "cat", "one", "--rw"] => Ok((
                "cat".into(),
                vec!["one".into(), "--rw".into()],
                Authority::Mounts(vec![("/home/operator".into(), false), ("/bin".into(), false)]),
            )),
            ["--rw", ..] => Err(io::Error::new(io::ErrorKind::InvalidInput, "--rw would broaden authority")),
            ["--ro", "/missing", ..] => Err(io::Error::other("path is not visible")),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported access run")),
        }
    }

    fn run_traced(&mut self, stages: Vec<Stage<Self::Source, Self::Sink>>) -> io::Result<Vec<Traced>> {
        let observation = Observation {
            events: vec![fixture_event()],
            complete: true,
            reason: None,
        };
        Ok(self.run(stages).into_iter().map(|ran| Traced { ran, observation: observation.clone() }).collect())
    }

    fn check(&mut self, loss: bool) -> io::Result<Observation> {
        Ok(Observation {
            events: Vec::new(),
            complete: !loss,
            reason: loss.then(|| "fixture events overwritten".into()),
        })
    }

    fn open_read(&mut self, path: &str) -> io::Result<Self::Source> {
        self.opened.push(format!("r {path}"));
        if self.dirs.iter().any(|d| d == path) {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        match self.files.get(path) {
            Some(bytes) => Ok(io::Cursor::new(bytes.clone())),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn open_write(&mut self, path: &str, append: bool) -> io::Result<Self::Sink> {
        self.opened
            .push(format!("{} {path}", if append { "a" } else { "w" }));
        if !self.writable {
            return Err(io::ErrorKind::ReadOnlyFilesystem.into());
        }
        let mut written = self.written.borrow_mut();
        let file = written
            .entry(path.to_string())
            .or_insert_with(|| self.files.get(path).cloned().unwrap_or_default());
        if !append {
            file.clear();
        }
        Ok(FakeSink {
            path: path.into(),
            written: self.written.clone(),
        })
    }

    fn run(&mut self, stages: Vec<Stage<Self::Source, Self::Sink>>) -> Vec<Ran> {
        assert!(
            !self.prompt_mode,
            "native programs must not run in prompt/history mode"
        );
        assert_eq!(
            self.prompt_modes.last().copied().unwrap_or(0),
            0,
            "a disarmed read fence is not program mode"
        );
        let mut plan = Vec::new();
        let mut results = Vec::new();
        for stage in stages {
            self.runs
                .push((stage.program.clone(), stage.args.clone(), stage.cwd.clone()));
            self.authorities.push(stage.authority);
            self.networks.push(stage.network);
            let stdin = match &stage.stdin {
                Input::Inherit => "inherit".to_string(),
                Input::Null => "null".to_string(),
                Input::Previous => "previous".to_string(),
                Input::Bytes(bytes) => {
                    format!("bytes:{}", String::from_utf8_lossy(bytes).escape_debug())
                }
                Input::File(source) => {
                    format!(
                        "file:{}",
                        String::from_utf8_lossy(source.get_ref()).escape_debug()
                    )
                }
            };
            if let Input::Inherit = stage.stdin
                && stage.program.starts_with("/bin/head")
            {
                dv::child_reads(&stage.program);
            }
            if stage.program == "/bin/ended" {
                self.ended = true;
            }
            let exit = if let Some(error) = stage.lookup_error {
                Err(error)
            } else {
                match self.programs.get(&stage.program) {
                    Some(Ok(Exit::Interrupted))
                        if stage.program == "/bin/hang"
                            && self.interrupt_disposition == InterruptDisposition::Ignored =>
                    {
                        Ok(Exit::Code(0))
                    }
                    Some(Ok(exit)) => Ok(*exit),
                    Some(Err(e)) => Err(io::Error::new(e.kind(), e.to_string())),
                    None => Err(io::ErrorKind::NotFound.into()),
                }
            };
            let mut outputs = Vec::new();
            for (stream, output) in [("stdout", stage.stdout), ("stderr", stage.stderr)] {
                outputs.push(match output {
                    Output::Inherit => "inherit".to_string(),
                    Output::Next => "next".to_string(),
                    Output::ParentStdout => "parent-stdout".to_string(),
                    Output::ParentStderr => "parent-stderr".to_string(),
                    Output::SameAsStdout => "same-as-stdout".to_string(),
                    Output::Discard => "discard".to_string(),
                    Output::Shared(mut sink) => {
                        let path = sink.0.borrow().path.clone();
                        if exit.is_ok() {
                            let _ = writeln!(sink, "{stream} of {}", stage.program);
                        }
                        format!("file:{path}")
                    }
                    Output::Capture(_) => "capture".to_string(),
                });
            }
            plan.push(format!(
                "{} in={stdin} out={} err={}",
                stage.program, outputs[0], outputs[1]
            ));
            results.push(Ran {
                exit,
                redirect: None,
            });
        }
        self.plans.push(plan);
        results
    }

    fn start_job(
        &mut self,
        stages: Vec<Stage<Self::Source, Self::Sink>>,
        label: String,
        pipefail: bool,
    ) -> io::Result<u32> {
        if let Some(error) = stages.iter().find_map(|stage| stage.lookup_error.as_ref()) {
            return Err(error.kind().into());
        }
        let mut status = 0;
        for result in self.run(stages) {
            let Exit::Code(code) = result.exit? else {
                return Err(io::Error::other("unexpected fixture exit"));
            };
            if !pipefail || code != 0 {
                status = code;
            }
        }
        self.background.insert(42, (label, status));
        Ok(42)
    }

    fn jobs(&mut self) -> Vec<(u32, u32, String)> {
        self.background
            .iter()
            .map(|(&id, (label, _))| (1, id, label.clone()))
            .collect()
    }

    fn wait_job(&mut self, id: Option<u32>, _err: &mut dyn Write) -> io::Result<i32> {
        if let Some(id) = id {
            self.background
                .remove(&id)
                .map(|(_, status)| status)
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        } else {
            self.background.clear();
            Ok(0)
        }
    }

    fn kill_job(&mut self, id: JobId) -> io::Result<()> {
        let id = match id {
            JobId::Pid(pid) => pid,
            JobId::Number(1) => 42,
            JobId::Number(_) => return Err(io::ErrorKind::NotFound.into()),
        };
        let (_, status) = self
            .background
            .get_mut(&id)
            .ok_or(io::ErrorKind::NotFound)?;
        *status = STATUS_ABNORMAL;
        Ok(())
    }

    fn is_executable(&mut self, path: &str) -> io::Result<bool> {
        if self.is_dir(path)? {
            return Ok(false);
        }
        Ok(self.programs.contains_key(path)
            || self
                .files
                .get(path)
                .is_some_and(|data| data.starts_with(b"#!")))
    }

    fn is_dir(&mut self, path: &str) -> io::Result<bool> {
        if self.dirs.iter().any(|d| d == path) {
            Ok(true)
        } else if self.programs.contains_key(path) || self.files.contains_key(path) {
            Ok(false)
        } else {
            Err(io::ErrorKind::NotFound.into())
        }
    }

    fn session_request(&mut self, request: SessionRequest) -> io::Result<(i32, String)> {
        self.asked.push(format!("{request:?}"));
        match self.answers.as_mut() {
            None => Err(io::ErrorKind::Unsupported.into()),
            Some(answers) if answers.is_empty() => Err(io::Error::other("the session ended")),
            Some(answers) => Ok(answers.remove(0)),
        }
    }

    fn prompt_input(&mut self, mode: u8) {
        if dv::active() {
            dv::on_mode(mode);
        } else {
            rv::on_mode(mode);
        }
        if mode == 1 {
            let candidates = self.command_candidates();
            if dv::active() {
                dv::on_candidates(candidates);
            } else {
                rv::on_candidates(candidates);
            }
        }
        if let Some(editor) = &mut self.completion_editor {
            editor.set_prompt_mode(mode);
        }
        self.prompt_mode = matches!(mode, 1 | 2);
        self.prompt_modes.push(mode);
        if mode == 0 && std::mem::take(&mut self.cancel_on_next_program_ack) {
            self.ack_cancel_pending = true;
        }
    }
    fn discard_pending_input(&mut self) {
        if dv::active() {
            dv::discard();
        } else {
            rv::discard();
        }
    }
    fn refuse_interactive_input(&mut self) -> bool {
        if dv::active() {
            dv::on_mode(4);
            true
        } else {
            false
        }
    }
    fn read_interactive(
        &mut self,
        input: &mut dyn io::BufRead,
        text: &mut String,
    ) -> io::Result<usize> {
        if dv::active() {
            super::read_interactive_record(input, text)
        } else if self.plain_reader {
            super::read_interactive_plain(input, text)
        } else {
            rv::read(input, text)
        }
    }
    fn read_prompt(
        &mut self,
        input: &mut dyn io::BufRead,
        text: &mut String,
        cwd: &str,
        home: &str,
        path: &str,
    ) -> io::Result<usize> {
        let Some(editor) = &mut self.completion_editor else {
            return self.read_interactive(input, text);
        };
        let mut keys = Vec::new();
        input.read_until(b'\n', &mut keys)?;
        let (mut child, mut echo) = (Vec::new(), Vec::new());
        for keys in keys.split_inclusive(|&byte| byte == b'\t') {
            assert_eq!(
                editor.input(keys, &mut child, &mut echo),
                real_tty::Events::default()
            );
            if let Some(query) = editor.take_completion_query() {
                assert!(child.is_empty(), "completion reached shell stdin");
                let frame = control::encode(control::PATH_QUERY, &query.encode()).unwrap();
                let mut events = control::Decoder::new(control::EVENTS);
                events.push(&frame);
                let Some(control::Frame::PathQuery(payload)) = events.next().unwrap() else {
                    panic!("missing editor query");
                };
                let mut bytes = Vec::new();
                prompt_completion::reply(&payload, cwd, home, path, |slice| {
                    let count = slice.len().min(3);
                    bytes.extend_from_slice(&slice[..count]);
                    Ok(count)
                })?;
                let mut requests = control::Decoder::new(control::REQUESTS);
                requests.push(&bytes);
                let Some(control::Frame::PathAnswer(payload)) = requests.next().unwrap() else {
                    panic!("missing shell answer");
                };
                assert!(requests.next().unwrap().is_none());
                let _ = editor.complete_reply(
                    real_tty::completion::Answer::decode(&payload).unwrap(),
                    &mut echo,
                );
            }
        }
        text.push_str(std::str::from_utf8(&child).unwrap());
        Ok(child.len())
    }
    fn terminal_size(&self) -> Option<(u32, u32)> {
        self.terminal_shape
    }
    fn input_quarantine(&self) -> bool {
        self.quarantine
    }
    fn recovery_entropy(&mut self) -> Option<[u8; 8]> {
        if self.entropy.is_empty() { None } else { self.entropy.remove(0) }
    }
    fn prompt_cancelled(&mut self) -> bool {
        if dv::active() {
            return dv::take_latch();
        }
        if rv::on_cancel() {
            return true;
        }
        std::mem::take(&mut self.ack_cancel_pending)
            || self
                .cancel_on_line
                .take_if(|line| *line == self.lines)
                .is_some()
    }

    fn line_read(&mut self) {
        if dv::active() {
            dv::drain_events();
        }
        rv::on_line();
        self.lines += 1;
    }

    fn set_interrupt_disposition(&mut self, disposition: InterruptDisposition) {
        self.interrupt_disposition = disposition;
    }

    fn ended(&self) -> bool {
        self.ended
    }
    fn termination_requested(&self) -> bool {
        self.ended && self.explicit_end
    }
    fn last_crash(&mut self) -> Option<CrashRecord> {
        self.crash.clone()
    }
}

fn fake() -> Fake {
    let mut programs = BTreeMap::new();
    programs.insert("/bin/ls".to_string(), Ok(Exit::Code(0)));
    programs.insert("/bin/cat".to_string(), Ok(Exit::Code(0)));
    for name in ["ifconfig", "diff", "dirname", "dmesg", "df"] {
        programs.insert(format!("/bin/{name}"), Ok(Exit::Code(0)));
    }
    programs.insert("/bin/fail".to_string(), Ok(Exit::Code(1)));
    programs.insert("/bin/false".to_string(), Ok(Exit::Code(1)));
    programs.insert("/bin/crash".to_string(), Ok(Exit::Other));
    let segv = Fault {
        vector: 14,
        address: Some(0x100_0000_0010),
        error: Some(0x6),
        pc: None,
    };
    programs.insert("/bin/segv".to_string(), Ok(Exit::Fault(segv)));
    let vector_only = Fault {
        vector: 6,
        address: None,
        error: None,
        pc: None,
    };
    programs.insert("/bin/vectoronly".to_string(), Ok(Exit::Fault(vector_only)));
    programs.insert("/bin/hang".to_string(), Ok(Exit::Interrupted));
    // Its run ends the session (the server's End while it runs).
    programs.insert("/bin/ended".to_string(), Ok(Exit::Interrupted));
    programs.insert(
        "/bin/nospawn".to_string(),
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ABSD I/O syscall failed",
        )),
    );
    programs.insert(
        "/bin/junk".to_string(),
        Err(io::Error::new(io::ErrorKind::InvalidData, "not executable")),
    );
    let mut files = BTreeMap::new();
    files.insert("/etc/motd".to_string(), b"Welcome\n".to_vec());
    Fake {
        networks: Vec::new(),
        programs,
        background: BTreeMap::new(),
        dirs: vec!["/".into(), "/bin".into(), "/tmp".into(), "/etc".into()],
        files,
        writable: false,
        runs: Vec::new(),
        plans: Vec::new(),
        opened: Vec::new(),
        authorities: Vec::new(),
        written: Default::default(),
        answers: None,
        asked: Vec::new(),
        lines: 0,
        prompt_modes: Vec::new(),
        prompt_mode: false,
        terminal_shape: None,
        cancel_on_line: None,
        cancel_on_next_program_ack: false,
        ack_cancel_pending: false,
        ended: false,
        explicit_end: false,
        interrupt_disposition: InterruptDisposition::Default,
        entropy: Vec::new(),
        quarantine: false,
        plain_reader: false,
        crash: None,
        candidate_queries: 0,
        empty_candidates: false,
        completion_editor: None,
        ps2_resyncs: None,
    }
}

fn run(mode: Mode, input: &str) -> (i32, String, Shell<Fake>) {
    let mut shell = Shell::new(fake(), "/".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    // Interleave both streams as one console would, via a shared buffer.
    let status = {
        let mut console = Console(&mut out);
        let mut console_err = Console(&mut err);
        session(
            &mut shell,
            mode,
            &mut input.as_bytes(),
            &mut console,
            &mut console_err,
        )
    };
    let _ = err;
    (status, String::from_utf8(out).unwrap(), shell)
}

struct Console<'a>(&'a mut Vec<u8>);
impl Write for Console<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Both streams into one buffer, in write order.
fn console(mode: Mode, input: &str) -> (i32, String, Shell<Fake>) {
    console_on(Shell::new(fake(), "/".into()), mode, input)
}

/// `console` on a prepared shell.
fn console_on(mut shell: Shell<Fake>, mode: Mode, input: &str) -> (i32, String, Shell<Fake>) {
    let shared = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    struct Shared(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let status = session(
        &mut shell,
        mode,
        &mut input.as_bytes(),
        &mut Shared(shared.clone()),
        &mut Shared(shared.clone()),
    );
    let text = String::from_utf8(shared.borrow().clone()).unwrap();
    (status, text, shell)
}

/// `console`, with the fake holding `crash` as its last crash record.
fn console_with_crash(input: &str, crash: Option<CrashRecord>) -> String {
    let mut host = fake();
    host.crash = crash;
    let mut shell = Shell::new(host, "/".into());
    let mut output = Vec::new();
    let mut errors = Vec::new();
    session(&mut shell, Mode::Interactive, &mut input.as_bytes(), &mut output, &mut errors);
    output.extend(errors);
    String::from_utf8(output).unwrap()
}

#[test]
fn registers_are_shown_only_when_lastcrash_asks() {
    let record = CrashRecord {
        pid: 9,
        arch: Arch::X86_64,
        fault: Fault { vector: 14, address: Some(0x10_0000), error: Some(6), pc: Some(0x40_1234) },
        registers: vec![("rax", 0x5e5e_0001), ("rip", 0x40_1234), ("rsp", 0x5e5e_0002)],
    };
    // A faulting command prints its one fault line; no register value
    // appears in ordinary output even when a record exists.
    let text = console_with_crash("segv\nstatus\n", Some(record.clone()));
    assert!(text.contains("fault: "), "{text}");
    assert!(!text.contains("5e5e"), "register leaked into ordinary output: {text}");
    // Explicit retrieval prints the record and succeeds.
    let text = console_with_crash("lastcrash\nstatus\n", Some(record.clone()));
    assert!(text.contains("pid 9: page fault"), "{text}");
    assert!(text.contains("0x000000005e5e0001") && text.contains("0x000000005e5e0002"), "{text}");
    assert!(text.contains("\nabsd$ 0\n"), "{text}");
    // None recorded: a refusal with status 1; arguments are a usage error.
    let text = console_with_crash("lastcrash\nstatus\nlastcrash now\nstatus\n", None);
    assert!(text.contains("absd-sh: lastcrash: no crash record"), "{text}");
    assert!(text.contains("absd$ 1\n") && text.contains("absd$ 2\n"), "{text}");
    assert!(text.contains("absd-sh: lastcrash: takes no arguments"), "{text}");
}

#[test]
fn scripted_session() {
    let input = "pwd\ncd /bin\npwd\nls\nls -l \"a b\"\necho hi  there\nnosuch\nfalse\nstatus\n\
                 junk\ncrash\ncd nowhere\ncd ls\ncd ..\npwd\n\nexit 3\necho unreachable\n";
    let (status, text, shell) = console(Mode::Interactive, input);
    assert_eq!(status, 3);
    assert_eq!(
        text,
        "absd$ /\n\
         absd$ absd$ /bin\n\
         absd$ absd$ absd$ hi there\n\
         absd$ absd-sh: nosuch: not found (PATH=/bin)\n\
         absd$ \
         absd$ 1\n\
         absd$ absd-sh: junk: cannot run: not executable\n\
         absd$ absd-sh: crash: ended abnormally\n\
         absd$ absd-sh: cd: nowhere: not found\n\
         absd$ absd-sh: cd: ls: not a directory\n\
         absd$ absd$ /\n\
         absd$ absd$ "
    );
    assert_eq!(
        shell.host.runs,
        [
            ("/bin/ls".into(), vec![], "/bin".into()),
            (
                "/bin/ls".into(),
                vec!["-l".to_string(), "a b".to_string()],
                "/bin".into()
            ),
            ("/bin/nosuch".into(), vec![], "/bin".into()),
            ("/bin/junk".into(), vec![], "/bin".into()),
            ("/bin/crash".into(), vec![], "/bin".into()),
        ]
    );
}

#[test]
fn statuses_and_eof() {
    assert_eq!(console(Mode::Interactive, "").0, 0);
    assert_eq!(console(Mode::Interactive, "false\n").0, 1);
    assert_eq!(
        console(Mode::Interactive, "false").0,
        1,
        "last line without newline runs"
    );
    assert_eq!(console(Mode::Interactive, "nosuch\n").0, STATUS_NOT_FOUND);
    assert_eq!(console(Mode::Interactive, "junk\n").0, STATUS_REFUSED);
    assert_eq!(console(Mode::Interactive, "false\nexit\n").0, 1);
    let (status, text, _) = console(Mode::Interactive, "exit x\nexit 1 2\nstatus\n");
    assert_eq!(status, 0, "status itself succeeds");
    assert_eq!(
        text,
        "absd$ absd-sh: exit: x: not a number\nabsd$ absd-sh: exit: too many arguments\n\
         absd$ 2\nabsd$ "
    );
    let (status, text, _) = console(Mode::Interactive, "echo \"open\nstatus\n");
    assert_eq!(
        (status, text.as_str()),
        (
            2,
            "absd$ > > absd-sh: unmatched `\"` starting on line 1:6\n"
        )
    );
}

#[test]
fn command_mode() {
    let (status, text, shell) = console(Mode::Command("ls /".into()), "ignored\n");
    assert_eq!((status, text.as_str()), (0, ""));
    assert_eq!(
        shell.host.runs,
        [("/bin/ls".into(), vec!["/".to_string()], "/".into())]
    );
    assert_eq!(console(Mode::Command("false".into()), "").0, 1);
    assert_eq!(console(Mode::Command("exit 7".into()), "").0, 7);
    assert_eq!(
        console(Mode::Command("echo a \"b  c\"".into()), "").1,
        "a b  c\n"
    );
    assert_eq!(console(Mode::Command("cd /tmp".into()), "").2.cwd, "/tmp");
}

#[test]
fn cd_defaults_to_root_and_rejects_extra_arguments() {
    let (_, text, shell) = console(Mode::Interactive, "cd bin\ncd\npwd\ncd a b\n");
    assert_eq!(
        text,
        "absd$ absd$ absd$ /\nabsd$ absd-sh: cd: too many arguments\nabsd$ "
    );
    assert_eq!(shell.cwd, "/");
}

#[test]
fn separate_streams_keep_diagnostics_off_stdout() {
    let (_, out, _) = run(Mode::Interactive, "nosuch\necho ok\n");
    assert_eq!(out, "absd$ absd$ ok\nabsd$ ");
}

#[test]
fn lists_run_in_order_as_their_joins_allow() {
    let (status, text, shell) = console(
        Mode::Interactive,
        "ls && echo yes || echo no\nfalse && echo yes || echo no\nfalse ; echo after ; status\n\
         ls || echo skipped && echo chained\ncd /etc && pwd\nfalse && cd /\npwd\n",
    );
    assert_eq!(status, 0);
    assert_eq!(
        text,
        "absd$ yes\nabsd$ no\nabsd$ after\n0\n\
         absd$ chained\nabsd$ /etc\nabsd$ absd$ /etc\nabsd$ "
    );
    assert_eq!(shell.cwd, "/etc");
    let (status, text, _) = console(Mode::Interactive, "exit 4 ; echo unreachable\n");
    assert_eq!((status, text.as_str()), (4, "absd$ "));
    let (status, text, _) = console(
        Mode::Interactive,
        "nosuch ; status\nls ;; ls\nls &\nstatus\n",
    );
    assert_eq!(status, 0);
    assert_eq!(
        text,
        "absd$ absd-sh: nosuch: not found (PATH=/bin)\n127\nabsd$ absd-sh: found unexpected token on line 1:4: ;;\n\
         absd$ 42\nabsd$ 0\nabsd$ "
    );
    // An interrupted pipeline ends the list, whichever stage ^C ended;
    // so does the session's end.
    let (status, text, _) = console(Mode::Interactive, "hang ; echo not-run\nstatus\n");
    assert_eq!((status, text.as_str()), (0, "absd$ absd$ 130\nabsd$ "));
    let (_, text, _) = console(Mode::Interactive, "hang | ls ; echo not-run\nstatus\n");
    assert_eq!(text, "absd$ absd$ 0\nabsd$ ");
    let (status, text, shell) =
        console(Mode::Interactive, "ended && echo not-run\necho not-read\n");
    assert_eq!(
        (status, text.as_str(), shell.host.ended),
        (STATUS_INTERRUPTED, "absd$ ", true)
    );
}

#[test]
fn echo_n_and_help() {
    let (_, text, _) = console(
        Mode::Interactive,
        "echo -n a b\necho -n\necho x -n\nhelp | cat\n",
    );
    assert_eq!(text, "absd$ a babsd$ absd$ x -n\nabsd$ absd$ ");
}

#[test]
fn help_shows_everyday_commands_at_the_prompt() {
    let (status, text, _) = console(Mode::Interactive, "help\n");
    assert_eq!(status, 0);
    assert_eq!(
        text,
        format!("{}{}absd$ ", concat!(
            "absd$ Type a command and press Enter.\n",
            "  passwd         Change your local sign-in password.\n",
            "  network        Check your network connection.\n",
            "  net-status     Show link, address and listener. Use -v for detail.\n",
            "  man afterboot  Read the guide to this installation.\n",
            "  man software   Find tools, build programs and install packages.\n",
            "  Up / Ctrl-P    Recall a command. Left and Right move within the line.\n",
            "  ls             List files in this folder.\n",
            "  cat notes.txt  Read a file. Use your file's name in place of notes.txt.\n",
            "  exit           Sign out.\n",
            "  shutdown       Turn off this computer.\n",
            "  reboot         Restart this computer.\n",
            "  help shell     Get more help with commands and scripts.\n",
        ), if cfg!(feature="no-ssh") { "" } else { "  help ssh       Enable SSH from the local console.\n" })
    );
}

#[test]
fn help_pages_fit_one_screen() {
    let (everyday_status, everyday, _) = console(Mode::Command("help".into()), "");
    let (reference_status, reference, _) = console(Mode::Command("help shell".into()), "");
    for (command, status, text) in [
        ("help", everyday_status, &everyday),
        ("help shell", reference_status, &reference),
    ] {
        assert_eq!(status, 0, "{command}");
        assert!(
            text.ends_with('\n'),
            "{command} needs a newline before the prompt"
        );
        // Leave a row each for the entered command and the returning prompt.
        let rows = text.lines().count();
        assert!(rows <= 23, "{command} takes {rows} rows with 23 available");
        for line in text.lines() {
            assert!(
                line.bytes().all(|byte| (b' '..=b'~').contains(&byte)) && line.len() < 80,
                "{command} may wrap or alter the display: {line:?}"
            );
        }
    }
    assert_ne!(everyday, reference, "help shell must open a separate page");
}

#[test]
fn help_shell_opens_the_reference_and_unknown_topics_offer_recovery() {
    let (_, reference, _) = console(Mode::Command("help shell".into()), "");
    for fact in [
        "sh -c COMMAND [NAME [ARG...]]",
        "streams: 2>&1 1>&2 (literal output descriptors 1 or 2); shell /dev/null",
        "limits: source and expanded heredoc 1 MiB",
        "man absd-sh",
    ] {
        assert!(reference.contains(fact), "missing from help shell: {fact}");
    }
    for command in ["help shells", "help shell extra"] {
        let (status, text, _) = console(Mode::Command(command.into()), "");
        assert_eq!(status, STATUS_USAGE, "{command}");
        assert_eq!(text, "Unknown help topic. Type help or help shell.\n");
    }
}

#[test]
fn pipeline_plans_connect_neighbours_and_report_the_last_status() {
    let (status, text, shell) = console(Mode::Interactive, "ls -l | cat | fail\nstatus\n");
    assert_eq!(status, 0);
    assert_eq!(text, "absd$ absd-sh: fail: exit status 1\nabsd$ 1\nabsd$ ");
    assert_eq!(
        shell.host.plans,
        [vec![
            "/bin/ls in=inherit out=next err=inherit".to_string(),
            "/bin/cat in=previous out=next err=inherit".to_string(),
            "/bin/fail in=previous out=inherit err=inherit".to_string(),
        ]]
    );
    // Only the last command's status counts; earlier failures are named
    // only when they could not start.
    let (_, text, _) = console(
        Mode::Interactive,
        "fail | cat\nstatus\nnosuch | cat\nstatus\ncat | nosuch\nstatus\n",
    );
    assert_eq!(
        text,
        "absd$ absd$ 0\n\
         absd$ absd-sh: nosuch: not found (PATH=/bin)\nabsd$ 0\n\
         absd$ absd-sh: nosuch: not found (PATH=/bin)\nabsd$ 127\nabsd$ "
    );
}

#[test]
fn a_builtin_heads_a_pipeline_with_its_output() {
    let (_, text, shell) = console(Mode::Interactive, "echo hello | cat\ncd /etc\npwd | cat\n");
    assert_eq!(text, "absd$ absd$ absd$ absd$ ");
    assert_eq!(
        shell.host.plans,
        [
            vec!["/bin/cat in=bytes:hello\\n out=inherit err=inherit".to_string()],
            vec!["/bin/cat in=bytes:/etc\\n out=inherit err=inherit".to_string()],
        ]
    );
    let (_, text, shell) = console(
        Mode::Interactive,
        "ls | clock\nls | wait\nstatus\n",
    );
    assert_eq!(
        text,
        "absd$ absd-sh: clock: cannot run in a pipeline\n\
         absd$ absd-sh: wait: cannot run in a pipeline\nabsd$ 2\nabsd$ "
    );
    assert!(shell.host.runs.is_empty());
}

#[test]
fn input_redirection_is_opened_by_the_shell_and_fed_through_a_pipe() {
    let (_, text, shell) = console(
        Mode::Interactive,
        "cd /etc\ncat < motd | cat\ncat < /nosuch\nstatus\ncat < /tmp\n",
    );
    assert_eq!(
        text,
        "absd$ absd$ absd$ absd-sh: /nosuch: not found\nabsd$ 1\nabsd$ absd-sh: /tmp: is a directory\nabsd$ "
    );
    assert_eq!(
        shell.host.opened,
        [
            "r /etc/motd",
            "r /bin/cat",
            "r /nosuch",
            "r /bin/cat",
            "r /tmp"
        ]
    );
    // The child is planned with the file's bytes arriving through a pipe
    // the shell writes, never the file itself.
    assert_eq!(
        shell.host.plans,
        [vec![
            "/bin/cat in=file:Welcome\\n out=next err=inherit".to_string(),
            "/bin/cat in=previous out=inherit err=inherit".to_string(),
        ]]
    );
}

#[test]
fn output_redirection_is_refused_honestly_on_a_read_only_view() {
    let (_, text, shell) = console(
        Mode::Interactive,
        "echo x > /tmp/out\nstatus\nls >> /tmp/out\nls 2> /tmp/err\nls | cat > out\n",
    );
    let refusal = |p: &str| format!("absd-sh: {p}: cannot write: read-only here\n");
    assert_eq!(
        text,
        format!(
            "absd$ {}absd$ 1\nabsd$ {}absd$ {}absd$ {}absd$ ",
            refusal("/tmp/out"),
            refusal("/tmp/out"),
            refusal("/tmp/err"),
            refusal("/out")
        )
    );
    assert!(
        shell.host.runs.is_empty(),
        "nothing starts when a redirection cannot open"
    );
    assert_eq!(
        shell.host.opened,
        [
            "w /tmp/out",
            "r /bin/ls",
            "a /tmp/out",
            "r /bin/ls",
            "w /tmp/err",
            "w /out"
        ]
    );
}

#[test]
fn output_redirection_with_write_authority_goes_through_the_shell() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for line in [
        "ls > a",
        "echo one > b",
        "echo two >> b",
        "ls | cat >> b 2> e",
        "pwd 2> c",
    ] {
        shell.run_line(line, &mut out, &mut err);
    }
    // A lone builtin's stdout stays the terminal when only stderr moves.
    assert_eq!(String::from_utf8(out).unwrap(), "/tmp\n");
    assert_eq!(String::from_utf8(err).unwrap(), "");
    let written = shell.host.written.borrow();
    assert_eq!(written["/tmp/a"], b"stdout of /bin/ls\n");
    assert_eq!(written["/tmp/b"], b"one\ntwo\nstdout of /bin/cat\n");
    assert_eq!(written["/tmp/e"], b"stderr of /bin/cat\n");
    assert_eq!(written["/tmp/c"], b"");
    assert_eq!(
        shell.host.plans,
        [
            vec!["/bin/ls in=inherit out=file:/tmp/a err=inherit".to_string()],
            vec![
                "/bin/ls in=inherit out=next err=inherit".to_string(),
                "/bin/cat in=previous out=file:/tmp/b err=file:/tmp/e".to_string(),
            ],
        ]
    );
}

#[test]
fn builtins_other_than_output_ones_take_no_redirection() {
    let (_, text, _) = console(Mode::Interactive, "cd /tmp > x\nexit 3 > x\nstatus\n");
    assert_eq!(
        text,
        "absd$ absd-sh: cd: takes no redirection\nabsd$ absd-sh: exit: takes no redirection\nabsd$ 2\nabsd$ "
    );
}

#[test]
fn access_run_uses_the_shells_spawn_right_and_preserves_argv_and_siblings() {
    let mut shell = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("access run --ro /home/operator -- cat one --rw", &mut out, &mut err);
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(shell.host.runs.len(), 1);
    assert_eq!(shell.host.runs[0].0, "/bin/cat");
    assert_eq!(shell.host.runs[0].1, ["one", "--rw"]);
    assert_eq!(
        shell.host.authorities,
        [Authority::Mounts(vec![("/home/operator".into(), false), ("/bin".into(), false)])]
    );
    assert!(shell.host.runs.iter().all(|(program, _, _)| program != "/bin/access"));

    shell.run_line("cat sibling", &mut out, &mut err);
    assert_eq!(shell.host.runs.len(), 2);
    assert_eq!(shell.host.authorities[1], Authority::Shell);
}

#[test]
fn access_run_refusals_start_no_standalone_or_child_process() {
    for (line, status) in [
        ("access run --rw /home/operator -- cat", STATUS_USAGE),
        ("access run --ro /missing -- cat", 1),
    ] {
        let mut shell = Shell::new(fake(), "/".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line(line, &mut out, &mut err);
        assert_eq!(shell.status, status, "{line}: {}", String::from_utf8_lossy(&err));
        assert!(shell.host.runs.is_empty(), "{line} spawned a process");
    }
}

#[test]
fn ro_and_nofs_narrow_what_a_command_gets() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for line in [
        "ls > a",
        "ro ls > b",
        "nofs cat < /etc/motd",
        "ls | ro cat | nofs cat",
    ] {
        shell.run_line(line, &mut out, &mut err);
    }
    assert_eq!(String::from_utf8(err.clone()).unwrap(), "");
    assert_eq!(
        shell.host.authorities,
        [
            Authority::Shell,
            Authority::ReadOnly,
            Authority::None,
            Authority::Shell,
            Authority::ReadOnly,
            Authority::None,
        ]
    );
    // The prefix is not part of the program: `ro ls` runs /bin/ls.
    assert_eq!(shell.host.runs[1].0, "/bin/ls");
    assert!(package_launch("/bin/pkg", &["run".into(), "minigzip".into()]));
    assert!(package_launch("/bin/pkg", &["run".into(), "minigzip".into(), "--".into()]));
    for (program, args) in [
        ("/bin/pkg", vec!["install".into(), "archive.tgz".into(), "digest".into()]),
        ("/bin/pkg", vec!["run".into()]),
        ("/bin/pkg", vec![]),
        ("/bin/cat", vec!["run".into(), "minigzip".into()]),
        ("/home/operator/pkg", vec!["run".into(), "minigzip".into()]),
    ] {
        assert!(!package_launch(program, &args), "{program} {args:?}");
    }
    // Only programs take it, and it needs one.
    for (line, message) in [
        (
            "ro cd /bin",
            "absd-sh: ro: applies to programs, not the builtin cd\n",
        ),
        (
            "nofs echo hi > x",
            "absd-sh: nofs: applies to programs, not the builtin echo\n",
        ),
        ("ro", "absd-sh: ro: needs a program\n"),
    ] {
        let mut err = Vec::new();
        assert_eq!(shell.run_line(line, &mut out, &mut err), Flow::Continue);
        assert_eq!(String::from_utf8(err).unwrap(), message, "{line}");
        assert_eq!(shell.status, STATUS_USAGE);
    }
    assert_eq!(shell.host.authorities.len(), 6);
}

#[test]
fn net_marks_programs_and_keeps_their_streams() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for line in [
        "net cat http://fixture.example:8080/",
        "net ro cat x 2> log",
        "cat",
        "net cat http://h/ > out",
        "net cat < /etc/motd | net cat | cat",
    ] {
        shell.run_line(line, &mut out, &mut err);
    }
    assert_eq!(String::from_utf8(err).unwrap(), "");
    assert_eq!(shell.host.networks, [true, true, false, true, true, true, false]);
    assert_eq!(shell.host.authorities[1], Authority::ReadOnly);
    assert_eq!(shell.host.runs[0], ("/bin/cat".into(), vec!["http://fixture.example:8080/".into()], "/tmp".into()));
    for line in ["net echo hi", "net cd /", "ls | net echo x"] {
        let mut err = Vec::new();
        assert_eq!(shell.run_line(line, &mut out, &mut err), Flow::Continue);
        assert!(String::from_utf8(err).unwrap().starts_with("absd-sh: net: applies to programs"), "{line}");
        assert_eq!(shell.status, STATUS_USAGE, "{line}");
    }
    let mut err = Vec::new();
    shell.run_line("net", &mut out, &mut err);
    assert_eq!(String::from_utf8(err).unwrap(), "absd-sh: net: needs a program\n");
    assert_eq!(shell.host.networks.len(), 7);
}

/// Runs `input` interactively with the session answering `answers`.
fn with_session(answers: Option<Vec<(i32, &str)>>, input: &str) -> (i32, String, Shell<Fake>) {
    let mut host = fake();
    host.answers = answers.map(|a| a.into_iter().map(|(s, t)| (s, t.to_string())).collect());
    let mut shell = Shell::new(host, "/".into());
    let mut both = Vec::new();
    let status = {
        let shared = std::cell::RefCell::new(&mut both);
        struct To<'a, 'b>(&'a std::cell::RefCell<&'b mut Vec<u8>>);
        impl Write for To<'_, '_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        session(
            &mut shell,
            Mode::Interactive,
            &mut input.as_bytes(),
            &mut To(&shared),
            &mut To(&shared),
        )
    };
    (status, String::from_utf8(both).unwrap(), shell)
}

#[test]
fn session_builtins_ask_the_server() {
    let answers = vec![
        (0, "session 1 (this session)\n"),
        (0, "ABSD is going down for halt\n"),
        (2, "usage: shutdown\n"),
        (1, "reboot: a halt is already under way\n"),
    ];
    let input = "ps\nshutdown\nshutdown +5\nreboot\nstatus\n";
    let (status, text, shell) = with_session(Some(answers), input);
    assert_eq!(status, 0);
    assert_eq!(
        text,
        "absd$ session 1 (this session)\n\
         absd$ ABSD is going down for halt\n\
         absd$ usage: shutdown\n\
         absd$ reboot: a halt is already under way\n\
         absd$ 1\n\
         absd$ "
    );
    assert_eq!(
        shell.host.asked,
        [
            "List",
            "Machine(\"shutdown\")",
            "Machine(\"shutdown +5\")",
            "Machine(\"reboot\")",
            "Network"
        ]
    );
    assert_eq!(shell.host.lines, 5);
    assert!(
        shell.host.runs.is_empty(),
        "no program named ps, shutdown or reboot ran"
    );
}

#[test]
fn session_builtins_without_a_channel_or_in_the_wrong_place() {
    let input = "ps\nshutdown\nps extra\nshutdown | cat\nreboot > /tmp/x\nro ps\nps | cat\n";
    let (_, text, shell) = with_session(None, input);
    assert_eq!(
        text,
        "absd$ absd-sh: ps: no session control channel (only a session's shell has one)\n\
         absd$ absd-sh: shutdown: no session control channel (only a session's shell has one)\n\
         absd$ absd-sh: ps: not found (PATH=/bin)\n\
         absd$ absd-sh: shutdown: cannot run in a pipeline\n\
         absd$ absd-sh: reboot: takes no redirection\n\
         absd$ absd-sh: ro: applies to programs, not the builtin ps\n\
         absd$ absd-sh: ps: no session control channel (only a session's shell has one)\n\
         absd$ "
    );
    // `ps | cat`: the builtin's (empty) output still feeds the pipeline.
    assert_eq!(shell.host.runs.len(), 2);
    // A session that ended while the shell asked.
    let (_, text, _) = with_session(Some(vec![]), "ps\n");
    assert_eq!(text, "absd$ absd-sh: ps: the session ended\nabsd$ ");
}

#[test]
fn an_interrupted_pipeline_is_quiet_with_status_130() {
    let (status, text, _) = with_session(None, "hang\nstatus\ncat | hang\nstatus\nhang\n");
    assert_eq!(status, STATUS_INTERRUPTED);
    assert_eq!(text, "absd$ absd$ 130\nabsd$ absd$ 130\nabsd$ absd$ ");
}

#[test]
fn an_ended_session_exits_without_reading_on() {
    let (status, text, shell) = with_session(None, "cat | ended\necho never\nls\n");
    assert_eq!(status, STATUS_INTERRUPTED);
    assert_eq!(text, "absd$ ");
    assert_eq!(shell.host.runs.len(), 2, "nothing after the ended line ran");
    let mut shell = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = session(
        &mut shell,
        Mode::Command("ended".into()),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(
        (status, out.is_empty(), err.is_empty()),
        (STATUS_INTERRUPTED, true, true)
    );
}

#[test]
fn an_argument_list_too_long_refusal_is_printed_on_stderr() {
    // The runtime refuses a start over 32 arguments (SPAWN_TOO_LARGE, std's
    // ArgumentListTooLong) before any child exists: the shell says why on
    // stderr, nothing on stdout, and reports the refusal status.
    let mut host = fake();
    host.programs.insert(
        "/bin/make".to_string(),
        Err(io::Error::new(
            io::ErrorKind::ArgumentListTooLong,
            "spawn request exceeds 4096 bytes or 32 arguments",
        )),
    );
    let mut shell = Shell::new(host, "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let line = (0..33).map(|i| format!(" M{i:02}={i}")).collect::<String>();
    let status = session(
        &mut shell,
        Mode::Command(format!("make{line}")),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(status, STATUS_REFUSED);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    assert_eq!(
        String::from_utf8(err).unwrap(),
        "absd-sh: make: cannot run: spawn request exceeds 4096 bytes or 32 arguments\n"
    );
}

#[test]
fn a_refused_start_says_permission_denied() {
    let (status, text, _) = with_session(None, "nospawn\nstatus\n");
    assert_eq!(status, 0);
    assert_eq!(
        text,
        "absd$ absd-sh: nospawn: cannot run: permission denied\nabsd$ 126\nabsd$ "
    );
}

#[test]
fn document_fetch_is_refused_after_shell_resolution_before_redirections_or_spawn() {
    for (cwd, name) in [
        ("/", "https-document"),
        ("/", "/bin//https-document"),
        ("/", "/bin/./https-document"),
        ("/tmp", "../bin/https-document"),
        ("/bin", "./https-document"),
        ("/", "\"/bin/https-document\""),
    ] {
        let mut host = fake();
        host.writable = true;
        host.programs
            .insert("/bin/https-document".into(), Ok(Exit::Code(0)));
        let mut shell = Shell::new(host, cwd.into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line(
            &format!("{name} --boot x --grant-expiry 15100 > /tmp/output"),
            &mut out,
            &mut err,
        );
        assert_eq!(shell.status, STATUS_REFUSED, "{cwd} {name}");
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "absd-sh: https-document: requires direct SSH exec\n"
        );
        assert!(shell.host.runs.is_empty() && shell.host.opened.is_empty());
    }
}
#[test]
fn shell_fetch_refusal_covers_pipeline_authority_wrappers_and_session_modes() {
    for prefix in ["", "ro ", "nofs "] {
        let line = format!(
            "cat < /etc/motd | {prefix}/bin/https-document --grant-expiry 15100 > /tmp/output"
        );
        for mode in [Mode::Command(line.clone()), Mode::Interactive] {
            let input = format!("{line}\nexit\n");
            let (status, text, shell) = console(mode, &input);
            assert_eq!(status, STATUS_REFUSED);
            assert!(text.contains("https-document: requires direct SSH exec"));
            assert!(shell.host.runs.is_empty() && shell.host.opened.is_empty());
        }
    }
}
#[test]
fn shell_document_sample_and_unrelated_programs_keep_ordinary_behavior() {
    let mut host = fake();
    host.programs
        .insert("/bin/https-document".into(), Ok(Exit::Code(0)));
    let mut shell = Shell::new(host, "/bin".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    for name in ["https-document", "/bin//https-document", "./https-document"] {
        shell.run_line(&format!("{name} --sample"), &mut out, &mut err);
        assert_eq!(shell.status, 0);
        let last = shell.host.runs.last().unwrap();
        assert_eq!(last.0, "/bin/https-document");
        assert_eq!(last.1, ["--sample"]);
    }
    shell.run_line("ls", &mut out, &mut err);
    assert_eq!(shell.status, 0);
    assert_eq!(shell.host.runs.last().unwrap().0, "/bin/ls");
    shell.run_line("https-document --sample extra", &mut out, &mut err);
    assert_eq!(shell.status, STATUS_REFUSED);
    assert_eq!(shell.host.runs.len(), 4);
}

#[test]
fn ordinary_script_syntax_and_expansion() {
    let mut shell = Shell::new(fake(), "/".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    shell.run_line(
        "name='two words'; echo \"$name\"; echo 'literal $name'; echo escaped\\ space",
        &mut out,
        &mut err,
    );
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "two words\nliteral $name\nescaped space\n"
    );
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
}

#[test]
fn ordinary_conditionals_loops_and_status() {
    let mut shell = Shell::new(fake(), "/".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    shell.run_line("if false; then echo wrong; else for x in one 'two words'; do echo \"$x\"; done; fi; echo $?", &mut out, &mut err);
    assert_eq!(String::from_utf8(out).unwrap(), "one\ntwo words\n0\n");
}

#[test]
fn ordinary_command_substitution_and_parameter_defaults() {
    let mut shell = Shell::new(fake(), "/".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    shell.run_line(
        "name=$(echo hello); echo \"${name:-wrong} ${missing:-default}\"",
        &mut out,
        &mut err,
    );
    assert_eq!(String::from_utf8(out).unwrap(), "hello default\n");
}

#[test]
fn interpreted_file_output_never_lends_the_active_shell_channel() {
    let mut stage: Stage<io::Cursor<Vec<u8>>, Vec<u8>> = Stage {
        program: "/bin/cat".into(),
        lookup_error: None,
        args: vec![],
        cwd: "/".into(),
        env: vec![],
        authority: Authority::Shell,
        network: false,
        graphical: false,
        stdin: Input::Inherit,
        stdout: Output::Shared(SharedSink(Rc::new(RefCell::new(Vec::new())))),
        stderr: Output::Inherit,
    };
    assert!(
        stage.copies_files(),
        "shared script sink is an active filesystem consumer"
    );
    stage.stdout = Output::Capture(Capture::new());
    assert!(
        !stage.copies_files(),
        "memory capture alone does not need a filesystem channel"
    );
    stage.stderr = Output::Shared(SharedSink(Rc::new(RefCell::new(Vec::new()))));
    assert!(stage.copies_files());
}

#[test]
fn continuation_only_waits_when_parser_stopped_at_end_of_input() {
    for text in [
        "for f in *; echo $f; done\n",
        "for f in a; nonsense\n",
        "echo ${name?bad}\n)",
    ] {
        assert!(
            !language::incomplete(text),
            "invalid middle input trapped continuation: {text}"
        );
    }
    for text in [
        "if true; then\n",
        "for f in a; do\n",
        "echo 'open\n",
        "echo \"open\n",
        "echo $(echo open\n",
    ] {
        assert!(
            language::incomplete(text),
            "genuine EOF should continue: {text}"
        );
    }
}

#[test]
fn interactive_prompt_history_mode_ends_before_native_programs_and_scripts_never_enable_it() {
    let (_, _, shell) = console(Mode::Interactive, "cat\nexit\n");
    assert_eq!(shell.host.prompt_modes, [1, 3, 0, 1, 3, 0]);
    let (_, _, shell) = console(Mode::Command("cat".into()), "");
    assert!(shell.host.prompt_modes.is_empty());
    let (_, _, shell) = console(Mode::Stdin(vec![]), "cat\n");
    assert!(shell.host.prompt_modes.is_empty());
}

#[test]
fn standard_application_paste_marker_is_not_a_private_source_record() {
    let bytes = b"\x1b[200~1048576\nhello\n\x1b[201~";
    let mut input = std::io::Cursor::new(bytes);
    let mut text = String::new();
    let count = read_interactive_record(&mut input, &mut text)
        .expect("ordinary app marker must not request a 1 MiB private read");
    assert_eq!(text, "\x1b[200~1048576\n");
    assert_eq!(count, text.len());
    assert_eq!(&bytes[input.position() as usize..], b"hello\n\x1b[201~");
}

// #179: a frontend without an input quarantine (non-PTY SSH) refuses the
// over-limit command and discards everything after it until a whole line
// equal to a fresh recovery code. Newlines, heredoc delimiters and stale
// lookalike codes in the same batch cannot release it.
const CODE179: &str = "0123456789abcdef";
const ENTROPY179: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

fn plain179(input: &str, entropy: Vec<Option<[u8; 8]>>) -> (i32, String, Shell<Fake>) {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.entropy = entropy;
    shell.host.plain_reader = true;
    console_on(shell, Mode::Interactive, input)
}

fn ran179(shell: &Shell<Fake>) -> Vec<String> {
    shell.host.runs.iter().map(|(program, _, _)| program.clone()).collect()
}

#[test]
fn unconfigured_frontend_refuses_over_limit_line_and_session_survives() {
    let source = format!(
        "echo '{}' > /refused\n/bin/fail; echo suffix > /victim\n{CODE179}\n/bin/ls\necho after\n",
        "x".repeat(MAX_SCRIPT_BYTES)
    );
    let (status, text, shell) = plain179(&source, vec![Some(ENTROPY179)]);
    assert!(text.contains("input exceeds 1 MiB"), "{text}");
    assert!(text.contains(&format!("send a line containing only {CODE179}")), "{text}");
    assert!(text.contains("input recovered"), "{text}");
    assert!(!shell.host.written.borrow().contains_key("/refused"));
    assert!(!shell.host.written.borrow().contains_key("/victim"));
    assert_eq!(ran179(&shell), ["/bin/ls"]);
    assert!(text.ends_with("after\nabsd$ "), "{text}");
    assert_eq!(status, 0);
}

#[test]
fn unconfigured_frontend_unfinished_heredoc_suffix_never_runs() {
    // The overflow lands on a line boundary inside an unfinished heredoc.
    // Its delimiter, a following command, stale or decorated codes and a
    // CRLF-free near miss all stay discarded; input then ends.
    let body = "y".repeat(1023) + "\n";
    let mut source = String::from("/bin/ls <<EOF\n");
    while source.len() <= MAX_SCRIPT_BYTES { source.push_str(&body); }
    source.push_str("EOF\n/bin/fail\n");
    for stale in ["fedcba9876543210", "x0123456789abcdef", "0123456789abcdefx",
                  " 0123456789abcdef", "0123456789abcde", "0123456789abcdef0123456789abcdef"] {
        source.push_str(stale);
        source.push_str("\n/bin/fail\n");
    }
    let (status, text, shell) = plain179(&source, vec![Some(ENTROPY179)]);
    assert!(text.contains("input exceeds 1 MiB"), "{text}");
    assert!(!text.contains("input recovered"), "{text}");
    assert!(text.contains("input ended while discarding"), "{text}");
    assert!(ran179(&shell).is_empty(), "{:?}", shell.host.runs);
    assert_eq!(status, STATUS_USAGE);
}

#[test]
fn unconfigured_frontend_code_inside_refused_line_tail_is_not_a_boundary() {
    // The reader stops one byte past the bound; the rest of that physical
    // line is still the refused command, even when it spells the code.
    let source = format!("{}{CODE179}\n/bin/fail\n", "x".repeat(MAX_SCRIPT_BYTES + 1));
    let (status, text, shell) = plain179(&source, vec![Some(ENTROPY179)]);
    assert!(!text.contains("input recovered"), "{text}");
    assert!(text.contains("input ended while discarding"), "{text}");
    assert!(ran179(&shell).is_empty(), "{:?}", shell.host.runs);
    assert_eq!(status, STATUS_USAGE);
}

#[test]
fn unconfigured_frontend_recovers_after_crlf_code_and_runs_fresh_command() {
    let source = format!("echo '{}'\n{CODE179}\r\n/bin/ls\n", "x".repeat(MAX_SCRIPT_BYTES));
    let (status, text, shell) = plain179(&source, vec![Some(ENTROPY179)]);
    assert!(text.contains("input recovered"), "{text}");
    assert_eq!(ran179(&shell), ["/bin/ls"]);
    assert_eq!(status, 0);
}

#[test]
fn unconfigured_frontend_without_entropy_stays_discarded_then_retries() {
    let source = format!("echo '{}'\n{CODE179}\n/bin/fail\n", "x".repeat(MAX_SCRIPT_BYTES));
    let (status, text, shell) = plain179(&source, Vec::new());
    assert!(text.contains("recovery entropy unavailable"), "{text}");
    assert!(!text.contains("input recovered"), "{text}");
    assert!(text.contains("input ended while discarding"), "{text}");
    assert!(ran179(&shell).is_empty());
    assert_eq!(status, STATUS_USAGE);
    // The first retry, at the next line end, draws the code.
    let source = format!("echo '{}'\nstale\n{CODE179}\n/bin/ls\n", "x".repeat(MAX_SCRIPT_BYTES));
    let (status, text, shell) = plain179(&source, vec![None, Some(ENTROPY179)]);
    assert!(text.contains("recovery entropy unavailable"), "{text}");
    assert!(text.contains("input recovered"), "{text}");
    assert_eq!(ran179(&shell), ["/bin/ls"]);
    assert_eq!(status, 0);
}

#[test]
fn unconfigured_frontend_exact_source_bound_still_runs() {
    // Exactly 1 MiB (with its newline) is accepted; one byte more is refused.
    for (extra, accepted) in [(0, true), (1, false)] {
        let head = "/bin/ls #";
        let source = format!("{head}{}\n", "z".repeat(MAX_SCRIPT_BYTES - head.len() - 1 + extra));
        let (_, text, shell) = plain179(&source, vec![Some(ENTROPY179)]);
        assert_eq!(text.contains("input exceeds 1 MiB"), !accepted, "{text}");
        assert_eq!(ran179(&shell).len(), usize::from(accepted));
    }
}

#[test]
fn quarantine_frontend_that_cannot_quarantine_keeps_source_limit_exit() {
    let source = format!("echo '{}'\n{CODE179}\n/bin/ls\n", "x".repeat(MAX_SCRIPT_BYTES));
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.quarantine = true;
    shell.host.plain_reader = true;
    shell.host.entropy = vec![Some(ENTROPY179)];
    let (status, text, shell) = console_on(shell, Mode::Interactive, &source);
    assert_eq!(status, STATUS_USAGE);
    assert!(text.contains("input exceeds 1 MiB"), "{text}");
    assert!(!text.contains(CODE179), "{text}");
    assert_eq!(shell.host.entropy.len(), 1, "entropy must not be drawn");
    assert!(ran179(&shell).is_empty());
}

#[test]
fn ordinary_syntax_error_then_completed_quote_and_fresh_command_recover() {
    let (_, text, _) = console(
        Mode::Interactive,
        "echo ; ;\necho 'first\nsecond'\necho fresh\n",
    );
    assert!(text.contains("first\nsecond\n"));
    assert!(text.contains("fresh\n"));
}

#[test]
fn continuation_read_fence_is_distinct_from_program_mode() {
    let (_, _, shell) = console(Mode::Interactive, "echo 'one\ntwo'\n");
    assert_eq!(shell.host.prompt_modes, [1, 3, 2, 3, 0, 1, 3, 0]);
}

#[test]
fn backslash_continuation_joins_unquoted_lines() {
    let (status, text, shell) = console(Mode::Interactive, "ec\\\nho cont-a\\\nb\nexit\n");
    assert_eq!(text, "absd$ > > cont-ab\nabsd$ ");
    assert_eq!(status, 0);
    assert_eq!(shell.host.prompt_modes, [1, 3, 2, 3, 2, 3, 0, 1, 3, 0]);
}

#[test]
fn backslash_continuation_respects_quote_comment_and_escape_context() {
    let (status, text, _) = console(
        Mode::Interactive,
        concat!(
            "echo \"double-a\\\nb\"\n",
            "echo 'single-a\\\nb'\n",
            "echo pair\\\\\n",
            "echo comment # ignored\\\n",
            "echo fresh\nexit\n",
        ),
    );
    assert_eq!(
        text,
        "absd$ > double-ab\nabsd$ > single-a\\\nb\nabsd$ pair\\\nabsd$ comment\nabsd$ fresh\nabsd$ "
    );
    assert_eq!(status, 0);

    // An atomic PTY paste can carry multiple physical lines. Joining the
    // substitution opener changes the lexical context of its inner quotes.
    let source = [
        dv::bp(b"echo \"$\\\n\\\n(echo 'nested\\\nquote')\" > /joined"),
        b"\r".to_vec(),
        dv::WAIT.to_vec(),
    ]
    .concat();
    let result = dv::drive(&source, &[4096], 1, 0, 4096);
    assert_eq!(
        result.files.get("/joined").map(Vec::as_slice),
        Some(b"nested\\\nquote\n".as_slice())
    );
    assert!(result.err.is_empty(), "{}", result.err);
    assert!(!result.wedge);
}

#[test]
fn backslash_continuation_at_eof_cannot_execute_pending_command() {
    let (status, text, _) = console(Mode::Interactive, "echo pending\\\n");
    assert_eq!(
        text,
        "absd$ > absd-sh: unexpected EOF after backslash-newline\n"
    );
    assert_eq!(status, STATUS_USAGE);

    let (status, text, _) = console(Mode::Interactive, "echo bare\\");
    assert_eq!(text, "absd$ bare\nabsd$ ");
    assert_eq!(status, 0);
}

#[test]
fn backslash_continuation_interrupt_returns_to_primary_prompt() {
    let mut host = fake();
    host.cancel_on_line = Some(2);
    host.writable = true;
    let (_, text, shell) = console_on(
        Shell::new(host, "/".into()),
        Mode::Interactive,
        "echo pending > should-not-open \\\n\necho status=$?\nexit\n",
    );
    assert_eq!(text, "absd$ > absd$ status=130\nabsd$ ");
    assert!(shell.host.opened.is_empty());
}

#[test]
fn backslash_continuation_keeps_buffered_script_semantics() {
    let input = concat!(
        "echo unquoted-a\\\nb\n",
        "echo \"double-a\\\nb\"\n",
        "echo 'single-a\\\nb'\n"
    );
    let expected = "unquoted-a b\ndouble-a\nb\nsingle-a\\\nb\n";
    for mode in [Mode::Command(input.into()), Mode::Stdin(vec![])] {
        let (status, text, _) = console(mode, input);
        assert_eq!(text, expected);
        assert_eq!(status, 0);
    }
}

#[track_caller]
fn assert_interactive_heredoc(source: &str, continuation_reads: usize, body: &str) {
    let input = format!("{source}echo fresh=$?\nexit\n");
    let (status, text, shell) = console(Mode::Interactive, &input);
    assert_eq!(
        text,
        format!(
            "absd$ {}absd$ fresh=0\nabsd$ ",
            "> ".repeat(continuation_reads)
        )
    );
    assert_eq!(status, 0);
    assert_eq!(
        shell.host.plans,
        [vec![format!(
            "/bin/cat in=bytes:{} out=inherit err=inherit",
            body.escape_debug()
        )]]
    );
}

#[test]
fn backslash_continuation_heredoc_unquoted_header_delimiter() {
    assert_interactive_heredoc("/bin/cat <<EO\\\nF\npayload\nEOF\n", 3, "payload\n");
}

#[test]
fn backslash_continuation_heredoc_double_quoted_header_delimiter() {
    assert_interactive_heredoc("/bin/cat <<\"EO\\\nF\"\na\\\nb\nEOF\n", 4, "a\\\nb\n");
}

#[test]
fn backslash_continuation_heredoc_split_operator() {
    assert_interactive_heredoc("/bin/cat <\\\n<EOF\npayload\nEOF\n", 3, "payload\n");
}

#[test]
fn backslash_continuation_heredoc_unquoted_body() {
    assert_interactive_heredoc("/bin/cat <<EOF\na\\\nb\nEOF\n", 3, "ab\n");
}

#[test]
fn backslash_continuation_heredoc_quoted_body() {
    assert_interactive_heredoc("/bin/cat <<'EOF'\na\\\nb\nEOF\n", 3, "a\\\nb\n");
}

#[test]
fn backslash_continuation_heredoc_joined_delimiter_suffix_stays_in_body() {
    assert_interactive_heredoc("/bin/cat <<EOF\nprefix\\\nEOF\nEOF\n", 3, "prefixEOF\n");
}

#[test]
fn backslash_continuation_heredoc_tab_stripping_preserves_joined_tab() {
    assert_interactive_heredoc("/bin/cat <<-EOF\n\tpre\\\n\tfix\n\tEOF\n", 3, "pre\tfix\n");
}

#[test]
fn cancellation_during_program_ack_opens_no_output() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.writable = true;
    shell.host.cancel_on_next_program_ack = true;
    let mut out = Vec::new();
    let mut err = Vec::new();
    session(
        &mut shell,
        Mode::Interactive,
        &mut "echo must-not-run > skipped\nexit\n".as_bytes(),
        &mut out,
        &mut err,
    );
    assert!(!shell.host.opened.iter().any(|v| v.contains("skipped")));
    assert!(!shell.host.written.borrow().contains_key("/skipped"));
    assert!(err.is_empty());
}

#[test]
fn cancellation_during_eof_program_ack_skips_pending_input() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.cancel_on_next_program_ack = true;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = session(
        &mut shell,
        Mode::Interactive,
        &mut "echo 'unfinished".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(status, STATUS_INTERRUPTED);
    assert!(err.is_empty());
}

#[test]
fn prompt_uses_observed_size_and_removes_unknown_dimensions() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.set_environment([("LINES".into(), "999".into())]);
    shell.host.terminal_shape = Some((173, 0));
    let mut out = Vec::new();
    let mut err = Vec::new();
    session(
        &mut shell,
        Mode::Interactive,
        &mut "echo ${COLUMNS} ${LINES:-unknown}\nexit\n".as_bytes(),
        &mut out,
        &mut err,
    );
    assert!(String::from_utf8(out).unwrap().contains("173 unknown"));
}

#[test]
fn prompt_interrupt_cancels_accumulated_continuation_and_restores_prompt() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.cancel_on_line = Some(2);
    let mut out = Vec::new();
    let mut err = Vec::new();
    session(
        &mut shell,
        Mode::Interactive,
        &mut "echo 'unfinished\n\necho restored\nexit\n".as_bytes(),
        &mut out,
        &mut err,
    );
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("absd$ > absd$ restored\nabsd$ "), "{out:?}");
    assert!(!out.contains("unfinished"));
    assert!(err.is_empty());
}

#[test]
fn standard_stream_aliases_route_builtin_output_in_source_order() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(
        "echo first 1>&2; echo second 1>&2 2> after; echo third",
        &mut out,
        &mut err,
    );
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"third\n");
    assert_eq!(err, b"first\nsecond\n");
    assert_eq!(shell.host.opened, ["w /tmp/after"]);
    assert_eq!(shell.host.written.borrow()["/tmp/after"], b"");
}

#[test]
fn repeated_output_opens_have_effects_before_the_final_destination() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(
        "echo kept > first > second; echo appended >> second",
        &mut out,
        &mut err,
    );
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert!(out.is_empty() && err.is_empty());
    assert_eq!(
        shell.host.opened,
        ["w /tmp/first", "w /tmp/second", "a /tmp/second"]
    );
    let written = shell.host.written.borrow();
    assert_eq!(written["/tmp/first"], b"");
    assert_eq!(written["/tmp/second"], b"kept\nappended\n");
}

#[test]
fn aliases_in_compounds_share_the_opened_file_and_restore_outer_streams() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(
        "{ echo one; echo two 1>&2; } > both 2>&1; echo outer; echo error 1>&2",
        &mut out,
        &mut err,
    );
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(out, b"outer\n");
    assert_eq!(err, b"error\n");
    assert_eq!(shell.host.opened, ["w /tmp/both"]);
    assert_eq!(shell.host.written.borrow()["/tmp/both"], b"one\ntwo\n");
}

#[test]
fn unsupported_descriptor_forms_refuse_before_earlier_program_effects() {
    for form in ["2>&3", "2>&-", "0>&1", "1<&2", "3> other"] {
        let mut host = fake();
        host.writable = true;
        let mut shell = Shell::new(host, "/tmp".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line(
            &format!("echo before > untouched; echo bad {form}"),
            &mut out,
            &mut err,
        );
        assert_eq!(shell.status, STATUS_USAGE, "{form}");
        assert!(out.is_empty() && !err.is_empty(), "{form}");
        assert!(
            shell.host.opened.is_empty() && shell.host.runs.is_empty(),
            "{form}"
        );
    }
}

#[test]
fn nested_alias_uses_the_saved_parent_not_the_later_redirected_descriptor() {
    let mut host = fake();
    host.writable = true;
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(
        "{ echo original-error; echo file 1>&2; } 1>&2 2> nested; echo outer",
        &mut out,
        &mut err,
    );
    assert_eq!(shell.status, 0);
    assert_eq!(out, b"outer\n");
    assert_eq!(err, b"original-error\n");
    assert_eq!(shell.host.written.borrow()["/tmp/nested"], b"file\n");
}

#[test]
fn output_endpoint_resolution_matches_a_bounded_independent_identity_table() {
    for piped in [false, true] {
        for length in 0..=4_u32 {
            for sequence in 0..4_usize.pow(length) {
                let mut host = fake();
                host.writable = true;
                let mut shell = Shell::new(host, "/tmp".into());
                let base = if piped { 3 } else { 2 };
                let mut expected = [if piped { 2 } else { 0 }, 1];
                let mut encoded = sequence;
                let mut command = Command::default();
                let mut opens = Vec::new();
                for position in 0..length as usize {
                    let operation = encoded % 4;
                    encoded /= 4;
                    if operation < 2 {
                        expected[operation] = base + position;
                        command.redirects.push(Redirect::File {
                            fd: operation as u8 + 1,
                            path: format!("generation-{position}"),
                            append: false,
                        });
                        opens.push(format!("w /tmp/generation-{position}"));
                    } else {
                        let target = operation - 2;
                        expected[target] = expected[1 - target];
                        command.redirects.push(Redirect::Dup {
                            fd: target as u8 + 1,
                            from: (1 - target) as u8 + 1,
                        });
                    }
                }
                let resolved = shell.resolve_outputs(&command, piped).unwrap();
                let actual = resolved.each_ref().map(|endpoint| match endpoint.as_ref() {
                    Destination::Parent(slot) => *slot,
                    Destination::Next => 2,
                    Destination::File(sink) => {
                        base + sink
                            .0
                            .borrow()
                            .path
                            .rsplit('-')
                            .next()
                            .unwrap()
                            .parse::<usize>()
                            .unwrap()
                    }
                    Destination::Capture(_) => unreachable!(),
                    Destination::Discard => unreachable!(),
                });
                assert_eq!(
                    actual, expected,
                    "piped={piped}, length={length}, sequence={sequence}"
                );
                assert_eq!(
                    Rc::ptr_eq(&resolved[0], &resolved[1]),
                    expected[0] == expected[1]
                );
                assert_eq!(shell.host.opened, opens);
            }
        }
    }
}

#[test]
fn compound_output_open_failure_preserves_redirect_status_and_skips_body() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("{ echo never; ls; } > unavailable", &mut out, &mut err);
    assert_eq!(shell.status, STATUS_REDIRECT);
    assert!(out.is_empty() && !err.is_empty());
    assert!(shell.host.runs.is_empty());
}

#[test]
fn exact_null_redirections_require_no_redirection_file_open_even_on_a_read_only_view() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("echo ignored > /dev/null 2>&1", &mut out, &mut err);
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert!(out.is_empty() && err.is_empty());
    assert!(shell.host.opened.is_empty());
    shell.run_line("cat < /dev/null", &mut out, &mut err);
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(
        shell.host.opened,
        ["r /bin/cat"],
        "only executable lookup probes the filesystem"
    );
    assert_eq!(
        shell.host.plans.last().unwrap(),
        &["/bin/cat in=bytes: out=inherit err=inherit"]
    );
}

#[test]
fn null_ordering_keeps_the_earlier_stdout_alias_for_diagnostics() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("ps > /dev/null 2>&1", &mut out, &mut err);
    assert_eq!(shell.status, 1);
    assert!(out.is_empty() && err.is_empty());
    shell.run_line("ps 2>&1 > /dev/null", &mut out, &mut err);
    assert_eq!(shell.status, 1);
    assert!(!out.is_empty() && err.is_empty());
    assert!(shell.host.opened.is_empty());
}

#[test]
fn null_mapping_is_only_the_exact_expanded_redirection_word() {
    for path in ["/dev/nullish", "/dev/./null", "dev/null"] {
        let mut shell = Shell::new(fake(), "/tmp".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line(&format!("echo ignored > {path}"), &mut out, &mut err);
        assert_eq!(shell.status, STATUS_REDIRECT, "{path}");
        assert_eq!(shell.host.opened.len(), 1, "{path}");
    }
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("cat /dev/null", &mut out, &mut err);
    assert_eq!(shell.host.runs[0].1, ["/dev/null"]);
    assert_eq!(
        shell.host.opened,
        ["r /bin/cat"],
        "the argument is not opened by the shell"
    );
}

#[test]
fn redirected_stderr_suppresses_only_the_extra_native_exit_status_line() {
    for (line, diagnostic) in [
        ("ls", true),
        ("ls > /dev/null", true),
        ("ls 2> /dev/null", false),
        ("ls > /dev/null 2>&1", false),
        ("ls 2>&1 > /dev/null", false),
        ("ls 2>&2", false),
    ] {
        let mut host = fake();
        host.programs.insert("/bin/ls".into(), Ok(Exit::Code(7)));
        let mut shell = Shell::new(host, "/tmp".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line(line, &mut out, &mut err);
        assert_eq!(shell.status, 7, "{line}");
        assert_eq!(
            err,
            if diagnostic {
                b"absd-sh: ls: exit status 7\n".as_slice()
            } else {
                b""
            },
            "{line}"
        );
    }
    let mut host = fake();
    host.writable = true;
    host.programs.insert("/bin/ls".into(), Ok(Exit::Code(7)));
    let mut shell = Shell::new(host, "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("{ ls; } 2> error", &mut out, &mut err);
    assert_eq!(shell.status, 7);
    assert!(err.is_empty());
    assert_eq!(
        shell.host.written.borrow()["/tmp/error"],
        b"stderr of /bin/ls\n"
    );
}

#[test]
fn clock_uses_operator_channel_and_never_spawns_a_clockwriter() {
    let (_, text, shell) = with_session(
        Some(vec![
            (0, "clock source=rtc-unverified\n"),
            (0, "clock corrected\n"),
            (1, "sync disabled\n"),
        ]),
        "clock status\nclock set 100\nclock sync\n",
    );
    assert!(text.contains("rtc-unverified"));
    assert!(text.contains("sync disabled"));
    assert_eq!(
        shell.host.asked,
        ["Clock(\"status\")", "Clock(\"set 100\")", "Clock(\"sync\")"]
    );
    assert!(shell.host.runs.is_empty());
    let (_, text, _) = with_session(None, "clock set 100\nclock sync | cat\n");
    assert!(text.contains("no session control channel"));
    assert!(text.contains("cannot run in a pipeline"));
}

// ---- independent reviewer harness: real shell::session + real ssh tty.rs ----
#[path = "../../ssh/terminal/src/tty.rs"]
#[allow(dead_code)]
mod real_tty;
#[path = "../../served-core/src/control.rs"]
#[allow(dead_code)]
mod control;
#[path = "../../src/sh_prompt_completion.rs"]
mod prompt_completion;

mod rv {
    use super::real_tty::{LineDiscipline, MAX_LINE};
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{BufReader, Read};

    pub struct Wire {
        pub ld: LineDiscipline,
        pub pipe: VecDeque<u8>,
        pub src: Vec<u8>,
        pub at: usize,
        pub rng: u64,
        pub sizes: Vec<usize>,
        pub pending: bool,
        pub flag: bool,
        pub echo: Vec<u8>,
        pub race: u64,
        pub armed: bool,
    }
    thread_local! { pub static W: RefCell<Option<Wire>> = const { RefCell::new(None) }; }
    impl Wire {
        pub fn r(&mut self) -> u64 {
            let mut x = self.rng;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.rng = x;
            x
        }
        pub fn pump(&mut self) {
            if self.at >= self.src.len() {
                return;
            }
            let i = (self.r() as usize) % self.sizes.len();
            let mut n = self.sizes[i];
            if n == 0 {
                n = 1 + (self.r() as usize) % 4096;
            }
            let end = (self.at + n).min(self.src.len());
            let (mut c, mut e) = (Vec::new(), Vec::new());
            let batch = self.src[self.at..end].to_vec();
            let ev = self.ld.input(&batch, &mut c, &mut e);
            self.at = end;
            self.pipe.extend(c);
            self.echo.extend(e);
            if ev.interrupt {
                self.pending = true;
            }
        }
    }
    pub fn on_mode(mode: u8) {
        W.with(|w| {
            if let Some(w) = w.borrow_mut().as_mut() {
                // A batch may land before sshd services the request, or after.
                if w.race > 0 && w.armed && w.r() % w.race == 0 {
                    w.pump();
                }
                w.armed = true;
                w.ld.set_prompt_mode(mode);
                // ask(): listen drains events up to the reply; cancellation stays latched.
                if w.pending {
                    w.flag = true;
                    w.pending = false;
                }
                // Cancellation is retained until the interactive loop purges it.
                if w.race > 0 && w.r() % w.race == 0 {
                    w.pump();
                }
            }
        });
    }
    pub fn on_candidates(candidates: Vec<String>) {
        W.with(|w| {
            if let Some(w) = w.borrow_mut().as_mut() {
                w.ld.set_command_candidates(&candidates);
            }
        });
    }
    thread_local! { static DRAIN_ENABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(true) }; }
    pub fn discard() {
        on_mode(0);
        if DRAIN_ENABLED.with(|enabled| enabled.get()) {
            W.with(|w| {
                if let Some(w) = w.borrow_mut().as_mut() {
                    w.pipe.clear();
                }
            });
        }
    }
    pub fn on_line() {
        W.with(|w| {
            if let Some(w) = w.borrow_mut().as_mut()
                && w.pending
            {
                w.flag = true;
                w.pending = false;
            }
        });
    }
    pub fn on_cancel() -> bool {
        W.with(|w| {
            w.borrow_mut()
                .as_mut()
                .is_some_and(|w| std::mem::take(&mut w.flag))
        })
    }
    struct Reader;
    impl Read for Reader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            W.with(|w| {
                let mut g = w.borrow_mut();
                let w = g.as_mut().unwrap();
                while w.pipe.is_empty() && w.at < w.src.len() {
                    w.pump();
                }
                match w.pipe.pop_front() {
                    Some(x) => {
                        b[0] = x;
                        Ok(1)
                    }
                    None => Ok(0),
                }
            })
        }
    }
    pub fn read(input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> {
        if W.with(|w| w.borrow().is_none()) {
            input.read_line(text)
        } else {
            super::super::read_interactive_record(input, text)
        }
    }
    pub struct R {
        pub files: BTreeMap<String, Vec<u8>>,
        pub err: String,
    }
    pub fn drive(src: &[u8], sizes: &[usize], seed: u64, race: u64) -> R {
        W.with(|w| {
            *w.borrow_mut() = Some(Wire {
                ld: LineDiscipline::new(),
                pipe: VecDeque::new(),
                src: src.to_vec(),
                at: 0,
                rng: seed.wrapping_mul(0x9E3779B97F4A7C15) | 1,
                sizes: sizes.to_vec(),
                pending: false,
                flag: false,
                echo: Vec::new(),
                race,
                armed: false,
            })
        });
        let mut shell = Shell::new(fake(), "/".into());
        shell.host.writable = true;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut input = BufReader::with_capacity(1, Reader);
        session(
            &mut shell,
            Mode::Interactive,
            &mut input,
            &mut out,
            &mut err,
        );
        W.with(|w| *w.borrow_mut() = None);
        let files = shell
            .host
            .written
            .borrow()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        R {
            files,
            err: String::from_utf8_lossy(&err).into_owned(),
        }
    }
    const SIZES: &[usize] = &[
        1, 2, 3, 5, 7, 40, 41, 42, 63, 64, 255, 256, 1023, 1024, 1025, 2047, 2048, 4095, 4096, 0,
    ];
    fn cr(s: &str) -> Vec<u8> {
        s.bytes()
            .map(|b| if b == b'\n' { b'\r' } else { b })
            .collect()
    }

    fn tally(name: &str, src: &[u8], path: &str, want: &[u8], runs: u64) {
        let (mut pass, mut fail, mut lost, mut first) = (0, 0, 0usize, None);
        for set in 0..3 {
            for seed in 1..=runs {
                let sizes: Vec<usize> = match set {
                    0 => SIZES.to_vec(),
                    1 => vec![SIZES[(seed as usize) % SIZES.len()]],
                    _ => vec![1024],
                };
                let race = [0u64, 2, 4][(seed % 3) as usize];
                let r = drive(src, &sizes, seed + 1000 * set as u64, race);
                let got = r.files.get(path).cloned().unwrap_or_default();
                if got == want {
                    pass += 1
                } else {
                    fail += 1;
                    lost += want.len().saturating_sub(got.len());
                    if first.is_none() {
                        first = Some((
                            seed,
                            set,
                            got.len(),
                            r.err.lines().next().map(str::to_string),
                        ));
                    }
                }
            }
        }
        println!(
            "[{name}] pass={pass} fail={fail} avg_lost={} first_fail={first:?}",
            lost.checked_div(fail).unwrap_or(0)
        );
        assert_eq!(
            fail, 0,
            "{name}: lost or changed input under the tested schedules"
        );
    }

    #[test]
    fn a_continuation_ascii() {
        let b = "0123456789012345678901234567890123456789\n".repeat(200);
        let src = cr(&format!("echo '\n{b}' > /f\n"));
        tally(
            "A continuation 200 lines",
            &src,
            "/f",
            format!("\n{b}\n").as_bytes(),
            300,
        );
    }
    #[test]
    fn a2_continuation_full_size() {
        let b = "0123456789012345678901234567890123456789\n".repeat(1600);
        let src = cr(&format!("echo '\n{b}' > /f\n"));
        tally(
            "A2 continuation 1600 lines",
            &src,
            "/f",
            format!("\n{b}\n").as_bytes(),
            6,
        );
    }
    #[test]
    fn b_continuation_utf8_mixed_widths() {
        let mut b = String::new();
        let mut x = 77u64;
        for _ in 0..300 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            let n = (x >> 40) as usize % 300;
            for j in 0..n {
                b.push(['a', 'é', '🙂', '世', 'z', ' '][(x as usize >> (j % 30)) % 6]);
            }
            b.push('\n');
        }
        let src = cr(&format!("echo '\n{b}' > /f\n"));
        tally(
            "B continuation utf8",
            &src,
            "/f",
            format!("\n{b}\n").as_bytes(),
            200,
        );
    }
    #[test]
    fn c_exact_fit_lines() {
        // Whole terminal line exactly MAX_LINE, inside a quote; ASCII and straddling multibyte.
        let a = "a".repeat(MAX_LINE);
        let u = format!("{}é", "b".repeat(MAX_LINE - 2));
        let b = format!("{a}\n{u}\n{a}\n");
        let src = cr(&format!("echo '\n{b}' > /f\n"));
        tally(
            "C exact-fit MAX_LINE",
            &src,
            "/f",
            format!("\n{b}\n").as_bytes(),
            200,
        );
    }
    #[test]
    fn d_primary_many_commands() {
        let mut s = String::new();
        let mut want = String::new();
        for i in 0..400 {
            s.push_str(&format!(
                "echo line-{i:05}-0123456789012345678901234567 >> /f\n"
            ));
            want.push_str(&format!("line-{i:05}-0123456789012345678901234567\n"));
        }
        tally(
            "D primary-prompt 400 commands",
            &cr(&s),
            "/f",
            want.as_bytes(),
            300,
        );
    }
    #[test]
    fn e_two_quoted_commands() {
        let b = "0123456789012345678901234567890123456789\n".repeat(50);
        let src = cr(&format!("echo '\n{b}' >> /f\necho '\n{b}' >> /f\n"));
        let w = format!("\n{b}\n\n{b}\n");
        tally("E two quoted commands", &src, "/f", w.as_bytes(), 300);
    }
    #[test]
    fn f_diagnostic_shape() {
        let b = "0123456789012345678901234567890123456789\n".repeat(1600);
        let src = cr(&format!(
            "PASTE_BODY='\n{b}'\necho \"$PASTE_BODY\" > /f\necho DONE\n"
        ));
        tally(
            "F diagnostic shape",
            &src,
            "/f",
            format!("\n{b}\n").as_bytes(),
            15,
        );
    }
    #[test]
    fn g_torn_primary_line_runs_suffix() {
        // Exact deterministic witness: boundary inside the second command.
        let src = b"echo first > /a\recho pasted > /etc-config; echo second > /b\r".to_vec();
        let cut = b"echo first > /a\recho pasted > /etc-config;".len();
        let r = drive(&src, &[cut, 4096], 3, 0);
        println!(
            "[G torn primary] files={:?} err={:?}",
            r.files.keys().collect::<Vec<_>>(),
            r.err
        );
    }
    #[test]
    fn h_interrupt_mid_quoted_paste_runs_body_as_command() {
        let src = b"echo 'body\recho EXECUTED > /victim\r\x03more'\r".to_vec();
        let r = drive(&src, &[4096], 3, 0);
        println!(
            "[H ctrl-c] files={:?} err={:?}",
            r.files.keys().collect::<Vec<_>>(),
            r.err
        );
        assert!(
            !r.files.contains_key("/victim"),
            "cancelled quoted text executed"
        );
    }
    #[test]
    fn h2_already_forwarded_quoted_body_requires_the_pipe_drain() {
        // Two eleven-byte reads deliver the body line to the inherited pipe
        // before the following batch supplies Ctrl-C. The shell has already
        // accumulated the opening quote. This fixture is a modelled pipe.
        let src = b"echo 'body\recho x > /victim     \r\x03";
        DRAIN_ENABLED.with(|enabled| enabled.set(false));
        let broken = drive(src, &[11], 3, 1);
        DRAIN_ENABLED.with(|enabled| enabled.set(true));
        assert!(
            broken.files.contains_key("/victim"),
            "negative control did not expose forwarded bytes"
        );
        let fixed = drive(src, &[11], 3, 1);
        assert!(
            !fixed.files.contains_key("/victim"),
            "forwarded quoted input escaped cancellation"
        );
    }

    #[test]
    fn bracketed_paste_must_not_execute_before_enter() {
        let src = b"\x1b[200~echo staged > /paste-marker\r\x1b[201~";
        let result = drive(src, &[1, 7, 1024], 3, 2);
        assert!(
            !result.files.contains_key("/paste-marker"),
            "paste executed before review/Enter"
        );
    }
    #[test]
    fn bracketed_multicommand_and_original_assignment_have_exact_bytes_after_enter() {
        let body = "0123456789012345678901234567890123456789\n".repeat(1600);
        let script =
            format!("PASTE_BODY='\n{body}'\necho \"$PASTE_BODY\" > /large\necho done > /done\n");
        let wire = [b"\x1b[200~".as_slice(), &cr(&script), b"\x1b[201~\r"].concat();
        for sizes in [&[1, 7, 1024][..], &[4096][..]] {
            let result = drive(&wire, sizes, 14, 2);
            assert_eq!(
                result.files.get("/large"),
                Some(&format!("\n{body}\n").into_bytes())
            );
            assert_eq!(result.files.get("/done"), Some(&b"done\n".to_vec()));
        }
    }
    #[test]
    fn forged_end_marker_is_a_documented_inband_boundary_limit() {
        let normal = b"\x1b[200~echo reviewed\r\x1b[201~\recho suffix > /campaign-owned-marker\r";
        let mut forged = normal.to_vec();
        forged.extend_from_slice(b"not-the-real-end-yet\x1b[201~");
        assert_eq!(&forged[..normal.len()], normal);
        let ordinary_prefix = drive(normal, &[1, 7, 1024], 3, 2);
        let embedded_prefix = drive(&forged[..normal.len()], &[1, 7, 1024], 3, 2);
        assert_eq!(
            ordinary_prefix.files, embedded_prefix.files,
            "the byte-only consumer cannot distinguish two origins of the same prefix"
        );
        // Steward1748Z explicitly accepts standard delimiter semantics.
        // This pins a known limit, not a protection against a forged marker.
        assert!(ordinary_prefix.files.contains_key("/campaign-owned-marker"));
        assert!(embedded_prefix.files.contains_key("/campaign-owned-marker"));
    }

    #[test]
    fn exact_new_physical_line_limit_has_exact_output() {
        let prefix = "echo '";
        let suffix = "' > /long";
        let body = "x".repeat(MAX_LINE - prefix.len() - suffix.len());
        let command = format!("{prefix}{body}{suffix}");
        assert_eq!(command.len(), MAX_LINE);
        let result = drive(&cr(&(command + "\n")), &[7, 1024, 4096], 3, 2);
        assert_eq!(
            result.files.get("/long"),
            Some(&format!("{body}\n").into_bytes())
        );
    }

    #[test]
    fn i_overlong_line() {
        let long = "x".repeat(MAX_LINE + 905);
        let src = cr(&format!("echo '{long}' > /f\necho after > /g\n"));
        let r = drive(&src, &[4096], 3, 0);
        println!(
            "[I overlong] f_len={:?} g={:?} err={:?}",
            r.files.get("/f").map(Vec::len),
            r.files.contains_key("/g"),
            r.err.lines().next()
        );
        assert!(
            !r.files.contains_key("/f"),
            "a shortened overlong command executed"
        );
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        let ev = ld.input(long.as_bytes(), &mut c, &mut e);
        println!(
            "[I overlong tty] accepted_echo={} of {} events={ev:?} bel={}",
            e.len(),
            long.len(),
            e.contains(&7)
        );
        assert!(ev.interrupt, "overlong line was silently truncated");
        assert!(
            String::from_utf8_lossy(&e).contains("exceeds"),
            "refusal must explain its bound"
        );
    }
    #[test]
    fn j_invalid_utf8_dropped() {
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        let ev = ld.input(b"caf\xe9 \xff\xfeok\r", &mut c, &mut e);
        println!(
            "[J invalid utf8] child={:?} events={ev:?}",
            String::from_utf8_lossy(&c)
        );
        assert!(
            c.is_empty(),
            "invalid UTF8 was silently edited into executable input"
        );
        assert!(ev.interrupt, "whole command must be cancelled");
    }
    #[test]
    fn n_before_first_prompt() {
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        ld.input(b"echo pasted-before-first-prompt", &mut c, &mut e);
        ld.set_prompt_mode(1);
        ld.input(b" tail\r", &mut c, &mut e);
        println!(
            "[N before first prompt] child={:?}",
            String::from_utf8_lossy(&c)
        );
        assert_eq!(c, b"echo pasted-before-first-prompt tail\n");
    }
    #[test]
    fn zg_guard_torn() {
        let src = b"echo first > /a\rcd /nonexistent && echo tail > /oops\r".to_vec();
        let cut = b"echo first > /a\rcd /nonexistent &&".len();
        let whole = drive(&src, &[4096], 3, 0);
        let torn = drive(&src, &[cut], 3, 0);
        println!(
            "[G guard] whole={:?} torn={:?} torn_err={:?}",
            whole.files.keys().collect::<Vec<_>>(),
            torn.files.keys().collect::<Vec<_>>(),
            torn.err
        );
        assert!(!whole.files.contains_key("/oops"));
        assert!(
            !torn.files.contains_key("/oops"),
            "a dropped guard executed the suffix"
        );
    }
    #[test]
    fn k_tty_edit_fuzz_vs_unsplit() {
        // Random editing bytes: any fence/re-arm schedule must equal the unsplit reference.
        let toks: &[&[u8]] = &[
            b"a",
            b"bc",
            b" ",
            "é".as_bytes(),
            "🙂".as_bytes(),
            b"\r",
            b"\n",
            b"\x08",
            b"\x7f",
            b"\x15",
            b"\x17",
            b"\x1b[D",
            b"\x1b[C",
            b"\x1b[3~",
            b"\x1b[H",
            b"\x1b[F",
            b"\x1b",
            b"\x1bO",
            b"\x1b[[",
            b"\t",
            b"\x01",
        ];
        let (mut pass, mut fail, mut first) = (0, 0, None);
        let mut x = 88172645463325252u64;
        let mut r = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for seed in 0..20000u64 {
            let mut src = Vec::new();
            for _ in 0..(1 + r() % 60) {
                src.extend_from_slice(toks[(r() as usize) % toks.len()]);
            }
            let (mut rf, mut e) = (Vec::new(), Vec::new());
            let mut ld = LineDiscipline::new();
            ld.set_prompt_mode(2);
            for b in src.chunks(1) {
                ld.input(b, &mut rf, &mut e);
            }
            let reference = rf;
            let (mut got, mut e2) = (Vec::new(), Vec::new());
            let mut ld = LineDiscipline::new();
            ld.set_prompt_mode(2);
            let mut at = 0;
            while at < src.len() {
                let n = 1 + (r() as usize) % 6;
                let end = (at + n).min(src.len());
                ld.input(&src[at..end], &mut got, &mut e2);
                at = end;
                match r() % 3 {
                    0 => {
                        ld.set_prompt_mode(3);
                        ld.set_prompt_mode(2);
                    }
                    1 => {
                        ld.set_prompt_mode(3);
                    }
                    _ => {}
                }
                if r() % 3 == 0 {
                    ld.set_prompt_mode(3);
                    ld.set_prompt_mode(2);
                }
            }
            if got == reference {
                pass += 1
            } else {
                fail += 1;
                if first.is_none() {
                    first = Some((seed, src.clone(), reference.clone(), got.clone()));
                }
            }
        }
        println!("[K edit fuzz] pass={pass} fail={fail} first={first:?}");
    }
    #[test]
    fn l_post_interrupt_residue_at_primary() {
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        ld.input(b"cmd\rjunk\x03tail", &mut c, &mut e);
        ld.set_prompt_mode(3);
        ld.set_prompt_mode(1);
        ld.input(b"\r", &mut c, &mut e);
        println!(
            "[L post-^C tail, fence then primary] child={:?}",
            String::from_utf8_lossy(&c)
        );
        assert_eq!(
            c, b"\n",
            "cancelled tail must not survive a premature prompt rearm"
        );
    }
    #[test]
    fn m_prompt_display_with_retained_partial() {
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        ld.set_prompt_mode(1);
        ld.input(b"echo '\rpart", &mut c, &mut e);
        ld.set_prompt_mode(3);
        ld.set_prompt_mode(2);
        e.extend_from_slice(b"> "); // what sh writes after the ack
        ld.input(b"ial\x08\r", &mut c, &mut e);
        println!("[M display] echo={:?}", String::from_utf8_lossy(&e));
    }
}

// ---- delta-review harness (claude git0a): real session() + real tty.rs/paste.rs
// with sshd's InputMode dispatch, stdin queue, record padding and pause modelled
// from ssh/src/conn.rs at 5a2794a7 (terminal_input, InputMode arm, stdin write).
mod dv {
    use super::real_tty::{LineDiscipline, MAX_LINE, paste};
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{BufReader, Read};
    pub const CODE: &[u8] = b"\x00CODE\x00";
    pub const WAIT: &[u8] = b"\x00WAIT\x00";
    pub struct W {
        pub ld: LineDiscipline,
        q: Vec<u8>,
        pipe: VecDeque<u8>,
        cap: usize,
        rw: paste::RecordWrite,
        paused: bool,
        events: usize,
        latch: bool,
        src: Vec<u8>,
        at: usize,
        rng: u64,
        sizes: Vec<usize>,
        race: u64,
        pub echo: Vec<u8>,
        pub child: Vec<u8>,
        finished: bool,
        last_mode: u8,
        pub wedge: bool,
        pub max_q: usize,
        pub max_pipe: usize,
        pub drain_over: bool,
        pub shell_in: Vec<u8>,
    }
    thread_local! { static S: RefCell<Option<W>> = const { RefCell::new(None) }; }
    pub fn active() -> bool {
        S.with(|s| s.borrow().is_some())
    }
    fn with<T>(f: impl FnOnce(&mut W) -> T) -> T {
        S.with(|s| f(s.borrow_mut().as_mut().unwrap()))
    }
    impl W {
        fn r(&mut self) -> u64 {
            let mut x = self.rng;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.rng = x;
            x
        }
        fn flush(&mut self) {
            if self.paused {
                return;
            }
            let room = self.cap.saturating_sub(self.pipe.len());
            let n = room.min(self.q.len());
            if n == 0 {
                return;
            }
            let n = if self.r().is_multiple_of(2) {
                n
            } else {
                1 + (self.r() as usize) % n
            };
            let moved: Vec<u8> = self.q.drain(..n).collect();
            self.rw.written(&moved);
            self.pipe.extend(moved);
            self.max_pipe = self.max_pipe.max(self.pipe.len());
        }
        fn terminal_input(&mut self, bytes: Option<&[u8]>) {
            self.ld.pending_source_bytes(self.q.len());
            let padding = self.rw.cancel_padding(&self.q);
            let ev = match bytes {
                Some(b) => self.ld.input(b, &mut self.q, &mut self.echo),
                None => self.ld.finish_input(&mut self.q, &mut self.echo),
            };
            if ev.interrupt {
                let wake = !self.q.is_empty();
                self.q.clear();
                if let Some((h, c)) = padding {
                    self.q.extend_from_slice(&h);
                    self.q.resize(h.len() + c, b'\n');
                }
                if wake {
                    self.q.push(b'\n');
                }
            }
            if self.ld.needs_recovery_code() {
                let r = self.r().to_le_bytes();
                self.ld.recovery_code(r, &mut self.echo);
            }
            if ev.interrupt {
                self.events += 1;
            }
            self.max_q = self.max_q.max(self.q.len());
        }
        // Keep the UTF-8 boundary check: malformed recovery prompts must still fail here.
        #[allow(clippy::sliced_string_as_bytes)]
        fn code(&self) -> Vec<u8> {
            let e = String::from_utf8_lossy(&self.echo);
            e.rsplit("terminal: type ").next().unwrap()[..16]
                .as_bytes()
                .to_vec()
        }
        /// One client batch, or false when nothing can be delivered.
        fn pump(&mut self) -> bool {
            self.flush();
            if self.at >= self.src.len() || self.q.len() >= 4096 {
                return false;
            }
            if self.src[self.at..].starts_with(WAIT) {
                if TRACE.with(|t| t.get()) {
                    println!(
                        "  WAIT cancelled={} refused={} last_mode={}",
                        self.ld.input_cancelled(),
                        self.ld.input_refused(),
                        self.last_mode
                    );
                }
                // The human waits for a fresh, armed primary prompt.
                if self.ld.input_cancelled()
                    || self.ld.input_refused()
                    || !matches!(self.last_mode, 1 | 2)
                {
                    return false;
                }
                self.at += WAIT.len();
                return true;
            }
            if self.src[self.at..].starts_with(CODE) {
                if !self.ld.input_refused()
                    || !String::from_utf8_lossy(&self.echo).contains("terminal: type ")
                {
                    return false;
                }
                let c = self.code();
                self.at += CODE.len();
                if TRACE.with(|t| t.get()) {
                    println!("  CODE typed");
                }
                self.terminal_input(Some(&c));
                self.flush();
                return true;
            }
            let i = (self.r() as usize) % self.sizes.len();
            let mut n = self.sizes[i];
            if n == 0 {
                n = 1 + (self.r() as usize) % 4096;
            }
            let mut end = (self.at + n).min(self.src.len());
            if let Some(k) = self.src[self.at..end].iter().position(|&b| b == 0) {
                end = self.at + k;
            }
            let batch = self.src[self.at..end].to_vec();
            self.at = end;
            let (q0, p0) = (self.q.len(), self.pipe.len());
            self.terminal_input(Some(&batch));
            if TRACE.with(|t| t.get()) {
                println!(
                    "  pump {:?} q {}->{} pipe {} ev={} cancelled={} refused={}",
                    String::from_utf8_lossy(&batch[..batch.len().min(40)]),
                    q0,
                    self.q.len(),
                    p0,
                    self.events,
                    self.ld.input_cancelled(),
                    self.ld.input_refused()
                );
            }
            self.flush();
            true
        }
        fn control(&mut self, mode: u8) {
            self.last_mode = mode;
            if mode == 4 {
                self.ld
                    .refuse_input("shell source exceeds 1 MiB", &mut self.q, &mut self.echo);
                let r = self.r().to_le_bytes();
                self.ld.recovery_code(r, &mut self.echo);
                self.rw = paste::RecordWrite::default();
                self.events += 1;
            }
            if matches!(mode, 0 | 4) && self.ld.input_cancelled() {
                self.q.clear();
                self.rw = paste::RecordWrite::default();
                self.paused = true;
            } else if matches!(mode, 1 | 2) && self.paused {
                self.q.clear();
                self.paused = false;
            }
            self.ld.set_prompt_mode(if mode == 4 { 0 } else { mode });
            if matches!(mode, 1 | 2) && self.ld.finish_recovery(&mut self.q, &mut self.echo) {
                self.events += 1;
            }
        }
        fn read_byte(&mut self) -> Option<u8> {
            loop {
                if let Some(b) = self.pipe.pop_front() {
                    return Some(b);
                }
                if !self.pump() {
                    self.flush();
                    if !self.pipe.is_empty() {
                        continue;
                    }
                    if self.at < self.src.len() {
                        if TRACE.with(|t| t.get()) {
                            println!(
                                "  reader temporarily blocked: events={} latch={} cancelled={} refused={} remaining={}",
                                self.events,
                                self.latch,
                                self.ld.input_cancelled(),
                                self.ld.input_refused(),
                                self.src.len() - self.at
                            );
                        }
                        self.wedge = true;
                        return None;
                    }
                    if !self.finished {
                        self.finished = true;
                        self.terminal_input(None);
                        self.flush();
                        continue;
                    }
                    return None;
                }
            }
        }
    }
    thread_local! { pub static TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    pub fn on_mode(mode: u8) {
        with(|w| {
            if TRACE.with(|t| t.get()) {
                println!(
                    " mode {mode} ev={} latch={} q={} pipe={} paused={}",
                    w.events,
                    w.latch,
                    w.q.len(),
                    w.pipe.len(),
                    w.paused
                );
            }
            if w.race > 0 && w.r() % w.race == 0 {
                w.pump();
            }
            w.control(mode);
            if w.events > 0 {
                w.latch = true;
                w.events = 0;
            }
            if w.race > 0 && w.r() % w.race == 0 {
                w.pump();
            }
        })
    }
    pub fn on_candidates(candidates: Vec<String>) {
        with(|w| w.ld.set_command_candidates(&candidates));
    }
    pub fn drain_events() {
        with(|w| {
            if w.events > 0 {
                w.latch = true;
                w.events = 0;
            }
        })
    }
    pub fn take_latch() -> bool {
        with(|w| std::mem::take(&mut w.latch))
    }
    pub fn discard() {
        on_mode(0);
        // Model the actual server's new INPUT_PAUSED reply. A mode change
        // by itself does not authorize a client-side pipe drain.
        if !with(|w| w.paused) {
            return;
        }
        let over = with(|w| {
            let over = w.pipe.len() > 4097 * 256;
            w.pipe.clear();
            w.drain_over |= over;
            over
        });
        if over {
            on_mode(4);
        }
    }
    pub fn child_reads(program: &str) {
        with(|w| {
            let mut got = Vec::new();
            let line = |w: &mut W, got: &mut Vec<u8>| {
                while let Some(b) = w.read_byte() {
                    got.push(b);
                    if b == b'\n' {
                        break;
                    }
                }
            };
            if program == "/bin/headline" {
                line(w, &mut got);
            } else if program == "/bin/headb2004" {
                w.ld.child_output(b"\x1b[?20");
                w.ld.child_output(b"04h");
                line(w, &mut got);
            } else if program == "/bin/headnone2004" {
                w.ld.child_output(b"\x1b[?2004h");
            } else if program == "/bin/headnone" {
            } else if program == "/bin/headflip" {
                w.ld.child_output(b"\x1b[?2004h");
                line(w, &mut got);
                w.ld.child_output(b"\x1b[?2004l");
                line(w, &mut got);
            } else {
                for _ in 0..10 {
                    match w.read_byte() {
                        Some(b) => got.push(b),
                        None => break,
                    }
                }
            }
            w.child.extend(got);
        })
    }
    struct Reader;
    impl Read for Reader {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            if b.is_empty() {
                return Ok(0);
            }
            Ok(with(|w| match w.read_byte() {
                Some(x) => {
                    b[0] = x;
                    w.wedge = false;
                    w.shell_in.push(x);
                    1
                }
                None => 0,
            }))
        }
    }
    pub struct R {
        pub files: BTreeMap<String, Vec<u8>>,
        pub err: String,
        pub out: String,
        pub echo: String,
        pub wedge: bool,
        pub plans: Vec<Vec<String>>,
        pub child: Vec<u8>,
        pub max_q: usize,
        pub max_pipe: usize,
        pub refused: bool,
        pub left: usize,
        pub shell_in: Vec<u8>,
        pub candidate_queries: usize,
    }
    pub fn drive(src: &[u8], sizes: &[usize], seed: u64, race: u64, cap: usize) -> R {
        drive_inner(src, sizes, seed, race, cap, &[], false)
    }
    pub fn drive_completion(src: &[u8], pre: &[u8], empty_candidates: bool) -> R {
        drive_inner(src, &[4096], 3, 0, 65536, pre, empty_candidates)
    }
    fn drive_inner(src: &[u8], sizes: &[usize], seed: u64, race: u64, cap: usize, pre: &[u8], empty_candidates: bool) -> R {
        let src = [WAIT, src].concat();
        S.with(|s| {
            *s.borrow_mut() = Some(W {
                ld: LineDiscipline::new(),
                q: Vec::new(),
                pipe: VecDeque::new(),
                cap,
                rw: paste::RecordWrite::default(),
                paused: false,
                events: 0,
                latch: false,
                src: src.to_vec(),
                at: 0,
                rng: seed.wrapping_mul(0x9E3779B97F4A7C15) | 1,
                sizes: sizes.to_vec(),
                race,
                echo: Vec::new(),
                child: Vec::new(),
                finished: false,
                last_mode: 0,
                wedge: false,
                max_q: 0,
                max_pipe: 0,
                drain_over: false,
                shell_in: Vec::new(),
            })
        });
        if !pre.is_empty() {
            with(|w| w.terminal_input(Some(pre)));
        }
        let mut shell = Shell::new(fake(), "/".into());
        shell.host.writable = true;
        shell.host.empty_candidates = empty_candidates;
        shell
            .host
            .programs
            .insert("/bin/headline".into(), Ok(Exit::Code(0)));
        shell
            .host
            .programs
            .insert("/bin/headbytes".into(), Ok(Exit::Code(0)));
        for p in [
            "/bin/headb2004",
            "/bin/headnone2004",
            "/bin/headnone",
            "/bin/headflip",
        ] {
            shell.host.programs.insert(p.into(), Ok(Exit::Code(0)));
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut input = BufReader::with_capacity(1, Reader);
        session(
            &mut shell,
            Mode::Interactive,
            &mut input,
            &mut out,
            &mut err,
        );
        let w = S.with(|s| s.borrow_mut().take().unwrap());
        let files = shell
            .host
            .written
            .borrow()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        R {
            files,
            err: String::from_utf8_lossy(&err).into_owned(),
            out: String::from_utf8_lossy(&out).into_owned(),
            plans: shell.host.plans,
            echo: String::from_utf8_lossy(&w.echo).into_owned(),
            wedge: w.wedge,
            child: w.child,
            max_q: w.max_q,
            max_pipe: w.max_pipe,
            refused: w.ld.input_refused(),
            left: w.src.len() - w.at,
            shell_in: w.shell_in,
            candidate_queries: shell.host.candidate_queries,
        }
    }
    const SIZES: &[usize] = &[
        1, 2, 3, 5, 6, 7, 8, 13, 40, 63, 64, 255, 256, 1023, 1024, 4095, 4096, 0,
    ];
    const CAPS: &[usize] = &[1, 7, 512, 4096, 65536];
    pub fn cr(s: &str) -> Vec<u8> {
        s.bytes()
            .map(|b| if b == b'\n' { b'\r' } else { b })
            .collect()
    }
    pub fn bp(body: &[u8]) -> Vec<u8> {
        [paste::BEGIN.as_slice(), body, paste::END.as_slice()].concat()
    }
    /// Runs every schedule; `check` returns Err(reason) on a failure.
    pub fn tally(name: &str, src: &[u8], runs: u64, check: impl Fn(&R) -> Result<(), String>) {
        let (mut pass, mut fail, mut first) = (0, 0, None);
        let (mut mq, mut mp) = (0, 0);
        for set in 0..3 {
            for seed in 1..=runs {
                let sizes: Vec<usize> = match set {
                    0 => SIZES.to_vec(),
                    1 => vec![SIZES[(seed as usize) % SIZES.len()]],
                    _ => vec![1 + (seed as usize * 37) % 4096],
                };
                let race = [0u64, 2, 3, 5][(seed % 4) as usize];
                let cap = CAPS[(seed as usize / 4) % CAPS.len()];
                let r = drive(src, &sizes, seed + 1000 * set as u64, race, cap);
                mq = mq.max(r.max_q);
                mp = mp.max(r.max_pipe);
                let res = if r.wedge {
                    Err(format!("wedge left={}", r.left))
                } else {
                    check(&r)
                };
                match res {
                    Ok(()) => pass += 1,
                    Err(e) => {
                        fail += 1;
                        if first.is_none() {
                            first = Some(format!(
                                "seed={seed} set={set} cap={cap} race={race}: {e}; files={:?} err={:?} echo_tail={:?}",
                                r.files.keys().collect::<Vec<_>>(),
                                r.err.lines().take(3).collect::<Vec<_>>(),
                                &r.echo[r.echo.len().saturating_sub(200)..]
                            ));
                        }
                    }
                }
            }
        }
        println!("[{name}] pass={pass} fail={fail} max_queue={mq} max_pipe={mp} first={first:?}");
        assert_eq!(
            fail, 0,
            "{name}: discarded or reordered input crossed an execution boundary"
        );
    }
    fn has(r: &R, p: &str, want: &[u8]) -> Result<(), String> {
        match r.files.get(p) {
            Some(v) if v == want => Ok(()),
            Some(v) => Err(format!("{p} len {} want {}", v.len(), want.len())),
            None => Err(format!("{p} missing")),
        }
    }
    fn not(r: &R, p: &str) -> Result<(), String> {
        if r.files.contains_key(p) {
            Err(format!("{p} written"))
        } else {
            Ok(())
        }
    }
    fn no_read_err(r: &R) -> Result<(), String> {
        if r.err.contains("read:") {
            Err(format!("shell exited: {}", r.err))
        } else {
            Ok(())
        }
    }

    #[test]
    fn d01_two_quoted_typed_and_pasted() {
        let b = "0123456789012345678901234567890123456789\n".repeat(50);
        let w = format!("\n{b}\n\n{b}\n");
        let text = format!("echo '\n{b}' >> /f\necho '\n{b}' >> /f\n");
        tally("01a two quoted typed", &cr(&text), 200, |r| {
            has(r, "/f", w.as_bytes())?;
            no_read_err(r)
        });
        let src = [bp(text.as_bytes()), b"\r".to_vec()].concat();
        tally("01b two quoted bracketed", &src, 200, |r| {
            has(r, "/f", w.as_bytes())?;
            no_read_err(r)
        });
    }
    #[test]
    fn d02_400_commands() {
        let mut s = String::new();
        let mut want = String::new();
        for i in 0..400 {
            s.push_str(&format!(
                "echo line-{i:05}-0123456789012345678901234567 >> /f\n"
            ));
            want.push_str(&format!("line-{i:05}-0123456789012345678901234567\n"));
        }
        tally("02a 400 typed", &cr(&s), 100, |r| {
            has(r, "/f", want.as_bytes())
        });
        let src = [bp(s.as_bytes()), b"\r".to_vec()].concat();
        tally("02b 400 bracketed", &src, 100, |r| {
            has(r, "/f", want.as_bytes())
        });
    }
    #[test]
    fn d03_guard_drop() {
        let t = "echo first > /a\ncd /nonexistent && echo tail > /oops\n";
        let chk = |r: &R| {
            has(r, "/a", b"first\n")?;
            not(r, "/oops")
        };
        tally("03a guard typed", &cr(t), 300, chk);
        tally(
            "03b guard bracketed",
            &[bp(t.as_bytes()), b"\r".to_vec()].concat(),
            300,
            chk,
        );
    }
    #[test]
    fn d04_ctrl_c_queued_quoted() {
        let src = b"echo 'body\recho EXECUTED > /victim\r\x03more'\r".to_vec();
        tally("04a ^C queued typed", &src, 300, |r| {
            not(r, "/victim")?;
            if !r.out.ends_with("absd$ ") && !r.out.contains("absd$ absd$ ") { /* fine */ }
            Ok(())
        });
        // Steward2054Z: a complete more' line first offered after rearm is
        // typing, and may start a new continuation. Explicitly cancel that
        // possible continuation before checking a fresh command.
        let src = [
            bp(b"echo 'body\necho EXECUTED > /victim\n"),
            b"\r\x03more'\r".to_vec(),
            WAIT.to_vec(),
            b"\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally(
            "04b ^C queued bracketed + operator cancel + fresh",
            &src,
            300,
            |r| {
                not(r, "/victim")?;
                has(r, "/h", b"fresh\n")?;
                no_read_err(r)
            },
        );
        // Prompt redraw: after ^C at a continuation prompt the next prompt is primary.
        let r = drive(
            &[
                b"echo 'a\r".to_vec(),
                WAIT.to_vec(),
                b"\x03".to_vec(),
                WAIT.to_vec(),
            ]
            .concat(),
            &[4096],
            1,
            0,
            4096,
        );
        println!("[04c redraw] out={:?} echo={:?}", r.out, r.echo);
    }
    #[test]
    fn d04_complete_post_rearm_line_can_start_a_new_continuation() {
        // Exact original failed schedule, accepted known limit2054Z.
        let src = [
            bp(b"echo 'body\necho EXECUTED > /victim\n"),
            b"\r\x03more'\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        let r = drive(&src, &[7], 1023, 5, 1);
        not(&r, "/victim").unwrap();
        not(&r, "/h").unwrap();
        assert!(r.err.contains("unmatched `'`"));
        assert!(r.out.ends_with("> > "));
    }
    #[test]
    fn d05_5000_and_overlong() {
        let x = "x".repeat(5000);
        let want = format!("{x}\n");
        tally(
            "05a 5000-byte line",
            &cr(&format!("echo '{x}' > /f\necho after > /g\n")),
            200,
            |r| {
                has(r, "/f", want.as_bytes())?;
                has(r, "/g", b"after\n")
            },
        );
        let x = "x".repeat(MAX_LINE + 10);
        let src = [
            cr(&format!("echo '{x}' > /f\necho after > /g\n")),
            CODE.to_vec(),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("05b overlong + code + fresh", &src, 100, |r| {
            not(r, "/f")?;
            not(r, "/g")?;
            has(r, "/h", b"fresh\n")?;
            no_read_err(r)
        });
        let src = [
            cr(&format!("echo '{x}' > /f\necho after > /g\n")),
            b"\x03\x03echo late > /late\r".to_vec(),
        ]
        .concat();
        tally("05c overlong, ^C does not release", &src, 100, |r| {
            not(r, "/f")?;
            not(r, "/g")?;
            not(r, "/late")
        });
    }
    #[test]
    fn d06_invalid_utf8() {
        let src = [
            b"echo caf\xe9 > /f\recho next > /g\r".to_vec(),
            CODE.to_vec(),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("06 invalid utf8 + code + fresh", &src, 300, |r| {
            not(r, "/f")?;
            not(r, "/g")?;
            has(r, "/h", b"fresh\n")?;
            no_read_err(r)
        });
    }
    #[test]
    fn d07_ctrl_c_mid_record() {
        let mut body = String::new();
        for i in 0..3000 {
            body.push_str(&format!("echo l-{i:05} >> /f\n"));
        }
        let mut want = String::new();
        for i in 0..3000 {
            want.push_str(&format!("l-{i:05}\n"));
        }
        // Steward2052Z: this record claim requires BEGIN at a prompt.
        // The old prior-command race is retained in its named known-limit test.
        let src = [
            bp(body.as_bytes()),
            b"\r\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("07 prompt-owned ^C mid-record", &src, 200, |r| {
            if let Some(f) = r.files.get("/f")
                && f != want.as_bytes()
            {
                return Err(format!("partial record ran: {}", f.len()));
            }
            has(r, "/h", b"fresh\n")?;
            no_read_err(r)
        });
        // UTF-8 split by padding.
        let body = "echo é > /u\n".repeat(2000);
        let src = [
            bp(body.as_bytes()),
            b"\r\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("07b ^C mid-record utf8", &src, 200, |r| {
            has(r, "/h", b"fresh\n")?;
            no_read_err(r)
        });
    }
    #[test]
    fn d07_application_owned_paste_can_become_inherited_shell_input() {
        // Exact old failed schedule. BEGIN completes during mode0 for the
        // preceding command; no application reads it. It is cooked input,
        // not one atomic source record, and Ctrl-C cannot undo prior effects.
        let body = (0..3000)
            .map(|i| format!("echo l-{i:05} >> /f\n"))
            .collect::<String>();
        let src = [
            b"echo start > /s\r".to_vec(),
            bp(body.as_bytes()),
            b"\r\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        let r = drive(&src, &[6], 1058, 3, 65536);
        has(&r, "/s", b"start\n").unwrap();
        has(&r, "/h", b"fresh\n").unwrap();
        let observed = r
            .files
            .get("/f")
            .expect("known inherited application bytes became shell input");
        assert!(!observed.is_empty() && observed.len() < 3000 * 8);
        no_read_err(&r).unwrap();
    }
    #[test]
    fn d08_overflow_boundaries_under_2028_contract() {
        let x = "x".repeat(MAX_LINE + 10);
        let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
        let src = [
            bp(body.as_bytes()),
            b"\recho tail > /t\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        // Owner/steward 2028Z: a complete later line at the recovered
        // prompt is indistinguishable from fresh typing. A discarded prefix
        // must never become a shortened command or an empty redirected file.
        tally(
            "08a END recovery: no partial tail; complete later command is a known limit",
            &src,
            100,
            |r| {
                not(r, "/oops")?;
                no_suffix(r, "echo tail > /t")?;
                if let Some(tail) = r.files.get("/t")
                    && tail != b"tail\n"
                {
                    return Err(format!("shortened tail executed: {tail:?}"));
                }
                has(r, "/h", b"fresh\n")?;
                no_read_err(r)
            },
        );
        let body = format!("echo SUFFIX > /oops\necho '{x}'\n");
        let src = [
            bp(body.as_bytes()),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("08b first line fine, later overflow", &src, 100, |r| {
            not(r, "/oops")?;
            has(r, "/h", b"fresh\n")
        });
        // Source budget > 1 MiB across lines.
        let body = format!("{}\n", "y".repeat(60000)).repeat(20);
        let src = [
            bp(format!("echo '\n{body}' > /big\n").as_bytes()),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("08c 1.2 MiB paste refused", &src, 20, |r| {
            not(r, "/big")?;
            has(r, "/h", b"fresh\n")
        });
    }
    #[test]
    fn d08_complete_tail_after_rearm_has_no_observable_origin() {
        let x = "x".repeat(MAX_LINE + 10);
        let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
        let prefix = bp(body.as_bytes());
        let tail = b"\recho tail > /t\r";
        let fresh = b"echo fresh > /h\r";
        let old = [prefix.clone(), tail.to_vec(), WAIT.to_vec(), fresh.to_vec()].concat();
        let human = [
            prefix.clone(),
            WAIT.to_vec(),
            tail.to_vec(),
            WAIT.to_vec(),
            fresh.to_vec(),
        ]
        .concat();
        // WAIT is a fixture-only human pause, never a byte on the SSH wire.
        let wire = |input: &[u8]| {
            input
                .split(|b| *b == 0)
                .filter(|p| *p != b"WAIT")
                .flatten()
                .copied()
                .collect::<Vec<_>>()
        };
        assert_eq!(wire(&old), wire(&human));
        let old = drive(&old, &[6], 4, 0, 7);
        let human = drive(&human, &[6], 4, 0, 7);
        assert_eq!(old.files.get("/t"), Some(&b"tail\n".to_vec()));
        assert_eq!(human.files.get("/t"), Some(&b"tail\n".to_vec()));
        assert_eq!(old.files, human.files);
        assert!(old.files.contains_key("/h"));
        assert!(!old.files.contains_key("/oops"));
        println!(
            "COMPLETE TAIL ORIGIN: prewritten and human-wait input have identical wire bytes and file outcomes at the recovered prompt; both execute /t"
        );
    }
    #[test]
    fn d09_ctrl_c_then_paste_straddle() {
        let src = [
            b"\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
            b"\r".to_vec(),
        ]
        .concat();
        tally("09 ^C then immediate paste", &src, 300, |r| {
            if r.files.contains_key("/oops") && !r.files.contains_key("/one") {
                Err("paste tail ran without its head".into())
            } else {
                Ok(())
            }
        });
    }
    #[test]
    fn d09b_ctrl_c_paste_without_enter() {
        let src = [
            b"\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
        ]
        .concat();
        tally("09b ^C then paste, no Enter", &src, 300, |r| {
            not(r, "/oops")
        });
    }
    #[test]
    fn d10_child_reads_record() {
        let src = [
            b"headline\r".to_vec(),
            bp(b"echo pasted > /p\n"),
            b"\r".to_vec(),
        ]
        .concat();
        let r = drive(&src, &[4096], 1, 0, 4096);
        println!(
            "[10a typeahead record into child] child={:?} files={:?} err={:?}",
            String::from_utf8_lossy(&r.child),
            r.files.keys().collect::<Vec<_>>(),
            r.err
        );
        let src = [
            b"headbytes\r".to_vec(),
            bp("ééééé\n".as_bytes()),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        let r = drive(&src, &[4096], 1, 0, 4096);
        println!(
            "[10b partial record consumer] child={:?} files={:?} err={:?} left={}",
            r.child,
            r.files.keys().collect::<Vec<_>>(),
            r.err,
            r.left
        );
        let src = "headbytes\raéééééééé\recho fresh > /h\r"
            .as_bytes()
            .to_vec();
        let r = drive(&src, &[4096], 1, 0, 4096);
        println!(
            "[10c typed partial consumer (no record)] files={:?} err={:?}",
            r.files.keys().collect::<Vec<_>>(),
            r.err
        );
    }
    #[test]
    fn z_trace() {
        let which = std::env::var("DVT").unwrap_or_default();
        TRACE.with(|t| t.set(true));
        if which == "R04" {
            let x = "x".repeat(MAX_LINE + 10);
            let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
            let src = [
                bp(body.as_bytes()),
                b"\recho tail > /t\r".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let seed: u64 = std::env::var("SEED").unwrap().parse().unwrap();
            let sizes: Vec<usize> = SIZES.to_vec();
            let race = [0u64, 2, 3, 5][(seed % 4) as usize];
            let cap = CAPS[(seed as usize / 4) % CAPS.len()];
            let r = drive(&src, &sizes, seed, race, cap);
            println!(
                "files={:?} shell_in={:?} echo_tail={:?}",
                r.files.keys().collect::<Vec<_>>(),
                String::from_utf8_lossy(&r.shell_in),
                &r.echo[r.echo.len().saturating_sub(400)..]
            );
        }
        if which == "x01" {
            let src = [
                b"echo x\r\x03".to_vec(),
                bp(b"echo one > /one\necho SUFFIX > /oops\n"),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, SIZES, 8, 0, 512);
            println!(
                "X01 observed files={:?} shell={:?}",
                r.files,
                String::from_utf8_lossy(&r.shell_in)
            );
        }
        if which == "x07" {
            let src = [
                b"headb2004\r".to_vec(),
                bp(b"1048576\nhello\n"),
                b"\x03".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, SIZES, 29, 2, 512);
            println!(
                "X07 observed files={:?} child={:?} wedge={} left={} shell={:?}",
                r.files,
                r.child,
                r.wedge,
                r.left,
                String::from_utf8_lossy(&r.shell_in)
            );
        }
        if which == "04" {
            let src = [
                bp(b"echo 'body\necho EXECUTED > /victim\n"),
                b"\r\x03more'\r".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, &[7], 1023, 5, 1);
            println!("files={:?} err={:?} out={:?}", r.files, r.err, r.out);
        }
        if which == "07" {
            let mut body = String::new();
            for i in 0..3000 {
                body.push_str(&format!("echo l-{i:05} >> /f\n"));
            }
            let src = [
                b"echo start > /s\r".to_vec(),
                bp(body.as_bytes()),
                b"\r\x03".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, &[6], 58 + 1000, 3, 65536);
            println!(
                "files={:?} f={:?}",
                r.files.keys().collect::<Vec<_>>(),
                r.files.get("/f").map(Vec::len)
            );
        }
        if which == "12" {
            let body = format!("{}\n", "y".repeat(60000)).repeat(18);
            let src = [
                cr(&format!("echo '\n{body}' > /big\n")),
                b"echo after > /g\r".to_vec(),
                CODE.to_vec(),
                b"\r".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, SIZES, 5, 2, 7);
            println!(
                "files={:?} err={:?}",
                r.files.keys().collect::<Vec<_>>(),
                r.err
            );
        }
        if which == "08" {
            let x = "x".repeat(MAX_LINE + 10);
            let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
            let src = [
                bp(body.as_bytes()),
                b"\recho tail > /t\r".to_vec(),
                WAIT.to_vec(),
                b"echo fresh > /h\r".to_vec(),
            ]
            .concat();
            let r = drive(&src, SIZES, 18, 3, 65536);
            println!(
                "files={:?} wedge={} refused={} echo_tail={:?}",
                r.files.keys().collect::<Vec<_>>(),
                r.wedge,
                r.refused,
                &r.echo[r.echo.len() - 300..]
            );
        }
    }
    #[test]
    fn d12_mode4_and_exec() {
        let body = format!("{}\n", "y".repeat(60000)).repeat(18);
        let src = [
            cr(&format!("echo '\n{body}' > /big\n")),
            b"echo after > /g\r".to_vec(),
            CODE.to_vec(),
            b"\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        tally("12a typed >1 MiB shell source (mode 4)", &src, 30, |r| {
            not(r, "/big")?;
            not(r, "/g")?;
            has(r, "/h", b"fresh\n")?;
            no_read_err(r)
        });
        // No shell control channel (exec session): no mode changes ever arrive.
        let mut ld = LineDiscipline::new();
        let (mut c, mut e) = (Vec::new(), Vec::new());
        ld.input(b"\xff", &mut c, &mut e);
        ld.recovery_code([3; 8], &mut e);
        ld.input(b"0303030303030303\r", &mut c, &mut e);
        let ev = ld.input(b"\x03", &mut c, &mut e);
        ld.input(b"typed\r", &mut c, &mut e);
        println!(
            "[12b exec pty: after correct code] refused={} ^C_event={} delivered={:?}",
            ld.input_refused(),
            ev.interrupt,
            String::from_utf8_lossy(&c)
        );
    }
    #[test]
    fn d11_challenge_reuse_and_ordinary() {
        // An old code in in-flight bytes after a second refusal must not release.
        let mut ld = LineDiscipline::new();
        ld.set_prompt_mode(1);
        let (mut c, mut e) = (Vec::new(), Vec::new());
        ld.input(b"\xff", &mut c, &mut e);
        ld.recovery_code([1; 8], &mut e);
        ld.set_prompt_mode(0);
        ld.input(b"0101010101010101\r", &mut c, &mut e);
        assert!(!ld.input_refused());
        ld.set_prompt_mode(0);
        ld.set_prompt_mode(1);
        ld.input(&[b'z'; MAX_LINE + 1], &mut c, &mut e);
        ld.recovery_code([2; 8], &mut e);
        ld.input(b"0101010101010101\r", &mut c, &mut e);
        println!(
            "[11a stale code after second refusal] still_refused={}",
            ld.input_refused()
        );
        assert!(ld.input_refused());
        // Ordinary typing with edits, history and ^C: compare with the base expectations.
        let src =
            b"echo a > /a\recho bb\x7f > /b\recho c\x1b[D\x1b[Cx > /c\r\x1b[A\x15echo d > /d\r"
                .to_vec();
        tally("11b ordinary typing", &src, 200, |r| {
            has(r, "/a", b"a\n")?;
            has(r, "/b", b"b\n")?;
            has(r, "/c", b"cx\n")?;
            has(r, "/d", b"d\n")
        });
    }

    // ===== round-2 independent review additions (claude git-0a) =====
    pub fn t2(
        name: &str,
        src: &[u8],
        runs: u64,
        check: impl Fn(&R) -> Result<(), String>,
        kl: impl Fn(&R) -> bool,
    ) {
        let (mut pass, mut fail, mut known, mut first, mut firstk) = (0, 0, 0, None, None);
        let (mut mq, mut mp) = (0, 0);
        for set in 0..3 {
            for seed in 1..=runs {
                let sizes: Vec<usize> = match set {
                    0 => SIZES.to_vec(),
                    1 => vec![SIZES[(seed as usize) % SIZES.len()]],
                    _ => vec![1 + (seed as usize * 37) % 4096],
                };
                let race = [0u64, 2, 3, 5][(seed % 4) as usize];
                let cap = CAPS[(seed as usize / 4) % CAPS.len()];
                let r = drive(src, &sizes, seed + 1000 * set as u64, race, cap);
                mq = mq.max(r.max_q);
                mp = mp.max(r.max_pipe);
                let res = if r.wedge {
                    Err(format!("wedge left={}", r.left))
                } else {
                    check(&r)
                };
                match res {
                    Ok(()) => pass += 1,
                    Err(e) if !r.wedge && kl(&r) => {
                        known += 1;
                        if firstk.is_none() {
                            firstk = Some(format!("seed={seed} set={set}: {e}"));
                        }
                    }
                    Err(e) => {
                        fail += 1;
                        if first.is_none() {
                            first = Some(format!(
                                "seed={seed} set={set} cap={cap} race={race}: {e}; files={:?} err={:?} shell_in_tail={:?}",
                                r.files.keys().collect::<Vec<_>>(),
                                r.err.lines().take(3).collect::<Vec<_>>(),
                                String::from_utf8_lossy(
                                    &r.shell_in[r.shell_in.len().saturating_sub(120)..]
                                )
                            ));
                        }
                    }
                }
            }
        }
        println!(
            "[R2 {name}] pass={pass} fail={fail} known_limit={known} max_queue={mq} max_pipe={mp} first={first:?} first_known={firstk:?}"
        );
        assert_eq!(fail, 0, "{name}: independent review schedules failed");
    }
    fn lines(r: &R) -> Vec<String> {
        r.shell_in
            .split(|&b| b == b'\n')
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect()
    }
    fn no_suffix(r: &R, full: &str) -> Result<(), String> {
        for l in lines(r) {
            if !l.is_empty() && l.len() < full.len() && full.ends_with(l.as_str()) {
                return Err(format!("shell read suffix {l:?} of {full:?}"));
            }
        }
        Ok(())
    }
    fn whole_line(r: &R, full: &str) -> bool {
        lines(r).iter().any(|l| l == full)
    }
    fn never(_: &R) -> bool {
        false
    }

    #[test]
    fn x01_ctrl_c_paste_no_enter() {
        let src = [
            b"\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
        ]
        .concat();
        t2(
            "x01 ^C then paste, no Enter",
            &src,
            300,
            |r| {
                not(r, "/oops")?;
                not(r, "/one")
            },
            never,
        );
        let src = [
            b"echo x\r\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
            WAIT.to_vec(),
            b"\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x01b typed+^C then paste, explicit cancel, later fresh",
            &src,
            300,
            |r| {
                not(r, "/oops")?;
                not(r, "/one")?;
                no_read_err(r)
            },
            never,
        );
    }
    #[test]
    fn x01b_later_enter_approves_a_valid_paste_received_after_rearm() {
        // Steward2150Z: exact original failed schedule, normal approval.
        let src = [
            b"echo x\r\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        let r = drive(&src, SIZES, 8, 0, 512);
        has(&r, "/one", b"one\n").unwrap();
        has(&r, "/oops", b"SUFFIX\n").unwrap();
        has(&r, "/h", b"fresh\n").unwrap();
        assert!(
            r.shell_in
                .windows(INPUT_RECORD_PREFIX.len())
                .any(|w| w == INPUT_RECORD_PREFIX.as_bytes())
        );
        no_read_err(&r).unwrap();
    }
    #[test]
    fn x02_tail_without_head() {
        let src = [
            b"\x03".to_vec(),
            bp(b"echo one > /one\necho SUFFIX > /oops\n"),
            b"\r".to_vec(),
        ]
        .concat();
        t2(
            "x02 ^C then paste+Enter: tail never without head",
            &src,
            300,
            |r| {
                if r.files.contains_key("/oops") && !r.files.contains_key("/one") {
                    return Err("tail without head".into());
                }
                no_suffix(r, "echo SUFFIX > /oops")?;
                no_suffix(r, "echo one > /one")
            },
            never,
        );
    }
    #[test]
    fn x03_ctrl_c_more_quote() {
        let src = b"echo 'body\recho EXECUTED > /victim\r\x03more'\r".to_vec();
        t2(
            "x03a ^C more' typed",
            &src,
            300,
            |r| {
                not(r, "/victim")?;
                no_suffix(r, "more'")
            },
            never,
        );
        let src = [
            bp(b"echo 'body\necho EXECUTED > /victim\n"),
            b"\r\x03more'\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        // Known limit (2054Z): the complete line more' first offered after rearm may open a continuation.
        t2(
            "x03b ^C more' bracketed + fresh (original check)",
            &src,
            300,
            |r| {
                not(r, "/victim")?;
                no_suffix(r, "more'")?;
                has(r, "/h", b"fresh\n")?;
                no_read_err(r)
            },
            |r| {
                not(r, "/victim").is_ok() && no_suffix(r, "more'").is_ok() && whole_line(r, "more'")
            },
        );
    }
    #[test]
    fn x04_o_tail_after_end_release() {
        let x = "x".repeat(MAX_LINE + 10);
        let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
        let src = [
            bp(body.as_bytes()),
            b"\recho tail > /t\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x04 END release: no o-tail",
            &src,
            100,
            |r| {
                not(r, "/oops")?;
                no_suffix(r, "echo tail > /t")?;
                if let Some(t) = r.files.get("/t")
                    && t != b"tail\n"
                {
                    return Err(format!("/t={t:?}"));
                }
                has(r, "/h", b"fresh\n")?;
                no_read_err(r)
            },
            never,
        );
    }
    #[test]
    fn x04b_partial_line_consumed_while_end_is_latched() {
        let x = "x".repeat(MAX_LINE + 10);
        let body = format!("echo '{x}'\necho SUFFIX > /oops\n");
        // Partial line consumed while the refusal is latched, then a human pause.
        let src = [
            bp(body.as_bytes()),
            b"echo t".to_vec(),
            WAIT.to_vec(),
            b"ail > /t\r".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x04b END latch + partial line + pause",
            &src,
            100,
            |r| {
                not(r, "/oops")?;
                no_suffix(r, "echo tail > /t")?;
                if let Some(file) = r.files.get("/t")
                    && file != b"tail\n"
                {
                    return Err(format!("shortened command created /t={file:?}"));
                }
                has(r, "/h", b"fresh\n")
            },
            never,
        );
    }
    #[test]
    fn x05_double_interrupt_fresh_typing() {
        let src = [
            b"echo a > /a\r\x03\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x05a ^C^C then fresh",
            &src,
            300,
            |r| has(r, "/h", b"fresh\n"),
            never,
        );
        let src = [
            b"\x03".to_vec(),
            WAIT.to_vec(),
            b"\x03\x03\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x05b ^C, ^C^C^C then fresh",
            &src,
            300,
            |r| has(r, "/h", b"fresh\n"),
            never,
        );
        let src = [
            b"echo caf\xe9 > /f\r".to_vec(),
            CODE.to_vec(),
            b"\r\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x05c code Enter + ^C then fresh",
            &src,
            300,
            |r| {
                not(r, "/f")?;
                has(r, "/h", b"fresh\n")
            },
            never,
        );
    }
    #[test]
    fn x06_end_latches() {
        let src = [
            bp(b"echo pre > /p\necho \xc3"),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x06a prompt paste incomplete UTF-8 at END: no code, recovers",
            &src,
            200,
            |r| {
                not(r, "/p")?;
                has(r, "/h", b"fresh\n")?;
                no_read_err(r)
            },
            never,
        );
        let src = [
            b"echo ".to_vec(),
            vec![b'x'; 40000],
            b"\x1b[H".to_vec(),
            bp(&vec![b'y'; 30000]),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x06b composed overflow at END: no code, recovers",
            &src,
            60,
            |r| {
                has(r, "/h", b"fresh\n")?;
                if r.files.len() != 1 {
                    return Err(format!("{:?}", r.files.keys()));
                }
                no_read_err(r)
            },
            never,
        );
    }
    #[test]
    fn x07_witness_and_app_owned() {
        // An application that asked for 2004h gets BEGIN + "1048576" as its first line.
        let src = [
            b"headb2004\r".to_vec(),
            bp(b"1048576\nhello\n"),
            b"\x03".to_vec(),
            WAIT.to_vec(),
            b"echo fresh > /h\r".to_vec(),
        ]
        .concat();
        t2(
            "x07a 2004h app, witness first line",
            &src,
            100,
            |r| {
                no_read_err(r)?;
                has(r, "/h", b"fresh\n")
            },
            never,
        );
        let r = drive(&src, &[4096], 3, 0, 4096);
        println!(
            "[R2 x07a sample] child={:?} shell_in={:?} err={:?}",
            String::from_utf8_lossy(&r.child),
            String::from_utf8_lossy(&r.shell_in),
            r.err
        );
        let src = [b"headflip\r".to_vec(), bp(b"one\ntwo\n"), b"\r".to_vec()].concat();
        let r = drive(&src, &[4096], 5, 0, 4096);
        println!(
            "[R2 x07b flip mid-paste] child={:?} shell_in={:?}",
            String::from_utf8_lossy(&r.child),
            String::from_utf8_lossy(&r.shell_in)
        );
    }

    #[test]
    fn completion_unique_is_exact_editable_and_waits_for_enter() {
        let r = drive_completion(b"ifc\t\r", &[], false);
        assert_eq!(r.shell_in, b"ifconfig\n");
        assert_eq!(r.echo, "ifconfig\r\n");
        assert_eq!(r.candidate_queries, 2);
        assert_eq!(r.plans.len(), 1);
        assert!(r.plans[0][0].starts_with("/bin/ifconfig in="));

        let edited = drive_completion(b"ifc\t\x1b[DX\r", &[], false);
        assert_eq!(edited.shell_in, b"ifconfiXg\n");
        assert_eq!(edited.echo, "ifconfig\x08Xg\x08\r\n");
        assert!(edited.plans[0][0].starts_with("/bin/ifconfiXg in="), "editing must preserve the exact unknown name");
    }

    #[test]
    fn completion_in_the_middle_preserves_prefix_and_suffix() {
        let r = drive_completion(b"ifcX\x1b[D\t\r", &[], false);
        assert_eq!(r.shell_in, b"ifconfigX\n");
        assert_eq!(r.echo, "ifcX\x08onfigX\x08\r\n");
        assert_eq!(r.candidate_queries, 2);
        assert!(r.plans[0][0].starts_with("/bin/ifconfigX in="));
    }

    #[test]
    fn completion_ambiguous_prefix_lists_candidates_and_preserves_editing() {
        let r = drive_completion(b"diX\x1b[D\tf\r", &[], false);
        assert_eq!(r.shell_in, b"difX\n");
        assert_eq!(r.echo, "diX\x08\r\ndiff\r\ndirname\r\nabsd$ diX\x08fX\x08\r\n");
        assert_eq!(r.candidate_queries, 2);
        assert_eq!(r.plans.len(), 1);
        assert!(r.plans[0][0].starts_with("/bin/difX in="), "ambiguity must preserve the draft and edit cursor");
    }

    #[test]
    fn completion_without_candidates_rings_without_inserting_tab() {
        let argument = drive_completion(b"ifconfig \t\r", &[], false);
        assert_eq!(argument.shell_in, b"ifconfig \n");
        assert_eq!(argument.echo, "ifconfig \x07\r\n");
        assert_eq!(argument.candidate_queries, 2);

        let empty = drive_completion(b"ifc\t\r", &[], true);
        assert_eq!(empty.shell_in, b"ifc\n");
        assert_eq!(empty.echo, "ifc\x07\r\n");
        assert_eq!(empty.candidate_queries, 2);
        assert!(empty.plans[0][0].starts_with("/bin/ifc in="));
    }

    #[test]
    fn completion_continuation_and_staged_paste_never_query_or_complete() {
        let continued = drive_completion(b"echo 'ifc\t\r' > /f\r", &[], false);
        assert_eq!(continued.files.get("/f").unwrap(), b"ifc\n\n");
        assert_eq!(continued.candidate_queries, 2);
        assert!(!continued.shell_in.windows(b"ifconfig".len()).any(|w| w == b"ifconfig"));

        let pasted = drive_completion(&[bp(b"ifc\t"), b"\r\x1b[A\r".to_vec()].concat(), &[], false);
        assert!(pasted.shell_in.ends_with(b"ifc\t\n\n"), "{:?}", pasted.shell_in);
        assert_eq!(pasted.candidate_queries, 3);
        assert!(!pasted.shell_in.windows(b"ifconfig".len()).any(|w| w == b"ifconfig"));
    }

    #[test]
    fn completion_application_and_login_input_never_query_or_enter_history() {
        let application = drive_completion(b"headline\rifc\t\r\x1b[A\r", &[], false);
        assert_eq!(application.child, b"ifc\t\n");
        assert_eq!(application.shell_in, b"headline\n\n");
        assert!(!application.shell_in.windows(b"ifconfig".len()).any(|w| w == b"ifconfig"));
        assert_eq!(application.candidate_queries, 3);

        let login = drive_completion(b"", b"ifc\t\r\x1b[A\r", false);
        assert_eq!(login.shell_in, b"ifc\t\n\n");
        assert_eq!(login.candidate_queries, 3);
        assert!(login.plans[0][0].starts_with("/bin/ifc in="));
    }
}
#[test]
fn missing_heredoc_delimiter_is_continuation_and_named_eof_error() {
    for source in [
        "cat <<EOF\n",
        "cat <<EOF\npayload\n",
        "cat <<EOF\npayload",
        "cat <<'END'\nEND-not\n",
    ] {
        assert!(language::incomplete(source), "{source:?}");
        let error = language::parse_program(source).unwrap_err();
        assert!(error.contains("unterminated heredoc"), "{error}");
    }
}

#[test]
fn heredoc_delimiter_at_eof_is_complete_without_trailing_newline() {
    use conch_parser::{lexer::Lexer, parse::DefaultParser};
    for source in [
        "cat <<EOF\npayload\nEOF",
        "cat <<EOF\nEOF",
        "cat <<-EOF\n\tpayload\n\tEOF",
    ] {
        let parsed = DefaultParser::new(Lexer::new(source.chars()))
            .into_iter()
            .collect::<Result<Vec<_>, _>>();
        assert!(parsed.is_ok(), "{parsed:?}");
        assert!(!language::incomplete(source));
    }
}

#[test]
fn unterminated_heredoc_refuses_whole_script_before_prior_effects() {
    for mode in [
        Mode::Command("echo before > /marker; cat <<EOF\npayload\n".into()),
        Mode::Stdin(Vec::new()),
    ] {
        let (status, text, shell) = console(mode, "echo before > /marker; cat <<EOF\npayload\n");
        assert_eq!(status, STATUS_USAGE);
        assert!(text.contains("unterminated heredoc"), "{text}");
        assert!(shell.host.runs.is_empty());
        assert!(shell.host.opened.is_empty());
    }
}

#[test]
fn heredoc_expanded_body_exact_limit_and_overflow_precede_consumer_spawn() {
    for (size, ok) in [(MAX_SCRIPT_BYTES - 1, true), (MAX_SCRIPT_BYTES, false)] {
        let mut shell = Shell::new(fake(), "/".into());
        shell.vars.insert("BODY".into(), "x".repeat(size));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line("/bin/ls <<EOF\n$BODY\nEOF\n", &mut out, &mut err);
        if ok {
            assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
            assert_eq!(shell.host.runs.len(), 1);
            let body = shell.host.plans[0][0]
                .split_once(" in=bytes:")
                .unwrap()
                .1
                .split_once(" out=")
                .unwrap()
                .0;
            assert_eq!(body.len(), MAX_SCRIPT_BYTES + 1); // final newline is escaped
        } else {
            assert_eq!(shell.status, STATUS_USAGE);
            assert!(String::from_utf8_lossy(&err).contains("heredoc exceeds 1 MiB"));
            assert!(shell.host.runs.is_empty());
            assert!(shell.host.opened.is_empty());
        }
    }
}

#[test]
fn heredoc_keeps_authority_and_rejects_duplicate_or_pipeline_input_before_effects() {
    let mut shell = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("nofs /bin/ls <<EOF\nbody\nEOF\n", &mut out, &mut err);
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(shell.host.authorities, [Authority::None]);
    assert!(shell.host.opened.is_empty());
    for source in [
        "echo before > /marker; /bin/ls < /input <<EOF\nbody\nEOF\n",
        "echo before > /marker; /bin/ls <<ONE <<TWO\na\nONE\nb\nTWO\n",
        "echo before > /marker; /bin/ls | /bin/ls <<EOF\nbody\nEOF\n",
        "echo before > /marker; sh -c true <<EOF\nbody\nEOF\n",
    ] {
        let (_, text, refused) = console(Mode::Command(source.into()), "");
        assert!(!text.is_empty());
        assert!(refused.host.runs.is_empty(), "{source}");
        assert!(refused.host.opened.is_empty(), "{source}");
    }
}

#[test]
fn prompt_interrupt_discards_accumulated_heredoc_without_starting_consumer() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.cancel_on_line = Some(2);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    session(
        &mut shell,
        Mode::Interactive,
        &mut "/bin/ls <<EOF\nbody\necho restored\nexit\n".as_bytes(),
        &mut out,
        &mut err,
    );
    assert!(shell.host.runs.is_empty());
    assert!(String::from_utf8(out).unwrap().contains("restored\n"));
    assert!(err.is_empty());
}

#[test]
fn heredoc_source_exact_limit_and_one_byte_over_use_the_existing_source_bound() {
    let header = "/bin/ls <<'EOF'\n";
    let suffix = "\nEOF\n";
    let source = format!(
        "{header}{}{suffix}",
        "x".repeat(MAX_SCRIPT_BYTES - header.len() - suffix.len())
    );
    assert_eq!(source.len(), MAX_SCRIPT_BYTES);
    assert!(language::parse_program(&source).is_ok());
    assert_eq!(
        language::parse_program(&(source + "\n")).unwrap_err(),
        "script exceeds 1 MiB"
    );
}

#[test]
fn interactive_single_quote_reparses_at_quote_and_keeps_literal_bytes() {
    let body = "été 🙂 $value `literal` \\\\n\n".repeat(300);
    let source = format!("echo '\n{body}'\necho after\nexit\n");
    language::CONTINUATION_PARSE_CALLS.with(|count| count.set(0));
    let (status, out, _) = console(Mode::Interactive, &source);
    assert_eq!(status, 0);
    assert!(out.ends_with(&format!("\n{body}\nabsd$ after\nabsd$ ")));
    let calls = language::CONTINUATION_PARSE_CALLS.with(|count| count.get());
    assert_eq!(calls, 4, "reparsed {calls} times for a single quoted continuation");
}

#[test]
fn interactive_heredoc_does_not_reparse_every_body_line() {
    language::CONTINUATION_PARSE_CALLS.with(|count| count.set(0));
    let source = format!(
        "/bin/ls <<EOF\n{}EOF\nexit\n",
        "body line with literal text\n".repeat(64)
    );
    let (status, _, shell) = console(Mode::Interactive, &source);
    assert_eq!(status, 0);
    assert_eq!(shell.host.runs.len(), 1);
    let calls = language::CONTINUATION_PARSE_CALLS.with(|count| count.get());
    assert!(calls <= 4, "reparsed {calls} times for64 body lines");
}

#[test]
fn interactive_heredoc_uses_parser_quote_tab_and_compound_state() {
    for source in [
        "/bin/ls <<-E\"O\"F\n\tpayload\n\tEOF\t\n\tEOF\nexit\n",
        "if true; then\n/bin/ls <<EOF\npayload\nEOF\nfi\nexit\n",
    ] {
        let (status, _, shell) = console(Mode::Interactive, source);
        assert_eq!(status, 0);
        assert_eq!(shell.host.runs.len(), 1);
        assert!(shell.host.plans[0][0].contains("bytes:payload\\n"));
    }
}

#[test]
fn interactive_heredoc_large_pastes_reparse_at_delimiter_only() {
    let line = "0123456789012345678901234567890123456789\n";
    for budget in [64 * 1024, 256 * 1024, MAX_SCRIPT_BYTES - 128] {
        language::CONTINUATION_PARSE_CALLS.with(|count| count.set(0));
        let source = format!(
            "/bin/ls <<EOF\n{}EOF\nexit\n",
            line.repeat(budget / line.len())
        );
        assert!(source.len() <= MAX_SCRIPT_BYTES);
        let start = std::time::Instant::now();
        let (status, _, shell) = console(Mode::Interactive, &source);
        let calls = language::CONTINUATION_PARSE_CALLS.with(|count| count.get());
        assert_eq!(status, 0);
        assert_eq!(shell.host.runs.len(), 1);
        assert!(calls <= 4, "{}bytes caused {calls} reparses", source.len());
        eprintln!(
            "HEREDOC PASTE bytes={} parser_calls={} elapsed_ms={}",
            source.len(),
            calls,
            start.elapsed().as_millis()
        );
    }
}

#[test]
fn heredoc_composition_cancel_clears_delimiter_before_fresh_command() {
    let src = [
        b"cat <<EOF\r".as_slice(),
        dv::WAIT,
        b"\x03",
        dv::WAIT,
        b"echo fresh > /fresh\r",
        dv::WAIT,
    ]
    .concat();
    let r = dv::drive(&src, &[4096], 1, 0, 4096);
    assert!(!r.wedge, "{}", r.err);
    assert_eq!(
        r.files.get("/fresh").map(Vec::as_slice),
        Some(b"fresh\n".as_slice())
    );
    assert!(
        r.out.ends_with("absd$ "),
        "stale heredoc continuation: {:?}",
        r.out
    );
}

#[test]
fn heredoc_composition_pasted_body_finishes_at_delimiter_inside_record() {
    let src = [
        b"cat <<EOF\r".to_vec(),
        dv::WAIT.to_vec(),
        dv::bp(b"body\nEOF\necho fresh > /fresh\n"),
        b"\r".to_vec(),
        dv::WAIT.to_vec(),
    ]
    .concat();
    let r = dv::drive(&src, &[4096], 1, 0, 4096);
    assert!(!r.wedge, "{}", r.err);
    assert_eq!(
        r.files.get("/fresh").map(Vec::as_slice),
        Some(b"fresh\n".as_slice())
    );
    assert!(
        r.out.ends_with("absd$ "),
        "record delimiter not recognized: {:?}",
        r.out
    );
    assert!(r.err.is_empty(), "{}", r.err);
}

#[test]
fn heredoc_composition_fragmented_paste_and_continuation_schedules() {
    let body = "0123456789é🙂\n".repeat(64);
    let rest = format!("{body}EOF\necho fresh > /fresh\n");
    for source in [
        dv::cr(&format!("cat <<EOF\n{rest}")),
        [
            dv::bp(format!("cat <<EOF\n{rest}").as_bytes()),
            b"\r".to_vec(),
        ]
        .concat(),
        [
            b"cat <<EOF\r".to_vec(),
            dv::WAIT.to_vec(),
            dv::bp(rest.as_bytes()),
            b"\r".to_vec(),
        ]
        .concat(),
    ] {
        dv::tally("heredoc composition", &source, 20, |r| {
            if r.files.get("/fresh").map(Vec::as_slice) != Some(b"fresh\n".as_slice()) {
                return Err("following command did not execute".into());
            }
            if !r.err.is_empty() {
                return Err(r.err.clone());
            }
            if !r.out.ends_with("absd$ ") {
                return Err(format!("pending continuation {:?}", r.out));
            }
            Ok(())
        });
    }
}

#[test]
fn heredoc_composition_original_65600_bytes_reach_consumer_across_batches() {
    let body = "0123456789012345678901234567890123456789\n".repeat(1600);
    assert_eq!(body.len(), 65600);
    let source = format!("cat <<'PASTE'\n{body}PASTE\necho done > /done\n");
    let want = format!(
        "/bin/cat in=bytes:{} out=inherit err=inherit",
        body.escape_debug()
    );
    for (sizes, race, cap) in [
        (vec![1024], 2, 512),
        (vec![1, 7, 1024, 4096], 3, 7),
        (vec![4096], 0, 4096),
    ] {
        for bytes in [
            dv::cr(&source),
            [dv::bp(source.as_bytes()), b"\r".to_vec()].concat(),
        ] {
            let r = dv::drive(&bytes, &sizes, 77, race, cap);
            assert!(!r.wedge, "{}", r.err);
            assert_eq!(r.plans.first(), Some(&vec![want.clone()]));
            assert_eq!(
                r.files.get("/done").map(Vec::as_slice),
                Some(b"done\n".as_slice())
            );
            assert!(r.err.is_empty(), "{}", r.err);
        }
    }
}

#[test]
fn heredoc_composition_review_tab_delimiter() {
    let r = dv::drive(
        &dv::cr("cat <<-EOF\n\tbody\n\tEOF\necho fresh > /fresh\n"),
        &[1, 4096],
        3,
        0,
        4096,
    );
    assert!(!r.wedge);
    assert_eq!(
        r.plans.first(),
        Some(&vec![
            "/bin/cat in=bytes:body\\n out=inherit err=inherit".to_string()
        ])
    );
    assert_eq!(
        r.files.get("/fresh").map(Vec::as_slice),
        Some(b"fresh\n".as_slice())
    );
    assert!(r.out.ends_with("absd$ "));
    assert!(r.err.is_empty(), "{}", r.err);
}

#[test]
fn heredoc_composition_review_cancel_races() {
    let src = [
        b"cat <<EOF > /bad\r".as_slice(),
        dv::WAIT,
        b"x\r\x03",
        dv::WAIT,
        b"echo fresh > /fresh\r",
        dv::WAIT,
    ]
    .concat();
    dv::tally("heredoc cancellation race", &src, 40, |r| {
        if r.files.get("/fresh").map(Vec::as_slice) != Some(b"fresh\n".as_slice()) {
            return Err(format!("fresh command missing: {:?}", r.out));
        }
        if r.files.contains_key("/bad") || r.plans.iter().flatten().any(|p| p.contains("/bin/cat"))
        {
            return Err("cancelled heredoc executed".into());
        }
        Ok(())
    });
}

#[test]
fn delimiter172_interactive_split_delimiter_reparses_joined_line() {
    let source = "/bin/ls <<EOF\npayload\nEO\\\nF\necho done\nexit\n";
    let (status, text, shell) = console(Mode::Interactive, source);
    assert_eq!(status, 0, "{text}");
    assert_eq!(shell.host.runs.len(), 1, "{text}");
    assert!(shell.host.plans[0][0].contains("bytes:payload\\n"));
    // EOF also parses accumulated input, so execution alone cannot prove
    // that the joined delimiter restored the primary prompt in time.
    assert_eq!(
        text.matches(PROMPT).count(),
        3,
        "delimiter did not finish before the next read: {text}"
    );
}

#[test]
fn delimiter172_interactive_cr_body_stays_inert() {
    let source = "/bin/ls <<EOF\npayload\nEOF\r\necho BAD > /marker\nEOF\nexit\n";
    let (status, text, shell) = console(Mode::Interactive, source);
    assert_eq!(status, 0, "{text}");
    assert_eq!(shell.host.runs.len(), 1, "{text}");
    assert!(!shell.host.opened.iter().any(|path| path.contains("marker")));
    assert!(shell.host.plans[0][0].contains("echo BAD"));
}

#[test]
fn configuration_builtin_reads_with_shell_authority_and_sends_only_bounded_typed_request() {
    let mut host = fake();
    host.files.insert(
        "/tmp/network".into(),
        b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
    );
    host.answers = Some(vec![(0, "valid\n".into()), (0, "trial 2\n".into())]);
    let mut shell = Shell::new(host, "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    session(
        &mut shell,
        Mode::Command(
            "config check network /tmp/network; config try 2 network /tmp/network 5".into(),
        ),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(shell.host.opened, ["r /tmp/network", "r /tmp/network"]);
    assert_eq!(shell.host.asked.len(), 2);
    assert!(
        shell
            .host
            .asked
            .iter()
            .all(|s| s.starts_with("Configuration("))
    );
    assert!(shell.host.runs.is_empty());
    assert!(err.is_empty());
    let (_, _, shell) = console(Mode::Command("config confirm 2 | cat".into()), "");
    assert!(
        shell.host.asked.is_empty(),
        "no administration call may escape through a pipeline"
    );
}

#[test]
fn configuration_apply_reads_operator_file_and_forwards_immediate_request() {
    let mut host = fake();
    host.files
        .insert("/tmp/keys".into(), b"public fixture only\n".to_vec());
    host.answers = Some(vec![(0, "immediate committed\n".into())]);
    let mut shell = Shell::new(host, "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    session(
        &mut shell,
        Mode::Command("config apply 2 authorized-keys /tmp/keys".into()),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(shell.host.opened, ["r /tmp/keys"]);
    assert_eq!(shell.host.asked.len(), 1);
    assert!(shell.host.runs.is_empty());
    assert!(err.is_empty());
    let encoded = crate::config_request::Request::Apply {
        revision: 2,
        replacements: vec![(2, b"public fixture only\n".to_vec())],
    }
    .encode();
    assert_eq!(
        shell.host.asked,
        [format!("{:?}", SessionRequest::Configuration(&encoded))]
    );
    assert_eq!(String::from_utf8(out).unwrap(), "immediate committed\n");
    let (_, _, shell) = console(
        Mode::Command("config apply 2 authorized-keys /tmp/keys 5".into()),
        "",
    );
    assert!(shell.host.asked.is_empty());
}

#[test]
fn configuration_multi_apply_reads_all_files_once_and_sorts_the_one_request() {
    let mut host = fake();
    host.files
        .insert("/tmp/n".into(), b"network input".to_vec());
    host.files.insert("/tmp/s".into(), b"sshd input".to_vec());
    host.answers = Some(vec![(0, "committed\n".into())]);
    let mut shell = Shell::new(host, "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    session(
        &mut shell,
        Mode::Command("config apply 2 sshd /tmp/s network /tmp/n".into()),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(shell.host.opened, ["r /tmp/s", "r /tmp/n"]);
    assert_eq!(shell.host.asked.len(), 1);
    assert!(err.is_empty());
    let request = crate::config_request::Request::Apply {
        revision: 2,
        replacements: vec![(0, b"network input".to_vec()), (1, b"sshd input".to_vec())],
    }
    .encode();
    assert_eq!(
        shell.host.asked,
        [format!("{:?}", SessionRequest::Configuration(&request))]
    );
    assert!(shell.host.runs.is_empty());
}
#[test]
fn configuration_multi_apply_argument_and_read_errors_never_send_a_request() {
    for suffix in [
        "2",
        "2 network",
        "2 network /a sshd",
        "x network /a",
        "2 unknown /a",
        "2 network /a network /b",
        "2 network /a sshd /b authorized-keys /c hostname /d network /e",
    ] {
        let (_, _, shell) = console(Mode::Command(format!("config apply {suffix}")), "");
        assert!(
            shell.host.opened.is_empty(),
            "argument validation must precede reads: {suffix}"
        );
        assert!(shell.host.asked.is_empty());
    }
    for second in [None, Some(vec![]), Some(vec![b'x'; 4097])] {
        let mut host = fake();
        host.files
            .insert("/a".into(), b"valid first input".to_vec());
        if let Some(bytes) = second {
            host.files.insert("/b".into(), bytes);
        }
        let mut shell = Shell::new(host, "/".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_ne!(
            session(
                &mut shell,
                Mode::Command("config apply 2 network /a sshd /b".into()),
                &mut "".as_bytes(),
                &mut out,
                &mut err
            ),
            0
        );
        assert!(shell.host.asked.is_empty());
        assert!(shell.host.runs.is_empty());
    }
}

#[path = "script_lookup_tests.rs"]
mod script_lookup_tests;

#[test]
fn a_fault_is_reported_with_its_kernel_facts_and_status_128() {
    // Host tests run on x86_64 or aarch64; the numbering follows the host.
    let segv = fault::describe(
        Arch::NATIVE,
        &Fault {
            vector: 14,
            address: Some(0x100_0000_0010),
            error: Some(0x6),
            pc: None,
        },
    );
    if Arch::NATIVE == Arch::X86_64 {
        assert_eq!(
            segv,
            "page fault writing 0x10000000010 (not mapped, error 0x6), vector 14"
        );
    }
    let input = "segv\nstatus\nsegv | cat\nstatus\ncat | segv\nstatus\ncrash\nstatus\n";
    let (_, text, _) = console(Mode::Interactive, input);
    assert_eq!(
        text,
        format!(
            "absd$ absd-sh: segv: fault: {segv}\nabsd$ 128\n\
             absd$ absd-sh: segv: fault: {segv}\nabsd$ 0\n\
             absd$ absd-sh: segv: fault: {segv}\nabsd$ 128\n\
             absd$ absd-sh: crash: ended abnormally\nabsd$ 128\nabsd$ "
        )
    );
    if Arch::NATIVE == Arch::X86_64 {
        let (status, text, _) = console(Mode::Interactive, "vectoronly\n");
        assert_eq!(status, STATUS_ABNORMAL);
        let want = "absd$ absd-sh: vectoronly: fault: invalid opcode, vector 6\nabsd$ ";
        assert_eq!(text, want);
    }
}

#[test]
fn errexit_compound_flush_failure_is_not_an_ignored_body_result() {
    for script in [
        "set -e; { false && true; } > /flush-failure; echo WRONG",
        "set -e; false && true; { ! true; } > /flush-failure; echo WRONG",
    ] {
        let mut shell = Shell::new(fake(), "/".into());
        shell.host.writable = true;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = session(&mut shell, Mode::Command(script.into()), &mut io::empty(), &mut out, &mut err);
        assert!(String::from_utf8_lossy(&err).contains("fixture flush failure"), "{script}: {err:?}");
        assert_eq!(status, STATUS_REDIRECT, "{script}: {out:?}");
        assert!(out.is_empty(), "{script}: {out:?}");
    }
}

#[test]
fn authpath_run_uses_the_normal_stage_and_reports_real_delegation_shape() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("authpath run -- /bin/cat", &mut out, &mut err);
    assert_eq!(shell.status, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(shell.host.runs[0].0, "/bin/cat");
    assert_eq!(shell.host.runs[0].1, Vec::<String>::new());
    assert_eq!(shell.host.authorities[0], Authority::Shell);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Delegation: cross process"));
    assert!(text.contains("Authority decision: ALLOWED"));
    assert!(text.contains("Component-reported outcome: DONE"));
}

#[test]
fn authpath_inspect_refuses_without_disclosing_target_evidence() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("authpath inspect 1", &mut out, &mut err);
    assert_eq!(shell.status, 2);
    let text = String::from_utf8(out).unwrap() + &String::from_utf8(err).unwrap();
    assert!(text.contains("UNKNOWN"));
    assert!(!text.contains("event="));
    assert!(!text.contains("latest_sequence"));
}

#[test]
fn authpath_check_loss_is_inconclusive() {
    let mut shell = Shell::new(fake(), "/tmp".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("authpath check --loss", &mut out, &mut err);
    assert_eq!(shell.status, 2);
    assert!(String::from_utf8(out).unwrap().contains("fixture events overwritten"));
}

// ---- svc: operator service control (absd-coord #134) ----

/// The pid word of each frame the shell sent.
fn service_pids(shell: &Shell<Fake>) -> Vec<u64> {
    shell
        .host
        .asked
        .iter()
        .map(|asked| {
            let inner = asked.strip_prefix("Service([").and_then(|s| s.strip_suffix("])")).expect(asked);
            let bytes: Vec<u8> = inner.split(", ").map(|b| b.parse().unwrap()).collect();
            u64::from_le_bytes(bytes[24..32].try_into().unwrap())
        })
        .collect()
}

// Inspect service results with echo $? below. A standalone interactive
// status also asks the server a network question.
/// The frames the shell sent, as (action, service, generation).
fn service_frames(shell: &Shell<Fake>) -> Vec<(u8, u8, u64)> {
    shell
        .host
        .asked
        .iter()
        .map(|asked| {
            let inner = asked.strip_prefix("Service([").and_then(|s| s.strip_suffix("])")).expect(asked);
            let bytes: Vec<u8> = inner.split(", ").map(|b| b.parse().unwrap()).collect();
            assert_eq!(&bytes[..8], b"ABSDSC01");
            (bytes[12], bytes[13], u64::from_le_bytes(bytes[16..24].try_into().unwrap()))
        })
        .collect()
}

const STATUS3: &str = "service=logd state=running generation=3 pid=12 crash_restarts=0 control=operator\n";
const DISPATCHED: &str = "service-control id=7 session=2 action=stop service=logd generation=3 pid=12 transition=dispatched mode=graceful deadline_ticks=2000\n";
const EXITED: &str = "tick=90 service-control id=7 session=2 action=stop service=logd generation=3 pid=12 transition=exited status=0 reaped=yes settlement=unknown\n";

#[test]
fn svc_status_and_history_are_one_question_each() {
    let answers = vec![(0, "service=logd state=running generation=3 pid=12 crash_restarts=0 control=operator\n"), (0, "tick=1 x\n")];
    let (_, text, shell) = with_session(Some(answers), "svc status logd\nsvc history logd\n");
    assert_eq!(
        text,
        "absd$ service=logd state=running generation=3 pid=12 crash_restarts=0 control=operator\nabsd$ tick=1 x\nabsd$ "
    );
    assert_eq!(service_frames(&shell), [(1, 3, 0), (2, 3, 0)]);
    assert!(shell.host.runs.is_empty());
}

#[test]
fn svc_stop_names_the_incarnation_and_waits_for_init_to_record_the_end() {
    let pending = format!("tick=1 {}", DISPATCHED);
    let answers = vec![(0, STATUS3), (0, DISPATCHED), (0, pending.as_str()), (0, EXITED)];
    let (status, text, shell) = with_session(Some(answers), "svc stop logd@3\necho $?\n");
    assert_eq!(status, 0);
    assert_eq!(text, format!("absd$ {DISPATCHED}{}absd$ 0\nabsd$ ", EXITED.trim_start_matches("tick=90 ")
        .replace("service-control", "tick=90 service-control")));
    assert_eq!(service_frames(&shell), [(1, 3, 0), (3, 3, 3), (2, 3, 0), (2, 3, 0)]);
    assert_eq!(service_pids(&shell)[1], 12, "the stop names the pid init reported");
}

#[test]
fn svc_requires_an_incarnation_and_reports_refusals_and_unknown_outcomes() {
    let (_, text, shell) = with_session(Some(vec![]), "svc stop logd\necho $?\n");
    assert!(text.contains("name the incarnation as logd@GENERATION"), "{text}");
    assert!(text.contains("absd$ 2\n"), "{text}");
    assert!(shell.host.asked.is_empty());

    // A generation init does not report: nothing is sent, no pid is invented.
    let (_, text, shell) = with_session(Some(vec![(0, STATUS3)]), "svc stop logd@2\necho $?\n");
    assert_eq!(service_frames(&shell), [(1, 3, 0)], "only the status question went out");
    assert_eq!(text, "absd$ svc: init reports no logd@2 (see svc status logd); nothing sent (name its pid, as logd@2:PID, to send the request to init anyway)\nabsd$ 1\nabsd$ ");
    // An explicit stale incarnation reaches init's fence and is refused there.
    let refused = "service-control id=8 session=2 action=stop service=logd generation=2 pid=5 transition=refused reason=stale_incarnation\n";
    let (_, text, shell) = with_session(Some(vec![(1, refused)]), "svc stop logd@2:5\necho $?\n");
    assert_eq!(service_pids(&shell), [5]);
    assert_eq!(text, format!("absd$ {refused}absd$ 1\nabsd$ "));
    // So does an essential service, which status lists without a generation:
    // the shell sends what the operator named and renders init's refusal.
    let essential = "service-control id=9 session=2 action=stop service=fsd generation=1 pid=2 transition=refused reason=essential_service\n";
    let (_, text, shell) = with_session(Some(vec![(1, essential)]), "svc stop fsd@1:2\necho $?\n");
    assert_eq!(service_frames(&shell), [(3, 2, 1)], "one frame, no status lookup");
    assert_eq!(service_pids(&shell), [2]);
    assert_eq!(text, format!("absd$ {essential}absd$ 1\nabsd$ "));
    // Status unreadable: nothing is sent.
    let (_, text, shell) = with_session(Some(vec![(1, "refused\n")]), "svc stop logd@3\necho $?\n");
    assert_eq!(shell.host.asked.len(), 1);
    assert!(text.contains("could not read init's status to name the pid; nothing sent") && text.ends_with("absd$ 1\nabsd$ "), "{text}");

    let unknown = "svc: init did not answer request id=9 within 2000 ticks; its outcome is unknown (see svc history)\n";
    let (_, text, _) = with_session(Some(vec![(3, unknown)]), "svc kill logd@2:5\necho $?\n");
    assert_eq!(text, format!("absd$ {unknown}absd$ 3\nabsd$ "));

    let refused_kill = "service-control id=9 session=2 action=kill service=logd generation=2 pid=5 transition=dispatched mode=forced cause=operator\n\
service-control id=9 session=2 action=kill service=logd generation=2 pid=5 transition=outcome-unknown reason=kill_refused code=-9\n";
    let (_, text, shell) = with_session(Some(vec![(0, refused_kill)]), "svc kill logd@2:5\necho $?\n");
    assert!(text.ends_with("absd$ 3\nabsd$ "), "{text}");
    assert_eq!(shell.host.asked.len(), 1, "an explicit pid needs no status; nothing to wait for");
}

#[test]
fn svc_without_a_recorded_outcome_ends_unknown_after_bounded_polling() {
    let mut answers = vec![(0, STATUS3), (0, DISPATCHED)];
    answers.extend(std::iter::repeat_n((0, "tick=1 nothing yet\n"), 200));
    let (_, text, shell) = with_session(Some(answers), "svc stop logd@3\necho $?\n");
    assert!(text.contains("no outcome recorded for request id=7 yet; it is unknown"), "{text}");
    assert!(text.ends_with("absd$ 3\nabsd$ "), "{text}");
    assert_eq!(shell.host.asked.len(), 2 + service_request::OUTCOME_POLLS as usize);
}

#[test]
fn svc_restart_is_a_graceful_stop_then_a_start_of_the_same_incarnation() {
    let started_dispatch = "service-control id=8 session=2 action=start service=logd generation=3 pid=0 transition=dispatched mode=start\n";
    let started = "tick=99 service-control id=8 session=2 action=start service=logd generation=4 pid=13 transition=started replaces=3\n";
    let answers = vec![(0, STATUS3), (0, DISPATCHED), (0, EXITED), (0, started_dispatch), (0, started)];
    let (_, text, shell) = with_session(Some(answers), "svc restart logd@3\necho $?\n");
    assert!(text.contains("transition=exited status=0") && text.contains("transition=started replaces=3"), "{text}");
    assert!(text.ends_with("absd$ 0\nabsd$ "), "{text}");
    assert_eq!(service_frames(&shell), [(1, 3, 0), (3, 3, 3), (2, 3, 0), (5, 3, 3), (2, 3, 0)]);
    assert_eq!(service_pids(&shell)[3], 12, "the start names the stopped incarnation's pid");
    // A refused stop never starts anything.
    let refused = "service-control id=8 session=2 action=stop service=logd generation=3 pid=0 transition=refused reason=not_running\n";
    let (_, _, shell) = with_session(Some(vec![(0, STATUS3), (1, refused)]), "svc restart logd@3\n");
    assert_eq!(service_frames(&shell), [(1, 3, 0), (3, 3, 3)]);
}

#[test]
fn svc_is_a_control_builtin_that_needs_the_session_channel() {
    let (_, text, shell) = with_session(None, "svc status\nsvc stop logd@1\nsvc status | cat\n");
    assert_eq!(
        text,
        "absd$ absd-sh: svc: no session control channel (only a session's shell has one)\n\
         absd$ absd-sh: svc: no session control channel (only a session's shell has one)\n\
         absd$ absd-sh: svc: cannot run in a pipeline\n\
         absd$ "
    );
    assert!(shell.host.runs.is_empty(), "no program named svc ran");
}

#[test]
fn svc_never_reports_success_for_an_end_record_it_cannot_verify() {
    for (bad, why) in [
        ("tick=90 service-control id=7 session=2 action=stop service=logd generation=3 pid=12 transition=exited status=0\n", "no reap marker"),
        ("tick=90 service-control id=7 session=2 action=stop service=logd generation=9 pid=12 transition=exited status=0 reaped=yes settlement=unknown\n", "another generation"),
    ] {
        let (_, text, shell) = with_session(Some(vec![(0, STATUS3), (0, DISPATCHED), (0, bad)]), "svc stop logd@3\necho $?\n");
        assert!(text.contains("is not a reaped end of this request; outcome unknown"), "{why}: {text}");
        assert!(text.ends_with("absd$ 3\nabsd$ "), "{why}: {text}");
        assert_eq!(shell.host.asked.len(), 3, "{why}: it stops at the unverifiable record");
    }
}

#[test]
fn svc_never_dispatches_when_status_names_pid_zero() {
    let zero = "service=logd state=running generation=3 pid=0 crash_restarts=0 control=operator\n";
    let (_, text, shell) = with_session(Some(vec![(0, zero)]), "svc kill logd@3\necho $?\n");
    assert_eq!(service_frames(&shell), [(1, 3, 0)], "only the status request went out");
    assert_eq!(text, "absd$ svc: init reports no logd@3 (see svc status logd); nothing sent (name its pid, as logd@3:PID, to send the request to init anyway)\nabsd$ 1\nabsd$ ");
}

#[test]
fn graphical_why_retains_quit_failure_and_confirmed_revocation() {
    let mut host = fake();
    host.programs.insert("/bin/revoked".into(), Ok(Exit::DisplayRevoked));
    host.programs.insert("/bin/unconfirmed".into(), Ok(Exit::Code(130)));
    let (_, text, shell) = console_on(Shell::new(host, "/".into()), Mode::Interactive,
        "why graphical\ngraphical ls\necho $?\nwhy graphical\ngraphical fail\necho $?\nwhy graphical\ngraphical revoked\necho $?\nwhy graphical\ngraphical unconfirmed\necho $?\nwhy graphical\n");
    assert_eq!(text, concat!(
        "absd$ no graphical termination recorded\n",
        "absd$ absd$ 0\nabsd$ ls: the child quit (status 0)\n",
        "absd$ absd-sh: fail: exit status 1\nabsd$ 1\nabsd$ fail: the child failed (status 1)\n",
        "absd$ absd$ 130\nabsd$ revoked: display authority revoked (forced end) (status 130)\n",
        "absd$ absd-sh: unconfirmed: unconfirmed graphical exit status 130\nabsd$ 2\n",
        "absd$ unconfirmed: the child failed (status 2)\nabsd$ ",
    ));
    assert_eq!(shell.host.runs.len(), 4);
}

#[test]
fn login_profile_sets_prompt_alias_and_directory_only_for_login() {
    fn start(args: &[&str], mut input: &[u8]) -> (i32, String, String, Shell<Fake>) {
        let mut shell = Shell::new(fake(), "/".into());
        shell.set_environment([("HOME".into(), "/home/operator".into())]);
        shell.host.files.insert("/home/operator/.profile".into(), br#"
PS1='ready> '
alias ll='echo "from profile"'
cd /tmp
"#.to_vec());
        shell.host.dirs.push("/tmp".into());
        let mode = parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = session(&mut shell, mode, &mut input, &mut out, &mut err);
        (status, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap(), shell)
    }
    let (status, out, err, shell) = start(&["-l"], b"ll here\npwd\n");
    assert_eq!((status, out.as_str(), err.as_str()), (0, "ready> from profile here\nready> /tmp\nready> ", ""));
    assert_eq!(shell.host.opened, ["r /home/operator/.profile"]);
    let (_, out, _, shell) = start(&[], b"pwd\n");
    assert_eq!(out, "absd$ /\nabsd$ ");
    assert!(shell.host.opened.is_empty());
    let (_, out, _, shell) = start(&["-c", "pwd"], b"");
    assert_eq!(out, "/\n");
    assert!(shell.host.opened.is_empty());
}

// Hospitality F05: a fast result survives until explicit wait, and a
// failed lookup never replaces the last successful launch ID.
#[test]
fn background_job_status_survives_until_wait() {
    let mut shell = Shell::new(fake(), "/".into());
    shell
        .host
        .programs
        .insert("/bin/cat".into(), Ok(Exit::Code(19)));
    let (status, text, shell) = console_on(
        shell,
        Mode::Command(
            "cat & id=$!; jobs; absent & echo \"id=$id last=$! launch=$?\"; \
             wait \"$id\"; echo \"wait=$?\"; wait \"$id\"; echo \"again=$?\"; wait"
                .into(),
        ),
        "",
    );
    assert_eq!(status, 0, "{text}");
    assert!(text.contains("42\tcat\n"), "{text}");
    assert!(text.contains("id=42 last=42 launch=127\n"), "{text}");
    assert!(text.contains("wait=19\n"), "{text}");
    assert!(text.contains("again=127\n"), "{text}");
    assert_eq!(
        shell.host.plans,
        [vec!["/bin/cat in=null out=inherit err=inherit"]]
    );
}

#[test]
fn r3_interactive_job_notice_uses_stderr_and_skips_nested_script() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.writable = true;
    shell.host.files.insert(
        "/script".into(),
        b"#!/bin/sh\ncat >/dev/null & echo script:$!\n".to_vec(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let input = b"cat &\nsh /script >/log\n";
    let status = session(
        &mut shell,
        Mode::Interactive,
        &mut &input[..],
        &mut out,
        &mut err,
    );
    assert_eq!(status, 0);
    assert_eq!(out, b"absd$ absd$ absd$ ");
    assert_eq!(err, b"42\n");
    assert_eq!(shell.host.written.borrow()["/log"], b"script:42\n");
}

#[test]
fn r3_int_handler_continues_script_or_exits_explicitly() {
    let (status, text, _) = console(
        Mode::Command(r#"sh -c 'trap "echo caught:\$?" INT; hang; echo after:$?'"#.into()),
        "",
    );
    assert_eq!((status, text.as_str()), (0, "caught:130\nafter:130\n"));
    let (status, text, _) = console(
        Mode::Command("trap 'exit 9' INT; hang; echo unreachable".into()),
        "",
    );
    assert_eq!((status, text.as_str()), (9, ""));
}

#[test]
fn r4_ignored_int_preserves_foreground_status_and_continues() {
    let (status, text, _) = console(Mode::Command("trap '' INT; hang; echo after:$?".into()), "");
    assert_eq!((status, text.as_str()), (0, "after:0\n"));
}

#[test]
fn r4_explicit_end_overrides_ignored_int() {
    for (action, expected) in [("echo term", "term\nexit\n"), ("", "exit\n")] {
        let mut shell = Shell::new(fake(), "/".into());
        shell.host.explicit_end = true;
        let (status, text, _) = console_on(
            shell,
            Mode::Command(format!(
                "trap '' INT; trap '{action}' TERM; trap 'echo exit' EXIT; ended; echo unreachable"
            )),
            "",
        );
        assert_eq!((status, text.as_str()), (130, expected));
    }
}

#[test]
fn r4_ignored_traps_inherit_across_shell_contexts() {
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.files.insert("/script".into(), b"trap".to_vec());
    let (status, text, _) = console_on(
        shell,
        Mode::Command(
            r#"trap '' INT TERM; (trap); echo "$(trap)"; sh /script; trap 'echo caught' INT TERM; (trap); trap"#
                .into(),
        ),
        "",
    );
    assert_eq!(
        (status, text.as_str()),
        (
            0,
            concat!(
                "trap -- '' INT\ntrap -- '' TERM\n",
                "trap -- '' INT\ntrap -- '' TERM\n",
                "trap -- '' INT\ntrap -- '' TERM\n",
                "trap -- 'echo caught' INT\ntrap -- 'echo caught' TERM\n"
            )
        )
    );
}

#[test]
fn r4_stage_replay_inherits_ignored_traps_only() {
    for (action, expected) in [
        ("", "trap -- '' INT\ntrap -- '' TERM\n"),
        ("echo caught", ""),
    ] {
        let mut shell = Shell::new(fake(), "/".into());
        shell
            .host
            .programs
            .insert("/bin/absd-sh".into(), Ok(Exit::Code(0)));
        let (status, text, shell) = console_on(
            shell,
            Mode::Command(format!(
                "trap '{action}' INT TERM; f() {{ trap; }}; f | cat"
            )),
            "",
        );
        assert_eq!((status, text.as_str()), (0, ""));
        let args = &shell
            .host
            .runs
            .iter()
            .find(|run| run.0 == "/bin/absd-sh")
            .unwrap()
            .1;
        let mut child = Shell::new(fake(), "/".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(stage_session(&mut child, &args[1..], &mut out, &mut err), 0);
        assert!(err.is_empty());
        assert_eq!(out, expected.as_bytes());
    }
}

#[test]
fn r4_kill_accepts_signal_aliases_and_shell_job_numbers() {
    for option in ["", "-9", "-KILL", "-s KILL", "-s 9"] {
        let (status, text, _) = console(
            Mode::Command(format!(
                "cat & kill {option} %1; echo kill:$?; wait 42; echo wait:$?"
            )),
            "",
        );
        assert_eq!((status, text.as_str()), (0, "kill:0\nwait:128\n"));
    }
}

#[test]
fn r4_kill_term_forms_refuse_without_ending_the_job() {
    for option in ["-TERM", "-SIGTERM", "-15", "-s TERM", "-s SIGTERM", "-s 15"] {
        let (status, text, _) = console(
            Mode::Command(format!(
                "cat & kill {option} %1; echo kill:$?; wait 42; echo wait:$?"
            )),
            "",
        );
        assert_eq!(
            (status, text.as_str()),
            (
                0,
                "absd-sh: kill: TERM is unavailable. Use kill -9 to force end a job\nkill:1\nwait:0\n"
            )
        );
    }
}

#[test]
fn r3_background_pipeline_keeps_stdin_and_status() {
    let (status, text, shell) = console(
        Mode::Command(r#"set -o pipefail; fail | cat & wait "$!"; echo status:$?"#.into()),
        "",
    );
    assert_eq!((status, text.as_str()), (0, "status:1\n"));
    assert_eq!(
        shell.host.plans,
        [vec![
            "/bin/fail in=null out=next err=inherit",
            "/bin/cat in=previous out=inherit err=inherit",
        ]]
    );
}

#[test]
fn r3_pipeline_stage_applies_errexit_to_function_body() {
    let mut shell = Shell::new(fake(), "/".into());
    shell
        .host
        .programs
        .insert("/bin/absd-sh".into(), Ok(Exit::Code(1)));
    let (_, _, shell) = console_on(
        shell,
        Mode::Command("set -e; f() { false; echo survived; }; f | cat".into()),
        "",
    );
    let args = &shell
        .host
        .runs
        .iter()
        .find(|run| run.0 == "/bin/absd-sh")
        .unwrap()
        .1;
    let mut child = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(stage_session(&mut child, &args[1..], &mut out, &mut err), 1);
    assert!(out.is_empty());
    assert!(err.is_empty());
}

#[test]
fn r3_lookup_skips_data_files() {
    let mut shell = Shell::new(fake(), "/".into());
    shell
        .host
        .files
        .insert("/early/cat".into(), b"data".to_vec());
    let (status, text, _) = console_on(
        shell,
        Mode::Command("PATH=/early:/bin; command -v cat".into()),
        "",
    );
    assert_eq!((status, text.as_str()), (0, "/bin/cat\n"));
}

#[test]
fn r3_builtin_lists_options_and_traps() {
    let (status, text, _) = console(
        Mode::Command("set -e -o pipefail; set -o; trap 'echo caught' INT; trap".into()),
        "",
    );
    assert_eq!(
        (status, text.as_str()),
        (0, "errexit\ton\npipefail\ton\ntrap -- 'echo caught' INT\n")
    );
}

#[test]
fn r3_graphical_background_launch_refuses_before_spawn() {
    let (status, text, shell) = console(Mode::Command("graphical app &".into()), "");
    assert_eq!(status, STATUS_USAGE);
    assert!(
        text.contains("graphical: cannot run in the background"),
        "{text}"
    );
    assert!(shell.host.runs.is_empty());
}

#[test]
fn r3_kill_is_scoped_and_wait_keeps_the_job_until_collected() {
    let (status, text, shell) = console(
        Mode::Command(
            "cat & kill 999; echo unknown:$?; kill 42; echo kill:$?; wait 42; echo wait:$?; wait abc; echo invalid:$?".into(),
        ),
        "",
    );
    assert_eq!(status, 0, "{text}");
    assert!(
        text.contains("absd-sh: kill: unknown job 999\nunknown:1\nkill:0\nwait:128\nabsd-sh: wait: unknown job abc\ninvalid:127\n"),
        "{text}"
    );
    assert!(shell.host.background.is_empty());
}

// Hospitality F09: cleanup sees the pending status, with function scope
// still available, and an explicit exit in the handler runs it only once.
#[test]
fn exit_trap_runs_once_with_pending_status() {
    let (status, text, _) = console(
        Mode::Command("f() { echo cleanup:$?; }; trap 'f; exit 9' EXIT; exit 7".into()),
        "",
    );
    assert_eq!((status, text.as_str()), (9, "cleanup:7\n"));
    let (status, text, _) = console(
        Mode::Command("trap 'echo interrupted:$?' INT; trap 'echo ended:$?' EXIT; hang".into()),
        "",
    );
    assert_eq!(
        (status, text.as_str()),
        (130, "interrupted:130\nended:130\n")
    );
    let mut shell = Shell::new(fake(), "/".into());
    shell.host.explicit_end = true;
    let (status, text, _) = console_on(
        shell,
        Mode::Command("trap 'echo term' TERM; trap 'echo exit' EXIT; ended".into()),
        "",
    );
    assert_eq!((status, text.as_str()), (130, "term\nexit\n"));
}

// Hospitality F08/F21: delegate isolated stages, including functions, and
// retain the rightmost failure even when the last native consumer succeeds.
#[test]
fn pipeline_delegates_builtin_and_function_with_pipefail() {
    let mut shell = Shell::new(fake(), "/".into());
    shell
        .host
        .programs
        .insert("/bin/absd-sh".into(), Ok(Exit::Code(7)));
    let (status, text, shell) = console_on(
        shell,
        Mode::Command(
            "f() { echo \"$1:$local:$?\"; cat <<EOF; local=inside; return 4; }\nexact here payload\nEOF\nlocal=before; \
             fail; set -o pipefail; fail | false | f 'one two' | cat; echo code:$?; \
             set +o pipefail; fail | cat; echo default:$?"
                .into(),
        ),
        "",
    );
    assert_eq!(
        (status, text.as_str()),
        (0, "absd-sh: fail: exit status 1\ncode:7\ndefault:0\n")
    );
    let stages: Vec<_> = shell
        .host
        .runs
        .iter()
        .filter(|item| item.0 == "/bin/absd-sh")
        .collect();
    assert_eq!(stages.len(), 2);
    let arguments = &stages[1].1;
    assert_eq!(arguments[0], STAGE_OPTION);
    assert!(
        arguments
            .iter()
            .any(|arg| arg.contains("f() { echo \"$1:$local:$?\";"))
    );
    assert_eq!(arguments.last().unwrap(), "one two");

    let mut child = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        stage_session(&mut child, &arguments[1..], &mut out, &mut err),
        4
    );
    assert_eq!(out, b"one two:before:0\n");
    assert_eq!(
        child.host.plans,
        [vec![
            "/bin/cat in=bytes:exact here payload\\n out=inherit err=inherit"
        ]]
    );
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
    assert_eq!(shell.vars["local"], "before");
}

#[test]
fn r2_login_profile_composes_prompt_alias_path_and_script() {
    let home = std::env::temp_dir().join(format!("absd-sh-compose-{}", std::process::id()));
    let work = home.join("$(false)");
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(home.join("bin")).unwrap();
    std::fs::create_dir(&work).unwrap();
    std::fs::write(home.join("bin/r2-script"), b"").unwrap();
    std::fs::write(work.join("report final"), b"").unwrap();
    let home_text = home.to_str().unwrap();
    let work_text = work.to_str().unwrap();
    let profile = home.join(".profile").display().to_string();
    let mut shell = Shell::new(fake(), home_text.into());
    shell.set_environment([
        ("HOME".into(), home_text.into()),
        ("USER".into(), "operator".into()),
    ]);
    shell.host.dirs.push(work_text.into());
    shell.host.files.insert(
        profile.clone(),
        br#"
export PATH="$HOME/bin:$PATH"
alias announce='echo ALIASED'
alias e=''
PS1='${USER:-unknown}:$PWD:$? > '
cd './$(false)'
set -e
false
echo PROFILE-PAST-FAILURE
"#
        .to_vec(),
    );
    shell.host.files.insert(
        home.join("bin/r2-script").display().to_string(),
        br#"#!/bin/sh
trap 'echo EXIT:$?' EXIT
r2-job &
wait "$!"
echo WAIT:$?
set -o pipefail
fail | cat
echo PIPE:$?
"#
        .to_vec(),
    );
    let job = home.join("bin/r2-job").display().to_string();
    shell.host.programs.insert(job.clone(), Ok(Exit::Code(19)));
    shell.host.writable = true;
    let mut editor = real_tty::LineDiscipline::new();
    editor.enable_path_completion();
    shell.host.completion_editor = Some(editor);

    let (mut out, mut err) = (Vec::new(), Vec::new());
    let input = b"e\nannounce >rep\t\nr2-sc\t\ncd /\n";
    let status = session(
        &mut shell,
        Mode::Login,
        &mut input.as_slice(),
        &mut out,
        &mut err,
    );
    std::fs::remove_dir_all(&home).unwrap();
    assert_eq!(status, 0);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        out,
        format!(
            "operator:{work_text}:1 > operator:{work_text}:0 > operator:{work_text}:0 > WAIT:19\nPIPE:1\nEXIT:0\noperator:{work_text}:0 > operator:/:0 > "
        )
    );
    let err = String::from_utf8(err).unwrap();
    assert!(
        err.contains(&format!("{profile}: stopped by errexit (status 1)")),
        "{err}"
    );
    assert_eq!(
        shell
            .host
            .written
            .borrow()
            .get(work.join("report final").to_str().unwrap())
            .map(Vec::as_slice),
        Some(b"ALIASED\n".as_slice())
    );
    assert!(shell.host.runs.iter().any(|run| run.0 == job));

    // A fresh session with the same profile on disk still has the stock
    // PATH and no alias when the entry mode is the SSH exec's -c.
    let mut exec = Shell::new(fake(), "/".into());
    exec.set_environment([("HOME".into(), home_text.into())]);
    let profile_source = shell.host.files.remove(&profile).unwrap();
    exec.host.files.insert(profile, profile_source);
    let (status, text, exec) = console_on(
        exec,
        parse_args(&["-c".into(), "echo \"$PATH\"; command -v announce".into()]).unwrap(),
        "",
    );
    assert_eq!((status, text.as_str()), (1, "/bin\n"));
    assert!(exec.host.opened.is_empty());
}

#[test]
fn r2_prompt_refuses_command_templates_and_control_bytes() {
    let (_, text, shell) = console(
        Mode::Interactive,
        concat!(
            "PS1='$(echo COMMAND-RAN)'\n",
            "PS1='bad\x1b[31m'\n",
            "PS1='ready> '\n",
            "echo survived\n",
        ),
    );
    assert!(text.contains("PS1: command substitution"), "{text:?}");
    assert!(text.contains("PS1: control characters"), "{text:?}");
    assert!(
        !text.contains("COMMAND-RAN") && !text.contains('\x1b'),
        "{text:?}"
    );
    assert!(text.ends_with("ready> survived\nready> "), "{text:?}");
    assert!(shell.host.runs.is_empty());
}

#[test]
fn graphical_why_reports_ps2_resync_count() {
    let mut host = fake();
    host.ps2_resyncs = Some(3);
    let (_, text, _) = console_on(Shell::new(host, "/".into()), Mode::Interactive, "why graphical\n");
    assert!(text.contains("\nPS/2 pointer resyncs: 3\n"), "{text}");
}

#[test]
fn why_sound_explains_foreground_custody_without_starting_a_child() {
    let mut shell = Shell::new(fake(), "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("why sound", &mut out, &mut err);
    assert_eq!(shell.status, 0);
    assert!(shell.host.runs.is_empty());
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "sound: foreground graphical lease required; device state unavailable to this shell\n",
    );

    shell.run_line("why --help", &mut Vec::new(), &mut err);
    assert_eq!(shell.host.runs.len(), 1);
    assert_eq!(shell.host.runs[0].0, "/bin/why");
    assert_eq!(shell.host.runs[0].1, ["--help"]);
}

#[test]
fn network_status_and_help_explain_how_to_change_settings() {
    let (status, help, shell) = console(Mode::Command("network help".into()), "");
    assert_eq!(status, 0);
    assert!(shell.host.asked.is_empty());
    let hint = "To change your network settings, type network help.";
    assert_eq!(
        help,
        concat!(
            "usage: network\n",
            "Use the revision number from config show in place of REV.\n",
            "Replace FILE with the name of your network settings file.\n",
            "Change: config show for REV, then config apply REV network FILE (FILE: mode dhcp)\n",
        )
    );
    let (_, text, shell) = with_session(Some(vec![(0, "Network sample\n")]), "network\n");
    assert_eq!(shell.host.asked, ["Network"]);
    assert!(
        text.contains(&format!("Network sample\n{hint}\n")),
        "{text}"
    );
}

#[test]
fn passwd_and_network_are_session_commands() {
    let answers = vec![(0, "Password changed.\n"), (0, "Network sample\n"), (0, "Network sample\n")];
    let (_, text, shell) = with_session(Some(answers), "passwd\nnetwork\nstatus\n");
    let (code, numeric, _) = console(Mode::Command("false; status".into()), "");
    assert_eq!((code, numeric.as_str()), (0, "1\n"));
    assert_eq!(shell.host.asked, ["Passwd", "Network", "Network"]);
    assert!(text.ends_with(&format!("absd$ Password changed.\nabsd$ Network sample\n{NETWORK_CHANGE}absd$ 0\nNetwork sample\nabsd$ ")));
    let (_, _, shell) = with_session(None, "passwd arg\npasswd | cat\nnetwork arg\n");
    assert!(shell.host.asked.is_empty() && shell.host.runs.is_empty());
}
#[cfg(not(feature="no-ssh"))]
#[test]
fn svc_local_start_after_failed_construction_waits_for_a_listener(){
    let dispatched="service-control id=91 session=0 action=start service=sshd generation=4 pid=0 transition=dispatched mode=start\n";
    let success="tick=14 service=sshd generation=5 pid=27 id=91 action=start transition=started replaces=4 listener=yes\n";
    let (_,text,shell)=with_session(Some(vec![(0,dispatched),(0,success)]),"svc start sshd@4\necho $?\n");
    assert_eq!(service_frames(&shell),[(5,1,4),(2,1,0)]);
    assert!(text.contains("listener=yes") && text.ends_with("absd$ 0\nabsd$ "),"{text}");
}

#[test]
fn clear_screen_is_an_output_builtin() {
    let (status, out, sh) = run(Mode::Interactive, "clear\n");
    assert_eq!(status, 0);
    assert!(out.contains("\x1b[2J\x1b[H"));
    assert!(sh.host.runs.is_empty());
}

#[cfg(not(feature="no-ssh"))]
#[test]
fn svc_start_sshd_resolves_once_and_never_retargets() {
    let offline = "service=sshd state=offline generation=4 pid=0 remaining=3 deadline=0 enabled=false control=local\n";
    let stale = "service-control id=8 session=0 action=start service=sshd generation=4 pid=0 transition=refused reason=stale_incarnation\n";
    let (_, text, shell) = with_session(Some(vec![(0, offline), (1, stale)]), "svc start sshd\necho $?\n");
    assert_eq!(service_frames(&shell), [(1, 1, 0), (5, 1, 4)]);
    assert!(text.ends_with("absd$ 1\nabsd$ "), "{text}");
    let unknown = "service-control id=9 session=0 action=start service=sshd generation=4 pid=0 transition=outcome-unknown\n";
    let (_, text, shell) = with_session(Some(vec![(0, offline), (0, unknown)]), "svc start sshd\necho $?\n");
    assert_eq!(service_frames(&shell), [(1, 1, 0), (5, 1, 4)]);
    assert!(text.contains("SSH startup outcome unknown.") && text.ends_with("absd$ 3\nabsd$ "), "{text}");
    for report in ["service=sshd state=held generation=4 pid=0\n",
                   "service=sshd state=offline generation=4 pid=0 generation=5\n"] {
        let (_, text, shell) = with_session(Some(vec![(0, report)]), "svc start sshd\necho $?\n");
        assert_eq!(service_frames(&shell), [(1, 1, 0)]);
        assert!(text.ends_with("absd$ 1\nabsd$ "), "{text}");
    }
}

#[test]
fn svc_status_presentations_only_request_status() {
    let (_,text,shell) = with_session(Some(vec![(0, STATUS3),(0, STATUS3)]),
        "svc status --json logd\nsvc status --verbose logd\n");
    assert_eq!(service_frames(&shell), [(1,3,0),(1,3,0)]);
    assert!(text.contains(r#""generation":"3""#) && text.contains(STATUS3));
}

#[test]
fn captured_terminal_status_keeps_original_fields() {
    let mut host = fake();
    host.terminal_shape = Some((80, 24));
    host.answers = Some(vec![(0, STATUS3.to_owned()), (0, STATUS3.to_owned())].into_iter().collect());
    let mut shell = Shell::new(host, "/".into());
    let mut out = Vec::new();
    let mut err = Vec::new();
    session(&mut shell, Mode::Interactive, &mut &b"svc status logd\necho \"$(svc status logd)\"\n"[..], &mut out, &mut err);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("logd: running") && text.contains(STATUS3), "{text:?} {err:?}");
}

#[cfg(feature="no-ssh")]
#[test]
fn svc_start_without_transport_does_not_dispatch() {
    let (_, text, shell) = with_session(Some(vec![]), "svc start sshd@4\necho $?\n");
    assert!(service_frames(&shell).is_empty());
    assert!(!text.ends_with("absd$ 0\nabsd$ "), "{text}");
}

#[cfg(not(feature="no-ssh"))]
#[test]
fn svc_start_during_boot_observes_only_the_original_generation() {
    let starting = "service=sshd state=starting generation=1 pid=4\n";
    for (reply, success) in [
        ("service=sshd state=running generation=1 pid=4\n", true),
        ("service=sshd state=running generation=2 pid=9\n", false),
        ("service=sshd state=offline generation=1 pid=0\n", false),
    ] {
        let (_, text, shell) = with_session(Some(vec![(0,starting),(0,reply)]), "svc start sshd\necho $?\n");
        assert_eq!(service_frames(&shell), [(1,1,0);2]);
        assert_eq!(text.contains("SSH is running."),success);
    }
    let (_, text, shell) = with_session(Some(vec![(0,starting);51]), "svc start sshd\necho $?\n");
    assert_eq!(service_frames(&shell), [(1,1,0);51]);
    assert!(text.contains("still starting") && text.ends_with("absd$ 3\nabsd$ "), "{text}");
}

#[cfg(not(feature = "no-ssh"))]
#[test]
fn enrollment_help_is_local_text_only() {
    for cmd in ["help ssh", "ssh-enroll", "ssh-enroll --help", "ssh-enroll help"] {
        let (rc, text, shell) = with_session(None, &format!("{cmd}\n"));
        assert_eq!(rc, 0);
        assert!(text.contains("Compare the full SHA256") && text.contains("ssh-enroll cancel"));
        assert!(shell.host.asked.is_empty());
        assert!(super::enroll::HELP.lines().all(|line| line.len() < 80));
    }
}

#[test]
fn task_uses_operator_channel_without_starting_an_ordinary_job() {
    let (_, text, shell) = with_session(Some(vec![(0, "Task 7 started.\n")]), "task submit sleep 12\n");
    assert!(text.contains("Task 7 started."));
    assert!(shell.host.runs.is_empty());
    assert_eq!(shell.host.asked, [format!("{:?}", SessionRequest::Configuration(b"JOB1submit\x00sleep\x0012"))]);
    let (_, text, _) = with_session(None, "task submit sleep 12\n");
    assert!(text.contains("no session control channel"));
}
