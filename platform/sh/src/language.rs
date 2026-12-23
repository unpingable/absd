//! Native evaluation of the pinned upstream conch shell AST. No fork emulation.
use super::*;
use conch_parser::{
    ast as a,
    lexer::Lexer,
    parse::{DefaultParser, ParseError},
    token::Token,
};
use std::borrow::Cow;
use std::io::Read;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Trap {
    Exit,
    Int,
    Term,
}

impl Trap {
    fn name(self) -> &'static str {
        match self {
            Self::Exit => "EXIT",
            Self::Int => "INT",
            Self::Term => "TERM",
        }
    }

    fn parse(name: &str) -> Result<Self, String> {
        match name {
            "EXIT" | "0" => Ok(Self::Exit),
            "INT" | "SIGINT" | "2" => Ok(Self::Int),
            "TERM" | "SIGTERM" | "15" => Ok(Self::Term),
            _ => Err(format!(
                "trap: unsupported event {name}; use EXIT, INT or TERM"
            )),
        }
    }
}

type SourceFunctions = Rc<BTreeMap<usize, String>>;

#[derive(Debug)]
pub(super) struct Program {
    commands: Vec<a::TopLevelCommand<String>>,
    functions: SourceFunctions,
}

#[derive(Clone)]
pub(super) struct Function {
    body: Rc<a::DefaultCompoundCommand>,
    source: SourceFunctions,
}

type Word = a::TopLevelWord<String>;

#[derive(Clone)]
pub(super) struct Alias {
    text: String,
    words: Vec<Word>,
}

impl Alias {
    fn parse(text: &str) -> Result<Self, String> {
        let refused = || "alias: replacement must be one simple command and its arguments".to_string();
        if text.len() > 4096 { return Err("alias: replacement exceeds 4096 bytes".into()); }
        if text.is_empty() {
            return Ok(Self {
                text: String::new(),
                words: Vec::new(),
            });
        }
        let mut parser = DefaultParser::new(Lexer::new(text.chars()));
        let a::PipeableCommand::Simple(command) = parser.simple_command().map_err(|_| refused())?
            else { return Err(refused()); };
        parser.skip_whitespace();
        if parser.pos().byte != text.len() || !command.redirects_or_env_vars.is_empty() {
            return Err(refused());
        }
        let words = command.redirects_or_cmd_words.into_iter().map(|item| match item {
            a::RedirectOrCmdWord::CmdWord(word) => Ok(word),
            a::RedirectOrCmdWord::Redirect(_) => Err(refused()),
        }).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { text: text.into(), words })
    }

    fn definition(&self, name: &str) -> String {
        format!("{name}='{}'", self.text.replace('\'', "'\\''"))
    }
}

// Only an unquoted literal command word can name an alias.
fn alias_name(word: &Word) -> Option<String> {
    let literal = |part: &a::DefaultWord| match part {
        a::Word::Simple(a::SimpleWord::Literal(name)) => Some(name.clone()),
        _ => None,
    };
    match &word.0 {
        a::ComplexWord::Single(part) => literal(part),
        a::ComplexWord::Concat(parts) => parts.iter().map(literal).collect::<Option<String>>(),
    }
}

#[cfg(test)]
std::thread_local! {
    pub(super) static CONTINUATION_PARSE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn parse_program(source: &str) -> Result<Program, String> {
    if source.len() > MAX_SCRIPT_BYTES {
        return Err("script exceeds 1 MiB".into());
    }
    let mut parser = DefaultParser::new(Lexer::new(source.chars()));
    parser.track_functions(|command| {
        let a::PipeableCommand::FunctionDef(_, body) = command else {
            unreachable!()
        };
        Rc::as_ptr(body) as usize
    });
    let mut commands = Vec::new();
    while let Some(command) = parser.complete_command().map_err(|e| e.to_string())? {
        commands.push(command);
    }
    validate_program(&commands, &BTreeSet::new(), 0, true)?;
    let functions = parser
        .take_function_sources()
        .into_iter()
        .filter_map(|(id, spans)| {
            let mut definition = source.get(spans.declaration)?.trim_end().to_string();
            definition.push('\n');
            for heredoc in spans.trailing_heredocs {
                definition.push_str(source.get(heredoc)?);
                if !definition.ends_with('\n') {
                    definition.push('\n');
                }
            }
            Some((id, definition))
        })
        .collect();
    Ok(Program {
        commands,
        functions: Rc::new(functions),
    })
}

pub(super) enum Continuation {
    Complete,
    LineJoin,
    Syntax,
    SingleQuote,
    Heredoc(HeredocDelimiter),
}

impl Continuation {
    pub(super) fn may_finish(&self, line: &str) -> bool {
        match self {
            // Only an apostrophe ends the parser's open single quote. The
            // complete input still goes through the parser before execution.
            Self::SingleQuote => line.contains('\''),
            Self::Heredoc(delimiter) => delimiter.may_finish(line),
            Self::Complete | Self::LineJoin | Self::Syntax => true,
        }
    }
}

/// The normalized delimiter comes from the parser, including its tab mode.
/// A conservative reparse hint; only the parser decides delimiter recognition.
pub(super) struct HeredocDelimiter {
    word: String,
    strip_tabs: bool,
    joined_tail: bool,
}
impl HeredocDelimiter {
    fn may_finish(&self, line: &str) -> bool {
        // A delimiter may be split across physical lines. Reparse at joins
        // and after a possible joined tail; quoted/even-slash cases may cause
        // an extra parse but cannot decide completion without the parser.
        if self.joined_tail || line.contains("\\\n") || line.ends_with('\\') {
            return true;
        }
        // A private input record may contain many physical lines, including
        // the delimiter followed by another command. The parser remains the
        // authority; this scan only decides when it must run again.
        line.split_inclusive('\n').any(|line| {
            let line = line.strip_suffix('\n').unwrap_or(line);
            let line = if self.strip_tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            line == self.word
        })
    }
}

/// An unmatched opener reports its opener, not the stopping position. Use
/// the parser's actual cursor to distinguish EOF from a bad middle token.
fn classify(source: &str, joins: &mut Vec<usize>) -> Continuation {
    #[cfg(test)]
    CONTINUATION_PARSE_CALLS.with(|count| count.set(count.get() + 1));
    let mut parser = DefaultParser::new(Lexer::new(source.chars()));
    if source.contains("\\\n") {
        parser.track_line_joins();
    }
    let state = loop {
        match parser.complete_command() {
            Ok(Some(_)) => {}
            Ok(None) => break Continuation::Complete,
            Err(error) => {
                // An escape can split a token required by the grammar, such
                // as the name or operator inside a parameter substitution.
                if let ParseError::BadSubst(Token::Backslash, pos)
                | ParseError::Unexpected(Token::Backslash, pos) = error
                    && source.get(pos.byte..pos.byte + 2) == Some("\\\n")
                {
                    joins.push(pos.byte);
                }
                if parser.pos().byte < source.trim_end().len() {
                    break Continuation::Complete;
                }
                break match error {
                    ParseError::UnterminatedHeredoc(word, _, strip_tabs) => {
                        Continuation::Heredoc(HeredocDelimiter {
                            word,
                            strip_tabs,
                            joined_tail: source.ends_with("\\\n") || source.ends_with('\\'),
                        })
                    }
                    ParseError::Unmatched(Token::SingleQuote, _) => Continuation::SingleQuote,
                    ParseError::UnexpectedEOF
                    | ParseError::Unmatched(..)
                    | ParseError::IncompleteCmd(..) => Continuation::Syntax,
                    _ => Continuation::Complete,
                };
            }
        }
    };
    joins.extend_from_slice(parser.line_joins());
    state
}

/// The parser locates active escapes. Remove them from interactive source
/// before lexing it again so split names and operators become single tokens.
/// Keep the admitted source intact for byte accounting and cancellation.
pub(super) fn interactive_source(source: &str) -> (Continuation, Cow<'_, str>) {
    let mut text = Cow::Borrowed(source);
    let mut joins = Vec::new();
    loop {
        let state = classify(&text, &mut joins);
        // Buffered subparses can visit tokens out of source order.
        joins.sort_unstable();
        joins.dedup();
        joins.retain(|&pos| text.get(pos..pos + 2) == Some("\\\n"));
        // Joining a substitution opener or a heredoc operator can change
        // which *later* pairs are in literal text. Let the parser see that
        // opener before trusting its classification of the following pairs.
        if let Some(index) = joins
            .iter()
            .position(|&pos| matches!(text.as_bytes()[..pos].last(), Some(b'$' | b'<')))
        {
            joins.truncate(index + 1);
        }
        if joins.is_empty() {
            return (state, text);
        }
        if joins.last() == Some(&(text.len() - 2)) {
            return (Continuation::LineJoin, text);
        }
        let mut joined = String::with_capacity(text.len() - joins.len() * 2);
        let mut start = 0;
        for pos in joins.drain(..) {
            joined.push_str(&text[start..pos]);
            start = pos + 2;
        }
        joined.push_str(&text[start..]);
        text = Cow::Owned(joined);
    }
}

#[cfg(test)]
pub(super) fn incomplete(source: &str) -> bool {
    !matches!(interactive_source(source).0, Continuation::Complete)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReturnScope {
    Outside,
    Active,
    Returning,
}

#[derive(Clone)]
struct State {
    cwd: String,
    vars: BTreeMap<String, String>,
    exported: BTreeSet<String>,
    positional: Vec<String>,
    functions: BTreeMap<String, Function>,
    aliases: BTreeMap<String, Alias>,
    loop_control: Option<bool>,
    loop_depth: usize,
    return_scope: ReturnScope,
    errexit: bool,
    exited_on_error: bool,
    pipefail: bool,
    traps: BTreeMap<Trap, String>,
}

impl<H: Host> Shell<H> {
    /// Startup environment is explicit; local assignments stay private until exported.
    pub fn set_environment(&mut self, env: impl IntoIterator<Item = (String, String)>) {
        for (key, value) in env {
            self.exported.insert(key.clone());
            self.vars.insert(key, value);
        }
    }
    pub(super) fn login_profile(&mut self, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        let home = self.vars.get("HOME").map_or("/", String::as_str);
        let path = resolve(&resolve(&self.cwd, home), ".profile");
        let mut source = match self.host.open_read(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Flow::Continue,
            Err(error) => {
                let _ = writeln!(err, "absd-sh: {path}: {error}");
                return Flow::Continue;
            }
        };
        let errexit = self.errexit;
        self.exited_on_error = false;
        let result = read_source(&mut source)
            .and_then(|text| parse_program(&text))
            .and_then(|program| {
                self.with_return_scope(|shell| shell.eval_parsed(&program, out, err))
            });
        let exited_on_error = std::mem::take(&mut self.exited_on_error);
        match result {
            Ok(Flow::Exit(code)) if exited_on_error => {
                self.errexit = errexit;
                let _ = writeln!(err, "absd-sh: {path}: stopped by errexit (status {code})");
                Flow::Continue
            }
            Ok(flow) => flow,
            Err(error) => {
                let _ = writeln!(err, "absd-sh: {path}: {error}");
                Flow::Continue
            }
        }
    }

    pub fn set_positional(&mut self, args: Vec<String>) {
        self.positional = args;
    }
    fn save(&self) -> State {
        State {
            cwd: self.cwd.clone(),
            vars: self.vars.clone(),
            exported: self.exported.clone(),
            positional: self.positional.clone(),
            functions: self.functions.clone(),
            aliases: self.aliases.clone(),
            loop_control: self.loop_control,
            loop_depth: self.loop_depth,
            return_scope: self.return_scope,
            errexit: self.errexit,
            exited_on_error: self.exited_on_error,
            pipefail: self.pipefail,
            traps: self.traps.clone(),
        }
    }
    fn restore(&mut self, state: State) {
        self.cwd = state.cwd;
        self.vars = state.vars;
        self.exported = state.exported;
        self.positional = state.positional;
        self.functions = state.functions;
        self.aliases = state.aliases;
        self.loop_control = state.loop_control;
        self.loop_depth = state.loop_depth;
        self.return_scope = state.return_scope;
        self.errexit = state.errexit;
        self.exited_on_error = state.exited_on_error;
        self.pipefail = state.pipefail;
        self.traps = state.traps;
        self.sync_interrupt_disposition();
    }
    fn interrupt_disposition(&self) -> InterruptDisposition {
        match self.traps.get(&Trap::Int) {
            Some(action) if action.is_empty() => InterruptDisposition::Ignored,
            Some(_) => InterruptDisposition::Trapped,
            None => InterruptDisposition::Default,
        }
    }
    fn sync_interrupt_disposition(&mut self) {
        self.host
            .set_interrupt_disposition(self.interrupt_disposition());
    }
    fn inherit_child_traps(&mut self) {
        self.traps
            .retain(|event, action| *event != Trap::Exit && action.is_empty());
        self.sync_interrupt_disposition();
    }
    fn with_fresh_loop_context<T>(&mut self, body: impl FnOnce(&mut Self) -> T) -> T {
        let control = self.loop_control.take();
        let depth = std::mem::replace(&mut self.loop_depth, 0);
        let result = body(self);
        self.loop_control = control;
        self.loop_depth = depth;
        result
    }
    fn with_return_scope<T>(&mut self, body: impl FnOnce(&mut Self) -> T) -> T {
        let caller = std::mem::replace(&mut self.return_scope, ReturnScope::Active);
        let result = body(self);
        self.return_scope = caller;
        result
    }
    fn stopped(&self, flow: Flow) -> bool {
        flow != Flow::Continue
            || self.return_scope == ReturnScope::Returning
            || self.loop_control.is_some()
            || self.halted
            || (self.host.ended() && !self.handling_trap)
    }
    fn run_trap(&mut self, signal: Trap, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        let Some(action) = self.traps.get(&signal).cloned() else {
            return Flow::Continue;
        };
        if signal == Trap::Exit {
            self.traps.remove(&signal);
        }
        let status = self.status;
        let halted = std::mem::take(&mut self.halted);
        let steps = std::mem::take(&mut self.steps);
        let handling = std::mem::replace(&mut self.handling_trap, true);
        let previous = self.errexit_suppressed;
        self.errexit_suppressed += 1;
        let flow = self.eval_text(&action, out, err);
        self.errexit_suppressed = previous;
        self.handling_trap = handling;
        self.steps = steps;
        self.halted |= halted;
        self.status = status;
        flow
    }

    pub(super) fn handle_interrupt(&mut self, out: &mut dyn Write, err: &mut dyn Write) -> Flow {
        let disposition = self.interrupt_disposition();
        if disposition == InterruptDisposition::Ignored {
            return Flow::Continue;
        }
        self.status = STATUS_INTERRUPTED;
        if disposition == InterruptDisposition::Trapped && !self.handling_trap {
            self.host.discard_pending_input();
            let _ = self.host.prompt_cancelled();
            if !self.host.ended() {
                self.halted = false;
                let flow = self.run_trap(Trap::Int, out, err);
                self.status_ignored = true;
                return flow;
            }
        }
        Flow::Continue
    }

    pub(super) fn finish_trap(
        &mut self,
        signal: Trap,
        status: i32,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        self.status = status;
        match self.run_trap(signal, out, err) {
            Flow::Continue => status,
            Flow::Exit(code) => code,
        }
    }

    pub(super) fn eval_parsed(
        &mut self,
        program: &Program,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let previous = std::mem::replace(&mut self.function_source, program.functions.clone());
        let result = self.eval_program(&program.commands, out, err);
        self.function_source = previous;
        result
    }

    pub(super) fn eval_program(
        &mut self,
        program: &[a::TopLevelCommand<String>],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let allow_jobs = !matches!(self.output_context[0].as_ref(), Destination::Capture(_));
        validate_program(
            program,
            &self.functions.keys().cloned().collect(),
            0,
            allow_jobs,
        )?;
        self.depth += 1;
        if self.depth > 64 {
            self.depth -= 1;
            return Err("shell nesting exceeds 64 levels".into());
        }
        let result = self.eval_program_inner(program, out, err);
        self.depth -= 1;
        result
    }
    fn eval_program_inner(
        &mut self,
        program: &[a::TopLevelCommand<String>],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        for command in program {
            self.steps += 1;
            if self.steps > 100_000 {
                return Err("execution step limit (100000) exceeded".into());
            }
            if !self.handling_trap {
                let interrupted = self.host.interrupted();
                if self.host.ended() {
                    self.status = STATUS_INTERRUPTED;
                    self.halted = true;
                    return Ok(Flow::Continue);
                }
                if interrupted {
                    self.halted = true;
                    let flow = self.handle_interrupt(out, err);
                    if self.stopped(flow) {
                        return Ok(flow);
                    }
                }
            }
            let list = match &command.0 {
                a::Command::Job(list) => {
                    self.eval_job(list, out, err)?;
                    let flow =
                        if self.halted && !self.host.ended() && self.interrupt_disposition() == InterruptDisposition::Trapped
                        {
                            self.handle_interrupt(out, err)
                        } else {
                            Flow::Continue
                        };
                    if self.stopped(flow) {
                        return Ok(flow);
                    }
                    continue;
                }
                a::Command::List(list) => list,
            };
            let mut flow = self.with_status_reporting(list.rest.is_empty(), |shell| {
                shell.eval_listable(&list.first, out, err)
            })?;
            if self.stopped(flow) {
                return Ok(flow);
            }
            for (index, item) in list.rest.iter().enumerate() {
                let next = match item {
                    a::AndOr::And(cmd) if self.status == 0 => Some(cmd),
                    a::AndOr::Or(cmd) if self.status != 0 => Some(cmd),
                    _ => None,
                };
                if let Some(cmd) = next {
                    flow = self.with_status_reporting(index + 1 == list.rest.len(), |shell| {
                        shell.eval_listable(cmd, out, err)
                    })?;
                }
                if self.stopped(flow) {
                    return Ok(flow);
                }
            }
        }
        Ok(Flow::Continue)
    }
    fn eval_job(
        &mut self,
        list: &a::DefaultAndOrList,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<(), String> {
        let state = self.save();
        let result: Result<_, String> = (|| {
            let stages = if let a::ListableCommand::Single(a::PipeableCommand::Simple(simple)) =
                &list.first
            {
                let (command, assignments) = self.expand_command(simple, err)?;
                for (key, value) in assignments {
                    self.exported.insert(key.clone());
                    self.vars.insert(key, value);
                }
                vec![self.prepare_stage(command, false, true)?]
            } else if let a::ListableCommand::Pipe(false, commands) = &list.first {
                self.prepare_pipeline(commands, true, err)?
            } else {
                return Err(BACKGROUND_SYNTAX.into());
            };
            if self.halted {
                return Ok((STATUS_INTERRUPTED, true));
            }
            Ok(self.pipeline_with(stages, out, err, false, false, true))
        })();
        self.restore(state);
        let (status, interrupted) = result?;
        self.status = status;
        self.halted |= interrupted || self.host.ended();
        Ok(())
    }

    fn prepare_pipeline(
        &mut self,
        commands: &[a::DefaultPipeableCommand],
        background: bool,
        err: &mut dyn Write,
    ) -> Result<Vec<Command>, String> {
        let mut stages = Vec::with_capacity(commands.len());
        for command in commands {
            let a::PipeableCommand::Simple(simple) = command else {
                return Err("compound commands in pipelines are not supported".into());
            };
            let (command, assignments) = self.expand_command(simple, err)?;
            if !assignments.is_empty() {
                return Err(
                    "command-local assignments in pipelines are not supported; export first".into(),
                );
            }
            if !stages.is_empty() && command.stdin.is_some() {
                return Err("input cannot come from both a file and a pipe".into());
            }
            stages.push(self.prepare_stage(
                command,
                !background && stages.is_empty(),
                background,
            )?);
        }
        Ok(stages)
    }

    fn prepare_stage(
        &mut self,
        mut command: Command,
        head: bool,
        background: bool,
    ) -> Result<Command, String> {
        let Some(name) = command.words.first().cloned() else {
            return Err("a pipeline or background stage requires a command name".into());
        };
        if unsupported_builtin(&name) {
            return Err(format!("unsupported builtin `{name}`"));
        }
        let function = self.functions.contains_key(&name);
        let native_ps = name == "ps" && command.words.len() > 1;
        let inline_head = head
            && command.stdin.is_none()
            && command.redirects.is_empty()
            && is_output_builtin(&name);
        if !function
            && !native_ps
            && (matches!(
                name.as_str(),
                "jobs" | "wait" | "kill" | "shutdown" | "reboot" | "passwd" | "network" | "clock" | "config" | "svc"
            ) || (cfg!(not(feature="no-ssh")) && name=="ssh-enroll") || matches!(name.as_str(), "ps" | "authpath" | "lastcrash") && !inline_head)
        {
            let reason = if background {
                "requires the foreground shell"
            } else {
                "cannot run in a pipeline"
            };
            return Err(format!("{name}: {reason}"));
        }
        if !function && (native_ps || inline_head) {
            return Ok(command);
        }
        if !function && !language_builtin(&name) && !is_builtin(&name) {
            // The ABSD image loader accepts native executables. A visible
            // shell script needs the same interpreter as a standalone one.
            if background
                && !matches!(name.as_str(), "ro" | "nofs" | "net" | "access")
                && let Ok(path) = self.locate(&name, command.default_path)
                && path != "/bin/https-document"
                && let Ok(mut file) = self.host.open_read(&path)
            {
                let mut marker = [0; 2];
                if file.read_exact(&mut marker).is_ok() && marker == *b"#!" {
                    command.words[0] = if name.contains('/') {
                        name.clone()
                    } else {
                        path
                    };
                    command.words.insert(0, "/bin/absd-sh".into());
                    command.stage_label = Some(name);
                }
            }
            return Ok(command);
        }

        let mut source = String::new();
        for name in ["HOME", "PATH", "PWD"] {
            if !self.vars.contains_key(name) {
                source.push_str(&format!("'unset' {name}\n"));
            }
        }
        for (name, value) in &self.vars {
            if valid_name(name) && !self.exported.contains(name) {
                source.push_str(&format!("{name}={}\n", quote(value)));
            }
        }
        for (name, alias) in &self.aliases {
            source.push_str(&format!("'alias' {}\n", alias.definition(name)));
        }
        for (event, action) in &self.traps {
            if *event != Trap::Exit && action.is_empty() {
                source.push_str(&format!("'trap' '' {}\n", event.name()));
            }
        }
        if self.pipefail {
            source.push_str("'set' -o pipefail\n");
        }
        if self.errexit && self.errexit_suppressed == 0 {
            source.push_str("'set' -e\n");
        }
        for (name, function) in &self.functions {
            let key = Rc::as_ptr(&function.body) as usize;
            let definition = function
                .source
                .get(&key)
                .ok_or_else(|| format!("{name}: no replayable function source"))?;
            let parsed = parse_program(definition)?;
            if !matches!(parsed.commands.as_slice(), [a::TopLevelCommand(a::Command::List(list))]
                if list.rest.is_empty() && matches!(&list.first,
                    a::ListableCommand::Single(a::PipeableCommand::FunctionDef(parsed_name, parsed_body))
                    if parsed_name == name && parsed_body == &function.body))
            {
                return Err(format!(
                    "{name}: function source did not replay the definition"
                ));
            }
            source.push_str(definition);
            if source.len() > MAX_SCRIPT_BYTES {
                return Err("pipeline shell source exceeds 1 MiB".into());
            }
        }
        if source.len() > MAX_SCRIPT_BYTES {
            return Err("pipeline shell source exceeds 1 MiB".into());
        }
        let mut words = vec![
            "/bin/absd-sh".into(),
            STAGE_OPTION.into(),
            self.status.to_string(),
            source,
            self.positional.len().to_string(),
        ];
        words.extend(self.positional.iter().cloned());
        words.append(&mut command.words);
        command.words = words;
        command.stage_label = Some(name);
        Ok(command)
    }

    // All callers identify a tested-status context: reporting and errexit use
    // separate state, since a fresh nested shell resets only errexit suppression.
    fn with_status_reporting<T>(&mut self, enabled: bool, body: impl FnOnce(&mut Self) -> T) -> T {
        let previous = self.report_native_status;
        self.report_native_status = previous && enabled;
        let suppression = self.errexit_suppressed;
        if !enabled { self.errexit_suppressed += 1; }
        let result = body(self);
        self.report_native_status = previous;
        self.errexit_suppressed = suppression;
        result
    }
    fn eval_listable(
        &mut self,
        command: &a::DefaultListableCommand,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let report = !matches!(command, a::ListableCommand::Pipe(true, _));
        self.with_status_reporting(report, |shell| {
            let mut flow = shell.eval_listable_inner(command, out, err)?;
            if flow == Flow::Continue
                && shell.halted
                && !shell.host.ended()
                && shell.interrupt_disposition() == InterruptDisposition::Trapped
            {
                flow = shell.handle_interrupt(out, err);
            }
            if shell.status != 0 && shell.errexit_suppressed != 0 {
                shell.status_ignored = true;
            }
            if flow == Flow::Continue
                && shell.return_scope != ReturnScope::Returning
                && shell.errexit
                && shell.errexit_suppressed == 0
                && shell.status != 0
                && !shell.status_ignored
                && !shell.halted
            {
                shell.exited_on_error = true;
                return Ok(Flow::Exit(shell.status));
            }
            Ok(flow)
        })
    }
    fn eval_listable_inner(
        &mut self,
        command: &a::DefaultListableCommand,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        match command {
            a::ListableCommand::Single(command) => self.eval_pipeable(command, out, err),
            a::ListableCommand::Pipe(negate, commands) => {
                let flow = if commands.len() == 1 {
                    self.eval_pipeable(&commands[0], out, err)?
                } else {
                    let saved = self.save();
                    let result: Result<Flow, String> = (|| {
                        let expanded = self.prepare_pipeline(commands, false, err)?;
                        if self.halted {
                            return Ok(Flow::Continue);
                        }
                        Ok(self.execute(expanded, out, err))
                    })();
                    self.restore(saved);
                    self.status_ignored = false;
                    result?
                };
                // A return transfers control before the pipeline can test its status.
                if *negate && self.return_scope != ReturnScope::Returning {
                    self.status = i32::from(self.status == 0);
                }
                Ok(flow)
            }
        }
    }
    fn eval_pipeable(
        &mut self,
        command: &a::DefaultPipeableCommand,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        match command {
            a::PipeableCommand::Simple(simple) => self.eval_simple(simple, out, err),
            a::PipeableCommand::Compound(compound) => self.eval_compound(compound, out, err),
            a::PipeableCommand::FunctionDef(name, body) => {
                self.functions.insert(
                    name.clone(),
                    Function {
                        body: body.clone(),
                        source: self.function_source.clone(),
                    },
                );
                self.status = 0;
                Ok(Flow::Continue)
            }
        }
    }
    fn eval_compound(
        &mut self,
        command: &a::DefaultCompoundCommand,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        if !command.io.is_empty() {
            let mut redirects = Command::default();
            for redirect in &command.io {
                self.expand_redirect(&mut redirects, redirect, err)?;
            }
            let mut plain = command.clone();
            plain.io.clear();
            return self.with_redirects(&redirects, out, err, |shell, out, err| {
                shell.eval_compound(&plain, out, err)
            });
        }
        use a::CompoundCommandKind::*;
        match &command.kind {
            Brace(body) => self.eval_program(body, out, err),
            Subshell(body) => {
                let state = self.save();
                self.inherit_child_traps();
                let result =
                    self.with_fresh_loop_context(|shell| shell.eval_program(body, out, err));
                if let Ok(flow) = result {
                    let code = if let Flow::Exit(code) = flow {
                        code
                    } else {
                        self.status
                    };
                    self.status = self.finish_trap(Trap::Exit, code, out, err);
                }
                self.restore(state);
                // A subshell failure is a new eligible pipeline result.
                self.status_ignored = false;
                result.map(|_| Flow::Continue)
            }
            If {
                conditionals,
                else_branch,
            } => {
                for branch in conditionals {
                    let flow = self.with_status_reporting(false, |shell| {
                        shell.eval_program(&branch.guard, out, err)
                    })?;
                    if self.stopped(flow) {
                        return Ok(flow);
                    }
                    if self.status == 0 {
                        return self.eval_program(&branch.body, out, err);
                    }
                }
                if let Some(body) = else_branch {
                    self.eval_program(body, out, err)
                } else {
                    self.status = 0;
                    Ok(Flow::Continue)
                }
            }
            For { var, words, body } => {
                let mut values = Vec::new();
                if let Some(words) = words {
                    for word in words {
                        values.extend(self.expand_word(word, true, err)?);
                    }
                } else {
                    values.extend(self.positional.iter().skip(1).cloned());
                }
                if values.is_empty() {
                    self.status = 0;
                    return Ok(Flow::Continue);
                }
                self.loop_depth += 1;
                let result = (|| {
                    for value in values {
                        self.vars.insert(var.clone(), value);
                        let flow = self.eval_program(body, out, err)?;
                        let control = self.loop_control.take();
                        if self.stopped(flow) || control == Some(true) {
                            return Ok(flow);
                        }
                    }
                    Ok(Flow::Continue)
                })();
                self.loop_depth -= 1;
                result
            }
            While(pair) | Until(pair) => {
                let until = matches!(&command.kind, Until(_));
                self.loop_depth += 1;
                let result = (|| {
                    let mut status = 0;
                    let mut ignored = false;
                    loop {
                        let flow = self.with_status_reporting(false, |shell| {
                            shell.eval_program(&pair.guard, out, err)
                        })?;
                        let control = self.loop_control.take();
                        if self.stopped(flow) {
                            return Ok(flow);
                        }
                        if (self.status == 0) == until {
                            self.status = status;
                            self.status_ignored = ignored;
                            return Ok(Flow::Continue);
                        }
                        match control {
                            Some(true) => return Ok(flow),
                            Some(false) => continue,
                            None => {}
                        }
                        let flow = self.eval_program(&pair.body, out, err)?;
                        status = self.status;
                        ignored = self.status_ignored;
                        let control = self.loop_control.take();
                        if self.stopped(flow) || control == Some(true) {
                            return Ok(flow);
                        }
                    }
                })();
                self.loop_depth -= 1;
                result
            }
            Case { word, arms } => {
                let value = self.expand_word(word, false, err)?.join("");
                for arm in arms {
                    for pattern in &arm.patterns {
                        let pattern = self
                            .expand_word_internal(pattern, false, true, true, err)?
                            .join("");
                        if glob::Pattern::new(&pattern)
                            .map_err(|e| e.to_string())?
                            .matches(&value)
                        {
                            return self.eval_program(&arm.body, out, err);
                        }
                    }
                }
                self.status = 0;
                Ok(Flow::Continue)
            }
        }
    }
    fn expand_alias(&self, word: &Word) -> Result<Option<Vec<Word>>, String> {
        if self.aliases.is_empty() { return Ok(None); }
        let Some(name) = alias_name(word) else { return Ok(None); };
        let Some(alias) = self.aliases.get(&name) else { return Ok(None); };
        let mut seen = BTreeSet::from([name]);
        let mut words = alias.words.clone();
        while let Some(name) = words.first().and_then(alias_name) {
            let Some(alias) = self.aliases.get(&name) else { break; };
            if !seen.insert(name) { break; }
            let replacement_len = words.len() - 1 + alias.words.len();
            if seen.len() > 64 || replacement_len > 4096 {
                return Err("alias expansion exceeds its limit".into());
            }
            words.splice(..1, alias.words.iter().cloned());
        }
        Ok(Some(words))
    }

    fn expand_command(
        &mut self,
        command: &a::DefaultSimpleCommand,
        err: &mut dyn Write,
    ) -> Result<(Command, Vec<(String, String)>), String> {
        let mut cmd = Command::default();
        let mut assignments = Vec::new();
        self.substitution_status = None;
        let mut previous = BTreeMap::new();
        let prefix: Result<(), String> = (|| {
            for item in &command.redirects_or_env_vars {
                match item {
                    a::RedirectOrEnvVar::EnvVar(name, value) => {
                        let value = match value {
                            Some(w) => self.expand_word(w, false, err)?.join(""),
                            None => String::new(),
                        };
                        previous
                            .entry(name.clone())
                            .or_insert_with(|| self.vars.get(name).cloned());
                        self.vars.insert(name.clone(), value.clone());
                        assignments.push((name.clone(), value));
                    }
                    a::RedirectOrEnvVar::Redirect(r) => self.expand_redirect(&mut cmd, r, err)?,
                }
            }
            Ok(())
        })();
        for (key, value) in previous {
            match value {
                Some(value) => {
                    self.vars.insert(key, value);
                }
                None => {
                    self.vars.remove(&key);
                }
            }
        }
        prefix?;
        let mut command_word = true;
        for item in &command.redirects_or_cmd_words {
            match item {
                a::RedirectOrCmdWord::CmdWord(word) => {
                    let aliases = if command_word { self.expand_alias(word)? } else { None };
                    command_word = false;
                    for word in aliases.as_deref().unwrap_or(std::slice::from_ref(word)) {
                        let split = !matches!(cmd.words.first().map(String::as_str), Some("export" | "alias"));
                        cmd.words.extend(self.expand_word(word, split, err)?);
                    }
                }
                a::RedirectOrCmdWord::Redirect(r) => self.expand_redirect(&mut cmd, r, err)?,
            }
        }
        Ok((cmd, assignments))
    }
    fn expand_redirect(
        &mut self,
        cmd: &mut Command,
        redirect: &a::DefaultRedirect,
        err: &mut dyn Write,
    ) -> Result<(), String> {
        use a::Redirect::*;
        if let Heredoc(fd, word) = redirect {
            if fd.unwrap_or(0) != 0 || cmd.stdin.is_some() {
                return Err("unsupported descriptor or duplicate input redirection".into());
            }
            cmd.stdin = Some(CommandInput::Bytes(self.expand_heredoc(word, err)?));
            return Ok(());
        }
        if let DupWrite(fd, word) = redirect {
            let fd = fd.unwrap_or(1);
            let from = static_word(word)
                .and_then(|s| match s.as_str() {
                    "1" => Some(1),
                    "2" => Some(2),
                    _ => None,
                })
                .ok_or("output duplication requires literal descriptor 1 or 2")?;
            if !matches!(fd, 1 | 2) {
                return Err("only output descriptors 1 and 2 are supported".into());
            }
            cmd.redirects
                .push(super::Redirect::Dup { fd: fd as u8, from });
            return Ok(());
        }
        let (fd, word, append) = match redirect {
            Read(fd, word) => (fd.unwrap_or(0), word, false),
            Write(fd, word) | Clobber(fd, word) => (fd.unwrap_or(1), word, false),
            Append(fd, word) => (fd.unwrap_or(1), word, true),
            _ => return Err("unsupported redirection".into()),
        };
        let words = self.expand_word(word, true, err)?;
        if words.len() != 1 {
            return Err("ambiguous redirection".into());
        }
        let path = words[0].clone();
        match (redirect, fd) {
            (Read(..), 0) if cmd.stdin.is_none() => cmd.stdin = Some(CommandInput::File(path)),
            (_, 1 | 2) if !matches!(redirect, Read(..)) => {
                cmd.redirects.push(super::Redirect::File {
                    fd: fd as u8,
                    path,
                    append,
                });
            }
            _ => return Err("unsupported descriptor or duplicate input redirection".into()),
        }
        Ok(())
    }

    /// The parser has already resolved delimiter quoting and tab stripping.
    /// Expand its body AST as text, without argument splitting, glob or tilde
    /// expansion. Check each append before growing the bounded input buffer.
    fn expand_heredoc(&mut self, word: &Word, err: &mut dyn Write) -> Result<Vec<u8>, String> {
        let parts = match &word.0 {
            a::ComplexWord::Single(part) => std::slice::from_ref(part),
            a::ComplexWord::Concat(parts) => parts.as_slice(),
        };
        let mut bytes = Vec::new();
        let mut append = |text: &str| -> Result<(), String> {
            if text.len() > MAX_SCRIPT_BYTES - bytes.len() {
                return Err("heredoc exceeds 1 MiB".into());
            }
            bytes.extend_from_slice(text.as_bytes());
            Ok(())
        };
        for part in parts {
            match part {
                a::Word::SingleQuoted(text) => append(text)?,
                a::Word::Simple(a::SimpleWord::Escaped(text)) if text == "\"" => append("\\\"")?,
                a::Word::Simple(a::SimpleWord::Escaped(text)) if text == "\n" => {}
                a::Word::Simple(part) => append(&self.simple_word(part, false, err)?)?,
                a::Word::DoubleQuoted(parts) => {
                    for part in parts {
                        append(&self.simple_word(part, false, err)?)?;
                    }
                }
            }
        }
        Ok(bytes)
    }

    fn eval_simple(
        &mut self,
        simple: &a::DefaultSimpleCommand,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        self.status_ignored = false;
        let (cmd, assignments) = self.expand_command(simple, err)?;
        if self.halted || (self.host.ended() && !self.handling_trap) {
            self.status = STATUS_INTERRUPTED;
            return Ok(Flow::Continue);
        }
        if cmd.words.is_empty() {
            self.vars.extend(assignments);
            self.status = self.substitution_status.unwrap_or(0);
            // An assignment-only redirection still opens/truncates its target.
            if cmd.stdin.is_some() || !cmd.redirects.is_empty() {
                let mut no_op = cmd;
                no_op.words.push("echo".into());
                no_op.words.push("-n".into());
                let saved = self.status;
                self.execute(vec![no_op], out, err);
                if self.status == 0 {
                    self.status = saved;
                }
            }
            return Ok(Flow::Continue);
        }
        let mut previous = BTreeMap::new();
        for (key, value) in &assignments {
            previous
                .entry(key.clone())
                .or_insert_with(|| (self.vars.get(key).cloned(), self.exported.contains(key)));
            self.vars.insert(key.clone(), value.clone());
            self.exported.insert(key.clone());
        }
        let result = self.eval_expanded(cmd, out, err);
        for (key, (value, exported)) in previous {
            match value {
                Some(value) => {
                    self.vars.insert(key.clone(), value);
                }
                None => {
                    self.vars.remove(&key);
                }
            }
            if exported {
                self.exported.insert(key);
            } else {
                self.exported.remove(&key);
            }
        }
        result
    }
    fn return_from_scope(&mut self, args: &[String], err: &mut dyn Write) {
        const INVALID_STATUS: &str = "expected a decimal status from 0 to 255";
        let result = if self.return_scope == ReturnScope::Outside {
            // An out-of-scope return is recoverable even with errexit enabled.
            self.status_ignored = true;
            Err("outside a function or dot script")
        } else {
            match args {
                [] => Ok(self.status),
                [n] if n.bytes().all(|byte| byte.is_ascii_digit()) => {
                    n.parse::<u8>().map(i32::from).map_err(|_| INVALID_STATUS)
                }
                [_] => Err(INVALID_STATUS),
                _ => Err("too many arguments"),
            }
        };
        match result {
            Ok(status) => {
                self.status = status;
                self.return_scope = ReturnScope::Returning;
            }
            Err(message) => {
                let _ = writeln!(err, "absd-sh: return: {message}");
                self.status = STATUS_USAGE;
            }
        }
    }
    pub(super) fn eval_expanded(
        &mut self,
        mut cmd: Command,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let mut words = cmd.words.as_slice();
        let mut bypass_functions = false;
        let mut default_path = false;
        while words[0] == "command" && (bypass_functions || !self.functions.contains_key("command"))
        {
            let form = command_options(&words[1..]);
            if let Ok((CommandMode::Execute, use_default, operands @ [_, ..])) = form {
                default_path |= use_default;
                words = operands;
                bypass_functions = true;
                continue;
            }
            return self.with_redirects(&cmd, out, err, |shell, out, err| {
                shell.status = match form {
                    Ok((CommandMode::Execute, _, _)) => 0,
                    Ok((mode, use_default, [name])) => {
                        shell.describe_command(name, mode, default_path || use_default, out, err)
                    }
                    Ok(_) => {
                        let _ = writeln!(err, "absd-sh: command: -v and -V take one name");
                        STATUS_USAGE
                    }
                    Err((status, message)) => {
                        let _ = writeln!(err, "absd-sh: command: {message}");
                        status
                    }
                };
                Ok(Flow::Continue)
            });
        }
        let prefixes = cmd.words.len() - words.len();
        cmd.words.drain(..prefixes);
        cmd.default_path = default_path;
        self.eval_resolved(cmd, bypass_functions, out, err)
    }

    fn describe_command(
        &mut self,
        name: &str,
        mode: CommandMode,
        default_path: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        if let Some(alias) = self.aliases.get(name) {
            return write_line(out, err, &format!("alias {}", alias.definition(name)));
        }
        let category = if shell_keyword(name) {
            "shell keyword"
        } else if name != "return" && self.functions.contains_key(name) {
            "shell function"
        } else if language_builtin(name) || is_builtin(name) {
            "shell builtin"
        } else {
            if unsupported_builtin(name) {
                return 1;
            }
            let Ok(path) = self.locate(name, default_path) else {
                return 1;
            };
            // A slash operand bypasses search but must still exist here.
            if name.contains('/') && !matches!(self.host.is_executable(&path), Ok(true)) {
                return 1;
            }
            return match mode {
                CommandMode::Verbose => write_line(out, err, &format!("{name} is {path}")),
                _ => write_line(out, err, &path),
            };
        };
        match mode {
            CommandMode::Verbose => write_line(out, err, &format!("{name} is a {category}")),
            _ => write_line(out, err, name),
        }
    }

    fn eval_resolved(
        &mut self,
        cmd: Command,
        bypass_functions: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let name = cmd.words[0].as_str();
        let args = &cmd.words[1..];
        let function = if bypass_functions {
            None
        } else {
            self.functions.get(name)
        };
        if matches!(cmd.stdin, Some(CommandInput::Bytes(_)))
            && (language_builtin(name)
                || function.is_some()
                || (is_builtin(name) && (name != "ps" || args.is_empty())))
        {
            return Err("heredocs require a native consuming command".into());
        }
        if unsupported_builtin(name) {
            return Err(format!("unsupported builtin `{name}`"));
        }
        if (language_builtin(name) || function.is_some())
            && (cmd.stdin.is_some() || !cmd.redirects.is_empty())
        {
            let mut plain = cmd.clone();
            plain.stdin = None;
            plain.redirects.clear();
            return self.with_redirects(&cmd, out, err, |shell, out, err| {
                shell.eval_resolved(plain, bypass_functions, out, err)
            });
        }
        if name == "return" {
            self.return_from_scope(args, err);
            return Ok(Flow::Continue);
        }
        if let Some(function) = function.cloned() {
            let args = std::iter::once(
                self.positional
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "sh".into()),
            )
            .chain(cmd.words[1..].iter().cloned())
            .collect();
            let positional = std::mem::replace(&mut self.positional, args);
            let source = std::mem::replace(&mut self.function_source, function.source);
            let result = self.with_fresh_loop_context(|shell| {
                shell.with_return_scope(|shell| shell.eval_compound(&function.body, out, err))
            });
            self.function_source = source;
            self.positional = positional;
            // Function invocation has its own pipeline status, unlike a brace group.
            self.status_ignored = false;
            return result;
        }
        if matches!(name, "ro" | "nofs")
            && cmd
                .words
                .get(1)
                .is_some_and(|name| language_builtin(name) || self.functions.contains_key(name))
        {
            return Err(format!(
                "{name}: applies to native programs, not interpreted commands"
            ));
        }
        if language_builtin(name) {
            if cmd.stdin.is_some() || !cmd.redirects.is_empty() {
                return Err(format!(
                    "{name}: script builtin redirection is not supported"
                ));
            }
            if name != "." {
                self.status = 0;
            }
            match name {
                "trap" => {
                    if args.is_empty() {
                        for (event, action) in &self.traps {
                            self.status |= write_line(
                                out,
                                err,
                                &format!("trap -- {} {}", quote(action), event.name()),
                            );
                        }
                        return Ok(Flow::Continue);
                    }
                    let operands = if args[0] == "--" { &args[1..] } else { args };
                    let [action, signals @ ..] = operands else {
                        return Err("trap: expected an action and EXIT, INT or TERM".into());
                    };
                    if signals.is_empty() {
                        return Err("trap: expected an event".into());
                    }
                    let signals = signals
                        .iter()
                        .map(|name| Trap::parse(name))
                        .collect::<Result<Vec<_>, _>>()?;
                    if action == "-" {
                        for event in signals {
                            self.traps.remove(&event);
                        }
                    } else {
                        parse_program(action)?;
                        for event in signals {
                            self.traps.insert(event, action.clone());
                        }
                    }
                    self.sync_interrupt_disposition();
                }
                "jobs" => {
                    if !args.is_empty() {
                        return Err("jobs: takes no arguments".into());
                    }
                    for (number, pid, label) in self.host.jobs() {
                        self.status |= write_line(out, err, &format!("[{number}]\t{pid}\t{label}"));
                    }
                }
                "kill" => {
                    let (signal, operands) = match args {
                        [flag, rest @ ..] if flag == "--" => (None, rest),
                        [flag, signal, rest @ ..] if flag == "-s" => (Some(signal.as_str()), rest),
                        [flag, rest @ ..] if flag.starts_with('-') => {
                            (flag.strip_prefix('-'), rest)
                        }
                        _ => (None, args),
                    };
                    if matches!(signal, Some("15" | "TERM" | "SIGTERM")) {
                        let _ = writeln!(
                            err,
                            "absd-sh: kill: TERM is unavailable. Use kill -9 to force end a job"
                        );
                        self.status = 1;
                        return Ok(Flow::Continue);
                    }
                    let (None | Some("9" | "KILL" | "SIGKILL"), [id]) = (signal, operands) else {
                        return Err("kill: expected [-9|-KILL|-s KILL] PID or %job".into());
                    };
                    let target = if let Some(number) = id.strip_prefix('%') {
                        number.parse::<u32>().map(JobId::Number)
                    } else {
                        id.parse::<u32>().map(JobId::Pid)
                    }
                    .map_err(|_| "kill: expected a decimal PID or %job number")?;
                    if let Err(error) = self.host.kill_job(target) {
                        if error.kind() == io::ErrorKind::NotFound {
                            let _ = writeln!(err, "absd-sh: kill: unknown job {id}");
                        } else {
                            let _ = writeln!(err, "absd-sh: kill: job {id}: {error}");
                        }
                        self.status = 1;
                    }
                }
                "wait" => {
                    let id = match args {
                        [] => None,
                        [id] => match id.parse::<u32>() {
                            Ok(id) => Some(id),
                            Err(_) => {
                                let _ = writeln!(err, "absd-sh: wait: unknown job {id}");
                                self.status = STATUS_NOT_FOUND;
                                return Ok(Flow::Continue);
                            }
                        },
                        _ => return Err("wait: expected at most one job ID".into()),
                    };
                    self.status = match self.host.wait_job(id, err) {
                        Ok(status) => status,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            let _ = writeln!(
                                err,
                                "absd-sh: wait: unknown job {}",
                                id.unwrap_or_default()
                            );
                            STATUS_NOT_FOUND
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                            self.halted = true;
                            STATUS_INTERRUPTED
                        }
                        Err(error) => {
                            let _ = writeln!(err, "absd-sh: wait: {error}");
                            STATUS_ABNORMAL
                        }
                    };
                }
                ":" | "true" => {}
                "false" => self.status = 1,
                "export" => {
                    for arg in args {
                        let (key, value) = arg
                            .split_once('=')
                            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
                        if !valid_name(key) {
                            return Err(format!("export: {key}: invalid variable name"));
                        }
                        if let Some(value) = value {
                            self.vars.insert(key.into(), value.into());
                        } else {
                            self.vars.entry(key.into()).or_default();
                        }
                        self.exported.insert(key.into());
                    }
                }
                "alias" => {
                    if args.is_empty() {
                        for (name, alias) in &self.aliases {
                            if write_line(out, err, &format!("alias {}", alias.definition(name))) != 0 {
                                self.status = 1;
                                break;
                            }
                        }
                    }
                    for arg in args {
                        if let Some((name, text)) = arg.split_once('=') {
                            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_!%,@-".contains(&b)) {
                                return Err(format!("alias: {name}: invalid alias name"));
                            }
                            self.aliases.insert(name.into(), Alias::parse(text)?);
                        } else if let Some(alias) = self.aliases.get(arg) {
                            self.status |= write_line(out, err, &format!("alias {}", alias.definition(arg)));
                        } else {
                            let _ = writeln!(err, "absd-sh: alias: {arg}: not found");
                            self.status = 1;
                        }
                    }
                }
                "unalias" => {
                    if args == ["-a"] {
                        self.aliases.clear();
                    } else if args.is_empty() {
                        return Err("unalias: expected a name or -a".into());
                    } else {
                        for arg in args {
                            if self.aliases.remove(arg).is_none() {
                                let _ = writeln!(err, "absd-sh: unalias: {arg}: not found");
                                self.status = 1;
                            }
                        }
                    }
                }
                "unset" => {
                    for arg in args {
                        self.vars.remove(arg);
                        self.exported.remove(arg);
                    }
                }
                "set" => {
                    if matches!(args, [flag] if flag == "-o" || flag == "+o") {
                        for (name, enabled) in
                            [("errexit", self.errexit), ("pipefail", self.pipefail)]
                        {
                            let line = if args[0] == "-o" {
                                format!("{name}\t{}", if enabled { "on" } else { "off" })
                            } else {
                                format!("set {}o {name}", if enabled { "-" } else { "+" })
                            };
                            self.status |= write_line(out, err, &line);
                        }
                        return Ok(Flow::Continue);
                    }
                    let mut rest = args;
                    let mut option = self.errexit;
                    let mut pipefail = self.pipefail;
                    while let Some((flag, tail)) = rest.split_first() {
                        rest = match (flag.as_str(), tail) {
                            ("-e", tail) => {
                                option = true;
                                tail
                            }
                            ("+e", tail) => {
                                option = false;
                                tail
                            }
                            ("-o" | "+o", [name, tail @ ..])
                                if name == "pipefail" || name == "errexit" =>
                            {
                                if name == "pipefail" {
                                    pipefail = flag == "-o";
                                } else {
                                    option = flag == "-o";
                                }
                                tail
                            }
                            _ => break,
                        };
                    }
                    if rest.first().map(String::as_str) == Some("--") {
                        self.positional.truncate(1);
                        self.positional.extend_from_slice(&rest[1..]);
                    } else if !rest.is_empty() || args.is_empty() {
                        return Err(
                            "set: supported forms are -e, +e, -o/+o [errexit|pipefail] and -- [ARG...]"
                                .into(),
                        );
                    }
                    self.errexit = option;
                    self.pipefail = pipefail;
                }
                "shift" => {
                    let count = match args {
                        [] => 1,
                        [n] => n.parse::<usize>().map_err(|_| "shift: invalid count")?,
                        _ => return Err("shift: too many arguments".into()),
                    };
                    if count >= self.positional.len() {
                        self.status = 1;
                    } else {
                        self.positional.drain(1..=count);
                    }
                }
                "break" | "continue" => {
                    if !args.is_empty() {
                        return Err(format!(
                            "{name}: only the innermost loop is supported (no arguments)"
                        ));
                    }
                    if self.loop_depth == 0 {
                        let _ = writeln!(err, "absd-sh: {name}: outside a loop");
                    } else {
                        self.loop_control = Some(name == "break");
                    }
                }
                "sh" | "/bin/sh" | "absd-sh" | "/bin/absd-sh" => {
                    return self.invoke_script(args, false, out, err);
                }
                "." => {
                    let result = self.invoke_script(args, true, out, err);
                    // Dot is a command invocation, not the brace-group exception.
                    self.status_ignored = false;
                    return result;
                }
                _ => unreachable!(),
            }
            return Ok(Flow::Continue);
        }
        // Builtins and authority wrappers retain their precedence. Resolve
        // a shebang operand through the same search as a native command.
        if ((!is_builtin(name) && !matches!(name, "ro" | "nofs"))
            || (name == "ps" && !args.is_empty()))
            && let Ok(path) = self.locate(name, cmd.default_path)
            && (path != "/bin/https-document" || args == ["--sample"])
            && let Ok(mut file) = self.host.open_read(&path)
        {
            let mut prefix = [0; 2];
            if file.read_exact(&mut prefix).is_ok() && prefix == *b"#!" {
                let mut script_args = cmd.words.clone();
                if !name.contains('/') {
                    script_args[0] = path;
                }
                return self.with_redirects(&cmd, out, err, |shell, out, err| {
                    shell.invoke_script(&script_args, false, out, err)
                });
            }
        }
        Ok(self.execute(vec![cmd], out, err))
    }
    pub(super) fn invoke_script(
        &mut self,
        args: &[String],
        source: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        self.invoke_script_options(args, source, false, out, err)
    }
    pub(super) fn invoke_entry_script(&mut self, args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Result<Flow, String> {
        self.invoke_script_options(args, false, true, out, err)
    }
    fn invoke_script_options(&mut self, args: &[String], source: bool, entry: bool, out: &mut dyn Write, err: &mut dyn Write) -> Result<Flow, String> {
        match self.invoke_script_inner(args, source, entry, out, err) {
            Ok(flow) => Ok(flow),
            Err(error) => {
                let _ = writeln!(err, "absd-sh: {error}");
                self.status = if self.halted || self.host.ended() {
                    STATUS_INTERRUPTED
                } else {
                    STATUS_USAGE
                };
                Ok(Flow::Continue)
            }
        }
    }
    fn invoke_script_inner(
        &mut self,
        args: &[String],
        source: bool,
        entry: bool,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> Result<Flow, String> {
        let mut invocation_errexit = entry && self.errexit;
        let normalized;
        let args = if source { args } else {
            let mut mode = parse_args(args)?;
            if let Mode::Errexit(inner) = mode { invocation_errexit = true; mode = *inner; }
            normalized = match mode {
                Mode::Command(text) => vec!["-c".into(), text],
                Mode::CommandArgs(text, rest) => { let mut a = vec!["-c".into(), text]; a.extend(rest); a },
                Mode::Script(args) => args,
                _ => return Err("sh: nested interactive/stdin shell is unsupported".into()),
            };
            &normalized
        };
        let (text, positional) = if args.first().map(String::as_str) == Some("-c") && !source {
            let text = args.get(1).ok_or("sh -c: command required")?.clone();
            let positional = if args.len() > 2 {
                args[2..].to_vec()
            } else {
                vec!["sh".into()]
            };
            (text, positional)
        } else {
            let name = args
                .first()
                .ok_or("sh: script path required (interactive nested shell is unsupported)")?;
            let path = resolve(&self.cwd, name);
            let mut file = self
                .host
                .open_read(&path)
                .map_err(|e| format!("{name}: {e}"))?;
            let text = read_source(&mut file).map_err(|e| format!("{name}: {e}"))?;
            if text.starts_with("#!") {
                let interpreter = text.lines().next().unwrap()[2..].trim();
                if !matches!(interpreter, "/bin/sh" | "/bin/absd-sh") {
                    return Err(format!("{name}: unsupported shebang {interpreter}"));
                }
            }
            (text, args.to_vec())
        };
        let program = parse_program(&text)?;
        let saved = self.save();
        let suppression = self.errexit_suppressed;
        let reporting = self.report_native_status;
        if !source {
            self.errexit = invocation_errexit;
            if !entry {
                self.pipefail = false;
            }
            self.aliases.clear();
            self.inherit_child_traps();
            self.errexit_suppressed = 0;
            self.return_scope = ReturnScope::Outside;
        }
        if !source || program.commands.is_empty() {
            self.status = 0;
        }
        if !source || args.len() > 1 {
            self.positional = positional;
        }
        self.loop_control = None;
        self.loop_depth = 0;
        if !source {
            let result = self.eval_parsed(&program, out, err);
            if let Ok(flow) = result {
                let mut code = if let Flow::Exit(code) = flow {
                    code
                } else {
                    self.status
                };
                if entry && self.host.termination_requested() {
                    code = self.finish_trap(Trap::Term, code, out, err);
                }
                self.status = self.finish_trap(Trap::Exit, code, out, err);
            }
            self.restore(saved);
            self.errexit_suppressed = suppression;
            self.report_native_status = reporting;
            self.status_ignored = false;
            result.map(|_| Flow::Continue)
        } else {
            let result = self.with_return_scope(|shell| shell.eval_parsed(&program, out, err));
            self.positional = saved.positional;
            self.loop_control = saved.loop_control;
            self.loop_depth = saved.loop_depth;
            result
        }
    }
    fn with_redirects<F>(
        &mut self,
        cmd: &Command,
        out: &mut dyn Write,
        err: &mut dyn Write,
        body: F,
    ) -> Result<Flow, String>
    where
        F: FnOnce(&mut Self, &mut dyn Write, &mut dyn Write) -> Result<Flow, String>,
    {
        if cmd.stdin.is_some() {
            return Err("input redirection on interpreted scripts/compounds is unsupported; redirect the consuming command".into());
        }
        let destinations = match self.resolve_outputs(cmd, false) {
            Ok(destinations) => destinations,
            Err(error) => {
                let _ = writeln!(err, "{error}");
                self.status = STATUS_REDIRECT;
                self.status_ignored = false;
                return Ok(Flow::Continue);
            }
        };
        let previous = std::mem::replace(&mut self.output_context, destinations.clone());
        let result =
            super::streams::with_writers(&destinations, &previous, out, err, |out, err| {
                body(self, out, err)
            });
        self.output_context = previous;
        if let Err(error) = super::streams::flush(&destinations) {
            let _ = writeln!(err, "absd-sh: {error}");
            self.status = STATUS_REDIRECT;
            self.status_ignored = false;
            return match result {
                Ok(Flow::Exit(_)) => Ok(Flow::Exit(STATUS_REDIRECT)),
                Ok(flow) => Ok(flow),
                Err(error) => Err(error),
            };
        }
        result
    }

    pub(super) fn parameter(&self, param: &a::DefaultParameter) -> String {
        use a::Parameter::*;
        match param {
            Var(name) => self.vars.get(name).cloned().unwrap_or_default(),
            Positional(n) => self
                .positional
                .get(*n as usize)
                .cloned()
                .unwrap_or_default(),
            Question => self.status.to_string(),
            Pound => self.positional.len().saturating_sub(1).to_string(),
            At | Star => self
                .positional
                .iter()
                .skip(1)
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
            Dollar => std::process::id().to_string(),
            Bang => self.last_job.map(|id| id.to_string()).unwrap_or_default(),
            Dash => String::new(),
        }
    }
    pub(super) fn param_set(&self, param: &a::DefaultParameter, null: bool) -> bool {
        let set = match param {
            a::Parameter::Var(name) => self.vars.contains_key(name),
            a::Parameter::Positional(n) => (*n as usize) < self.positional.len(),
            _ => true,
        };
        set && (!null || !self.parameter(param).is_empty())
    }
    fn substitution(
        &mut self,
        sub: &a::DefaultParameterSubstitution,
        tilde: bool,
        err: &mut dyn Write,
    ) -> Result<String, String> {
        use a::ParameterSubstitution::*;
        match sub {
            Command(program) => {
                let saved = self.save();
                self.inherit_child_traps();
                let saved_status = self.status;
                let saved_ignored = self.status_ignored;
                let capture = Capture::new();
                self.loop_depth = 0;
                self.loop_control = None;
                let output_context = std::mem::replace(
                    &mut self.output_context[0],
                    Rc::new(Destination::Capture(capture.clone())),
                );
                let result = self.eval_program(program, &mut capture.clone(), err);
                let status = if let Ok(flow) = result {
                    let code = if let Flow::Exit(code) = flow {
                        code
                    } else {
                        self.status
                    };
                    self.finish_trap(Trap::Exit, code, &mut capture.clone(), err)
                } else {
                    self.status
                };
                self.output_context[0] = output_context;
                self.restore(saved);
                self.status = saved_status;
                self.status_ignored = saved_ignored;
                result?;
                if capture.1.get() {
                    return Err("command substitution exceeds 1 MiB".into());
                }
                self.substitution_status = Some(status);
                String::from_utf8(capture.bytes())
                    .map(|s| s.trim_end_matches('\n').to_string())
                    .map_err(|_| "command substitution output is not UTF-8".into())
            }
            Len(param) => Ok(self.parameter(param).chars().count().to_string()),
            Default(null, param, word)
            | Assign(null, param, word)
            | Error(null, param, word)
            | Alternative(null, param, word) => {
                let set = self.param_set(param, *null);
                if matches!(sub, Alternative(..)) && !set {
                    return Ok(String::new());
                }
                if set && !matches!(sub, Alternative(..)) {
                    return Ok(self.parameter(param));
                }
                let value = match word {
                    Some(word) => self
                        .expand_word_internal(word, false, false, tilde, err)?
                        .join(""),
                    None => String::new(),
                };
                if matches!(sub, Error(..)) {
                    return Err(if value.is_empty() {
                        "parameter is unset".into()
                    } else {
                        value
                    });
                }
                if matches!(sub, Assign(..)) {
                    let a::Parameter::Var(name) = param else {
                        return Err("cannot assign a positional parameter".into());
                    };
                    self.vars.insert(name.clone(), value.clone());
                }
                Ok(value)
            }
            Arith(None) => Ok("0".into()),
            Arith(Some(expr)) => self.arithmetic(expr).map(|v| v.to_string()),
            _ => Err("parameter prefix/suffix pattern removal is not supported".into()),
        }
    }
    fn arithmetic(&mut self, expr: &a::DefaultArithmetic) -> Result<isize, String> {
        use a::Arithmetic::*;
        let overflow = || "arithmetic overflow or division by zero".to_string();
        match expr {
            Literal(v) => Ok(*v),
            Var(name) => self
                .vars
                .get(name)
                .map(String::as_str)
                .unwrap_or("0")
                .parse()
                .map_err(|_| format!("{name}: not an integer")),
            Add(l, r) => self
                .arithmetic(l)?
                .checked_add(self.arithmetic(r)?)
                .ok_or_else(overflow),
            Sub(l, r) => self
                .arithmetic(l)?
                .checked_sub(self.arithmetic(r)?)
                .ok_or_else(overflow),
            Mult(l, r) => self
                .arithmetic(l)?
                .checked_mul(self.arithmetic(r)?)
                .ok_or_else(overflow),
            Div(l, r) => self
                .arithmetic(l)?
                .checked_div(self.arithmetic(r)?)
                .ok_or_else(overflow),
            Modulo(l, r) => self
                .arithmetic(l)?
                .checked_rem(self.arithmetic(r)?)
                .ok_or_else(overflow),
            UnaryPlus(e) => self.arithmetic(e),
            UnaryMinus(e) => self.arithmetic(e)?.checked_neg().ok_or_else(overflow),
            LogicalNot(e) => Ok(isize::from(self.arithmetic(e)? == 0)),
            _ => {
                Err("unsupported arithmetic operator (supported: + - * / % and unary + - !)".into())
            }
        }
    }
    fn expand_word(
        &mut self,
        word: &Word,
        split: bool,
        err: &mut dyn Write,
    ) -> Result<Vec<String>, String> {
        self.expand_word_internal(word, split, false, true, err)
    }
    fn expand_word_internal(
        &mut self,
        word: &Word,
        split: bool,
        pattern_only: bool,
        tilde: bool,
        err: &mut dyn Write,
    ) -> Result<Vec<String>, String> {
        let parts: Vec<_> = match &word.0 {
            a::ComplexWord::Single(w) => vec![w],
            a::ComplexWord::Concat(parts) => parts.iter().collect(),
        };
        let mut fields = vec![Field::default()];
        for (index, part) in parts.iter().enumerate() {
            match part {
                a::Word::SingleQuoted(text) => append(&mut fields, text, false, false, true),
                a::Word::DoubleQuoted(parts) => {
                    if parts.is_empty() {
                        fields.last_mut().unwrap().keep_empty = true;
                    }
                    for part in parts {
                        if matches!(part, a::SimpleWord::Param(a::Parameter::At)) {
                            let values: Vec<_> = self.positional.iter().skip(1).cloned().collect();
                            if let Some(first) = values.first() {
                                append(&mut fields, first, false, false, true);
                                for value in &values[1..] {
                                    fields.push(Field::default());
                                    append(&mut fields, value, false, false, true);
                                }
                            }
                        } else {
                            let value = self.simple_word(part, tilde, err)?;
                            append(&mut fields, &value, false, false, true);
                        }
                    }
                }
                a::Word::Simple(part) => {
                    let value = if tilde
                        && index == 0
                        && matches!(part, a::SimpleWord::Tilde)
                        && (parts.len() == 1
                            || matches!(parts.get(1), Some(a::Word::Simple(a::SimpleWord::Literal(text))) if text.starts_with('/')))
                    {
                        self.vars.get("HOME").cloned().unwrap_or("~".into())
                    } else {
                        self.simple_word(part, tilde, err)?
                    };
                    let expanded =
                        matches!(part, a::SimpleWord::Param(_) | a::SimpleWord::Subst(_));
                    let escaped = matches!(part, a::SimpleWord::Escaped(_));
                    append(&mut fields, &value, !escaped, split && expanded, escaped);
                }
            }
        }
        let mut separated = Vec::new();
        for field in fields {
            if !split {
                separated.push((field.text, field.pattern));
                continue;
            }
            let mut text = String::new();
            let mut pattern = String::new();
            // Pattern escaping is reconstructed per character after field splitting.
            let mut protected_empty = field.keep_empty;
            for (index, ch) in field.text.char_indices() {
                if field.split[index] && matches!(ch, ' ' | '\t' | '\n') {
                    if !text.is_empty() {
                        separated.push((std::mem::take(&mut text), std::mem::take(&mut pattern)));
                        protected_empty = false;
                    }
                } else {
                    text.push(ch);
                    if field.glob[index] {
                        pattern.push(ch);
                    } else {
                        pattern.push_str(&glob::Pattern::escape(&ch.to_string()));
                    }
                }
            }
            if !text.is_empty() || protected_empty {
                separated.push((text, pattern));
            }
        }
        if pattern_only {
            return Ok(separated.into_iter().map(|(_, pattern)| pattern).collect());
        }
        let mut result = Vec::new();
        for (value, pattern) in separated {
            if split && pattern.contains(['*', '?', '[']) {
                let full = if pattern.starts_with('/') {
                    pattern.clone()
                } else {
                    format!("{}/{}", self.cwd.trim_end_matches('/'), pattern)
                };
                let options = glob::MatchOptions {
                    require_literal_leading_dot: true,
                    ..Default::default()
                };
                let matches: Result<Vec<_>, _> = glob::glob_with(&full, options)
                    .map_err(|e| e.to_string())?
                    .collect();
                let matches = matches.map_err(|e| format!("glob: {e}"))?;
                if !matches.is_empty() {
                    for path in matches {
                        let text = path.to_str().ok_or("glob path is not UTF-8")?;
                        result.push(if value.starts_with('/') {
                            text.to_string()
                        } else {
                            text.strip_prefix(&format!("{}/", self.cwd.trim_end_matches('/')))
                                .unwrap_or(text)
                                .to_string()
                        });
                    }
                    continue;
                }
            }
            result.push(value);
        }
        Ok(result)
    }
    fn simple_word(
        &mut self,
        word: &a::DefaultSimpleWord,
        tilde: bool,
        err: &mut dyn Write,
    ) -> Result<String, String> {
        use a::SimpleWord::*;
        Ok(match word {
            Literal(text) | Escaped(text) => text.clone(),
            Param(param) => self.parameter(param),
            Subst(sub) => self.substitution(sub, tilde, err)?,
            Star => "*".into(),
            Question => "?".into(),
            SquareOpen => "[".into(),
            SquareClose => "]".into(),
            Tilde => "~".into(),
            Colon => ":".into(),
        })
    }
}
#[derive(Default)]
struct Field {
    text: String,
    pattern: String,
    split: Vec<bool>,
    glob: Vec<bool>,
    keep_empty: bool,
}
fn append(fields: &mut [Field], text: &str, glob: bool, split: bool, keep_empty: bool) {
    let last = fields.last_mut().unwrap();
    last.text.push_str(text);
    last.pattern.push_str(&if glob {
        text.into()
    } else {
        glob::Pattern::escape(text)
    });
    last.split.extend(std::iter::repeat_n(split, text.len()));
    last.glob.extend(std::iter::repeat_n(glob, text.len()));
    last.keep_empty |= keep_empty;
}
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn read_source(file: &mut impl Read) -> Result<String, String> {
    let mut text = String::new();
    file.take((MAX_SCRIPT_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    Ok(text)
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}
fn language_builtin(name: &str) -> bool {
    matches!(
        name,
        ":" | "true"
            | "false"
            | "export"
            | "alias"
            | "unalias"
            | "unset"
            | "jobs"
            | "wait"
            | "kill"
            | "trap"
            | "set"
            | "shift"
            | "break"
            | "continue"
            | "return"
            | "command"
            | "sh"
            | "/bin/sh"
            | "absd-sh"
            | "/bin/absd-sh"
            | "."
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommandMode {
    Execute,
    Brief,
    Verbose,
}

fn command_options(mut words: &[String]) -> Result<(CommandMode, bool, &[String]), (i32, String)> {
    let mut mode = CommandMode::Execute;
    let mut default_path = false;
    while let Some((word, rest)) = words.split_first() {
        if word == "--" {
            return Ok((mode, default_path, rest));
        }
        let Some(options) = word.strip_prefix('-').filter(|options| !options.is_empty()) else {
            break;
        };
        for option in options.chars() {
            let query = match option {
                'p' => {
                    default_path = true;
                    continue;
                }
                'v' => CommandMode::Brief,
                'V' => CommandMode::Verbose,
                _ => return Err((STATUS_NOT_FOUND, format!("invalid option -{option}"))),
            };
            if mode != CommandMode::Execute && mode != query {
                return Err((STATUS_USAGE, "-v and -V cannot be combined".into()));
            }
            mode = query;
        }
        words = rest;
    }
    Ok((mode, default_path, words))
}

fn shell_keyword(name: &str) -> bool {
    // The reserved words and standalone tokens recognized by conch.
    matches!(
        name,
        "!" | "{"
            | "}"
            | "case"
            | "do"
            | "done"
            | "elif"
            | "else"
            | "esac"
            | "fi"
            | "for"
            | "function"
            | "if"
            | "in"
            | "then"
            | "until"
            | "while"
    )
}

fn unsupported_builtin(name: &str) -> bool {
    matches!(
        name,
        "read"
            | "exec"
            | "eval"
            | "local"
            | "getopts"
            | "ulimit"
            | "umask"
            | "fg"
            | "bg"
    )
}
fn static_word(word: &Word) -> Option<String> {
    fn simple(part: &a::DefaultSimpleWord) -> Option<String> {
        match part {
            a::SimpleWord::Literal(v) | a::SimpleWord::Escaped(v) => Some(v.clone()),
            _ => None,
        }
    }
    fn part(part: &a::DefaultWord) -> Option<String> {
        match part {
            a::Word::SingleQuoted(v) => Some(v.clone()),
            a::Word::Simple(v) => simple(v),
            a::Word::DoubleQuoted(parts) => parts
                .iter()
                .map(simple)
                .collect::<Option<Vec<_>>>()
                .map(|s| s.concat()),
        }
    }
    match &word.0 {
        a::ComplexWord::Single(v) => part(v),
        a::ComplexWord::Concat(parts) => parts
            .iter()
            .map(part)
            .collect::<Option<Vec<_>>>()
            .map(|s| s.concat()),
    }
}
/// Validate structural support before evaluation: unsupported forms in a later
/// statement, dead branch or nested substitution must not leave earlier effects.
const BACKGROUND_SYNTAX: &str =
    "background execution of compound commands, negation or AND/OR lists is unsupported";

fn validate_program(
    program: &[a::TopLevelCommand<String>],
    inherited_functions: &BTreeSet<String>,
    depth: usize,
    allow_jobs: bool,
) -> Result<(), String> {
    if depth > 64 {
        return Err("shell nesting exceeds 64 levels".into());
    }
    let mut functions = inherited_functions.clone();
    for command in program {
        if let a::Command::List(list) = &command.0 {
            for item in
                std::iter::once(&list.first).chain(list.rest.iter().map(|item| match item {
                    a::AndOr::And(v) | a::AndOr::Or(v) => v,
                }))
            {
                let parts = match item {
                    a::ListableCommand::Single(v) => std::slice::from_ref(v),
                    a::ListableCommand::Pipe(_, v) => v.as_slice(),
                };
                for part in parts {
                    if let a::PipeableCommand::FunctionDef(name, _) = part {
                        functions.insert(name.clone());
                    }
                }
            }
        }
    }
    for command in program {
        let list = match &command.0 {
            a::Command::List(list) => list,
            a::Command::Job(_) if !allow_jobs => {
                return Err("background commands are unsupported in command substitution".into());
            }
            a::Command::Job(list) if list.rest.is_empty()
                && matches!(list.first,
                    a::ListableCommand::Single(a::PipeableCommand::Simple(_))
                    | a::ListableCommand::Pipe(false, _)) => list,
            a::Command::Job(_) => return Err(BACKGROUND_SYNTAX.into()),
        };
        for item in std::iter::once(&list.first).chain(list.rest.iter().map(|item| match item {
            a::AndOr::And(v) | a::AndOr::Or(v) => v,
        })) {
            let parts = match item {
                a::ListableCommand::Single(v) => std::slice::from_ref(v),
                a::ListableCommand::Pipe(_, v) => v.as_slice(),
            };
            for (index, part) in parts.iter().enumerate() {
                match part {
                    a::PipeableCommand::Simple(simple) => {
                        let words: Vec<_> = simple
                            .redirects_or_cmd_words
                            .iter()
                            .filter_map(|item| match item {
                                a::RedirectOrCmdWord::CmdWord(w) => Some(w),
                                _ => None,
                            })
                            .collect();
                        let name = words.first().and_then(|w| static_word(w));
                        let heredoc = simple.redirects_or_env_vars.iter().any(|item| {
                            matches!(
                                item,
                                a::RedirectOrEnvVar::Redirect(a::Redirect::Heredoc(..))
                            )
                        }) || simple.redirects_or_cmd_words.iter().any(|item| {
                            matches!(
                                item,
                                a::RedirectOrCmdWord::Redirect(a::Redirect::Heredoc(..))
                            )
                        });
                        if heredoc
                            && (words.is_empty()
                                || name.as_ref().is_some_and(|name| {
                                    (name != "command" && language_builtin(name))
                                        || functions.contains(name)
                                        || (is_builtin(name) && !(name == "ps" && words.len() > 1))
                                }))
                        {
                            return Err("heredocs require a native consuming command".into());
                        }
                        if let Some(name) = &name {
                            if unsupported_builtin(name) {
                                return Err(format!("unsupported builtin `{name}`"));
                            }
                            if parts.len() > 1
                                && !functions.contains(name)
                                && ((cfg!(not(feature="no-ssh")) && name=="ssh-enroll") || matches!(
                                    name.as_str(),
                                    "jobs"
                                        | "wait"
                                        | "kill"
                                        | "passwd"
                                        | "network"
                                        | "shutdown"
                                        | "reboot"
                                        | "clock"
                                        | "config"
                                        | "svc"
                                ))
                            {
                                return Err(format!("{name}: cannot run in a pipeline"));
                            }
                        }
                        let mut streams = BTreeSet::new();
                        for item in &simple.redirects_or_env_vars {
                            match item {
                                a::RedirectOrEnvVar::EnvVar(_, value) => {
                                    if parts.len() > 1 {
                                        return Err("command-local assignments in pipelines are not supported; export first".into());
                                    }
                                    if let Some(w) = value {
                                        validate_word(w, &functions, depth + 1)?;
                                    }
                                }
                                a::RedirectOrEnvVar::Redirect(r) => {
                                    let fd =
                                        validate_redirect(r, &functions, depth + 1)?;
                                    if !streams.insert(fd) && fd == 0 {
                                        return Err("duplicate input redirection".into());
                                    }
                                }
                            }
                        }
                        for item in &simple.redirects_or_cmd_words {
                            match item {
                                a::RedirectOrCmdWord::CmdWord(w) => {
                                    validate_word(w, &functions, depth + 1)?
                                }
                                a::RedirectOrCmdWord::Redirect(r) => {
                                    let fd =
                                        validate_redirect(r, &functions, depth + 1)?;
                                    if !streams.insert(fd) && fd == 0 {
                                        return Err("duplicate input redirection".into());
                                    }
                                }
                            }
                        }
                        if index > 0 && streams.contains(&0) {
                            return Err("input cannot come from both a file and a pipe".into());
                        }
                        if let Some(name) = &name {
                            if parts.len() == 1 && is_control_builtin(name) && !streams.is_empty() {
                                return Err(format!("{name}: takes no redirection"));
                            }
                            if parts.len() == 1 && ((name != "command" && language_builtin(name))
                                || functions.contains(name))
                                && streams.contains(&0)
                            {
                                return Err("input redirection on interpreted scripts/compounds is unsupported; redirect the consuming command".into());
                            }
                        }
                    }
                    a::PipeableCommand::Compound(compound) => {
                        if parts.len() > 1 {
                            return Err("compound commands in pipelines are not supported".into());
                        }
                        validate_compound(compound, &functions, depth + 1, allow_jobs)?;
                    }
                    a::PipeableCommand::FunctionDef(name, body) => {
                        if unsupported_builtin(name) {
                            return Err(format!("unsupported builtin `{name}`"));
                        }
                        if parts.len() > 1 {
                            return Err(
                                "function definitions in pipelines are not supported".into()
                            );
                        }
                        validate_compound(body, &functions, depth + 1, allow_jobs)?;
                    }
                }
            }
        }
    }
    Ok(())
}
fn validate_compound(
    command: &a::DefaultCompoundCommand,
    functions: &BTreeSet<String>,
    depth: usize,
    allow_jobs: bool,
) -> Result<(), String> {
    let mut streams = BTreeSet::new();
    for redirect in &command.io {
        let fd = validate_redirect(redirect, functions, depth + 1)?;
        if fd == 0 {
            return Err("input redirection on interpreted scripts/compounds is unsupported; redirect the consuming command".into());
        }
        streams.insert(fd);
    }
    use a::CompoundCommandKind::*;
    match &command.kind {
        Brace(body) | Subshell(body) => validate_program(body, functions, depth + 1, allow_jobs)?,
        While(pair) | Until(pair) => {
            validate_program(&pair.guard, functions, depth + 1, allow_jobs)?;
            validate_program(&pair.body, functions, depth + 1, allow_jobs)?;
        }
        If {
            conditionals,
            else_branch,
        } => {
            for pair in conditionals {
                validate_program(&pair.guard, functions, depth + 1, allow_jobs)?;
                validate_program(&pair.body, functions, depth + 1, allow_jobs)?;
            }
            if let Some(body) = else_branch {
                validate_program(body, functions, depth + 1, allow_jobs)?;
            }
        }
        For { words, body, .. } => {
            if let Some(words) = words {
                for word in words {
                    validate_word(word, functions, depth + 1)?;
                }
            }
            validate_program(body, functions, depth + 1, allow_jobs)?;
        }
        Case { word, arms } => {
            validate_word(word, functions, depth + 1)?;
            for arm in arms {
                for word in &arm.patterns {
                    validate_word(word, functions, depth + 1)?;
                }
                validate_program(&arm.body, functions, depth + 1, allow_jobs)?;
            }
        }
    }
    Ok(())
}
fn validate_redirect(
    redirect: &a::DefaultRedirect,
    functions: &BTreeSet<String>,
    depth: usize,
) -> Result<u16, String> {
    let (fd, word) = match redirect {
        a::Redirect::Read(fd, word) | a::Redirect::Heredoc(fd, word)
            if fd.unwrap_or(0) == 0 => (0, word),
        a::Redirect::Write(fd, word)
        | a::Redirect::Clobber(fd, word)
        | a::Redirect::Append(fd, word)
            if matches!(fd.unwrap_or(1), 1 | 2) =>
        {
            (fd.unwrap_or(1), word)
        }
        a::Redirect::DupWrite(fd, word) if matches!(fd.unwrap_or(1), 1 | 2) => {
            if !matches!(static_word(word).as_deref(), Some("1" | "2")) {
                return Err("output duplication requires literal descriptor 1 or 2".into());
            }
            (fd.unwrap_or(1), word)
        }
        _ => return Err("unsupported redirection: only standard file streams and output duplication of 1 or 2 are supported".into()),
    };
    validate_word(word, functions, depth + 1)?;
    Ok(fd)
}
fn validate_word(
    word: &Word,
    functions: &BTreeSet<String>,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        return Err("shell nesting exceeds 64 levels".into());
    }
    let parts = match &word.0 {
        a::ComplexWord::Single(v) => std::slice::from_ref(v),
        a::ComplexWord::Concat(v) => v.as_slice(),
    };
    for part in parts {
        let simple = match part {
            a::Word::SingleQuoted(_) => continue,
            a::Word::Simple(v) => std::slice::from_ref(v),
            a::Word::DoubleQuoted(v) => v.as_slice(),
        };
        for word in simple {
            if let a::SimpleWord::Subst(sub) = word {
                use a::ParameterSubstitution::*;
                match &**sub {
                    Command(program) => validate_program(program, functions, depth + 1, false)?,
                    Len(_) | Arith(None) => {}
                    Arith(Some(expr)) => validate_arithmetic(expr, depth + 1)?,
                    Default(_, _, word)
                    | Assign(_, _, word)
                    | Error(_, _, word)
                    | Alternative(_, _, word) => {
                        if let Some(word) = word {
                            validate_word(word, functions, depth + 1)?;
                        }
                    }
                    _ => {
                        return Err(
                            "parameter prefix/suffix pattern removal is not supported".into()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}
fn validate_arithmetic(expr: &a::DefaultArithmetic, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err("arithmetic nesting exceeds 64 levels".into());
    }
    use a::Arithmetic::*;
    match expr {
        Literal(_) | Var(_) => {}
        Add(l, r) | Sub(l, r) | Mult(l, r) | Div(l, r) | Modulo(l, r) => {
            validate_arithmetic(l, depth + 1)?;
            validate_arithmetic(r, depth + 1)?;
        }
        UnaryPlus(v) | UnaryMinus(v) | LogicalNot(v) => validate_arithmetic(v, depth + 1)?,
        _ => {
            return Err(
                "unsupported arithmetic operator (supported: + - * / % and unary + - !)".into(),
            );
        }
    }
    Ok(())
}
