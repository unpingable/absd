//! Real files, native host processes and the production AST/evaluator.
//! This Host adapter tests language/executor planning. ABSD pipe supervision
//! and authority transfer remain target-specific and require guest execution.
use absd_sh::*;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    process::{Command, Stdio},
};

#[derive(Default)]
struct Native {
    installed_cc: Option<std::path::PathBuf>,
}
impl Host for Native {
    type Source = File;
    type Sink = File;
    fn open_read(&mut self, path: &str) -> io::Result<File> {
        // Only the filesystem boundary is translated; the evaluator still
        // resolves bare cc through the default PATH.
        if path == "/bin/cc" && let Some(script) = &self.installed_cc {
            return File::open(script);
        }
        File::open(path)
    }
    fn open_write(&mut self, path: &str, append: bool) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .append(append)
            .truncate(!append)
            .open(path)
    }
    fn is_dir(&mut self, path: &str) -> io::Result<bool> {
        fs::metadata(path).map(|m| m.is_dir())
    }
    fn session_request(&mut self, _: SessionRequest) -> io::Result<(i32, String)> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn run(&mut self, stages: Vec<Stage<File, File>>) -> Vec<Ran> {
        use std::{io::Read, thread};
        type Drain = (usize, thread::JoinHandle<io::Result<Vec<u8>>>, Box<dyn Write>);
        fn output(output: Output<File>, slot: usize, merge: bool,
                  previous: &mut Option<io::PipeReader>, drains: &mut Vec<Drain>, stage: usize)
                  -> (Stdio, Option<Stdio>) {
            let parent = match output {
                Output::Inherit => Some(slot),
                Output::ParentStdout => Some(0),
                Output::ParentStderr => Some(1),
                _ => None,
            };
            if let Some(parent) = parent {
                let stdio = || if parent == 0 { Stdio::from(io::stdout()) } else { Stdio::from(io::stderr()) };
                return (stdio(), merge.then(stdio));
            }
            let (mut reader, writer) = io::pipe().unwrap();
            let second = merge.then(|| Stdio::from(writer.try_clone().unwrap()));
            let sink: Option<Box<dyn Write>> = match output {
                Output::Next => None,
                Output::Shared(sink) => Some(Box::new(sink)),
                Output::Capture(sink) => Some(Box::new(sink)),
                Output::Discard => Some(Box::new(io::sink())),
                _ => unreachable!("resolved destination"),
            };
            if let Some(sink) = sink {
                drains.push((stage, thread::spawn(move || {
                    let mut bytes = Vec::new(); reader.read_to_end(&mut bytes)?; Ok(bytes)
                }), sink));
            } else {
                *previous = Some(reader);
            }
            (Stdio::from(writer), second)
        }
        let mut previous = None;
        let mut children = Vec::new();
        let mut ran = Vec::new();
        let mut drains = Vec::new();
        let mut feeds = Vec::new();
        for (index, stage) in stages.into_iter().enumerate() {
            if let Some(error) = stage.lookup_error {
                drop(previous.take());
                children.push(None);
                ran.push(Ran {
                    exit: Err(error),
                    redirect: None,
                });
                continue;
            }
            assert!(self.installed_cc.is_none() || stage.program != "/bin/cc",
                "installed script reached native loader (must not run Linux cc)");
            let mut cmd = Command::new(stage.program);
            cmd.args(stage.args).current_dir(stage.cwd).env_clear().envs(stage.env);
            let feed: Option<Box<dyn Read + Send>> = match stage.stdin {
                Input::Inherit | Input::Null => { cmd.stdin(Stdio::null()); None },
                Input::Previous => { cmd.stdin(previous.take().map_or_else(Stdio::null, Stdio::from)); None },
                Input::File(file) => Some(Box::new(file)),
                Input::Bytes(bytes) => Some(Box::new(io::Cursor::new(bytes))),
            };
            if let Some(mut source) = feed {
                let (reader, mut writer) = io::pipe().unwrap();
                cmd.stdin(Stdio::from(reader));
                feeds.push(thread::spawn(move || io::copy(&mut source, &mut writer)));
            }
            let merge = matches!(stage.stderr, Output::SameAsStdout);
            let (stdout, alias) = output(stage.stdout, 0, merge, &mut previous, &mut drains, index);
            cmd.stdout(stdout);
            if let Some(stderr) = alias {
                cmd.stderr(stderr);
            } else {
                cmd.stderr(output(stage.stderr, 1, false, &mut previous, &mut drains, index).0);
            }
            match cmd.spawn() {
                Ok(child) => { children.push(Some(child)); ran.push(Ran { exit: Ok(Exit::Other), redirect: None }); },
                Err(error) => { children.push(None); ran.push(Ran { exit: Err(error), redirect: None }); },
            }
            drop(cmd);
        }
        drop(previous);
        for (index, child) in children.into_iter().enumerate() {
            if let Some(mut child) = child { ran[index].exit = child.wait().map(|s| Exit::Code(s.code().unwrap_or(128))); }
        }
        for feed in feeds { let _ = feed.join().unwrap(); }
        for (stage, reader, mut sink) in drains {
            let result = reader.join().unwrap().and_then(|bytes| sink.write_all(&bytes)).and_then(|_| sink.flush());
            if let Err(error) = result { ran[stage].redirect = Some(error); }
        }
        ran
    }
}
struct Workspace(std::path::PathBuf);
impl Workspace {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "absd-shell133-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn shell(&self) -> Shell<Native> {
        Shell::new(Native::default(), self.0.to_str().unwrap().into())
    }
    fn put(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn run(shell: &mut Shell<Native>, text: &str) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(text, &mut out, &mut err);
    (
        shell.status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn command_builtin_probe_reports_shell_names_and_absolute_paths() {
    let workspace = Workspace::new();
    workspace.put("tool", "#!/bin/sh\necho WRONG\n");
    let mut sh = workspace.shell();
    let (status, out, err) = run(
        &mut sh,
        "f() { echo WRONG; }; command -v echo; command -v f; command -v if; \
         command -v command; command -v cat; command -v -- ./tool",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        format!(
            "echo\nf\nif\ncommand\n/bin/cat\n{}/tool\n",
            workspace.0.display()
        )
    );
    assert!(err.is_empty(), "{err}");
}

#[test]
fn command_builtin_probe_misses_silently_and_can_guard_errexit() {
    let workspace = Workspace::new();
    let mut sh = workspace.shell();
    assert_eq!(run(&mut sh, "command -v ."), (0, ".\n".into(), "".into()));
    for name in ["./missing", "./", "getopts"] {
        assert_eq!(
            run(&mut sh, &format!("command -v {name}")),
            (1, "".into(), "".into())
        );
    }
    assert_eq!(
        run(
            &mut sh,
            "set -e; if command -v ./missing; then echo WRONG; fi; echo alive"
        ),
        (0, "alive\n".into(), "".into())
    );
}

#[test]
fn command_builtin_verbose_probe_describes_the_lookup_winner() {
    let workspace = Workspace::new();
    let mut sh = workspace.shell();
    let (status, out, err) = run(
        &mut sh,
        "echo() { :; }; command -V echo; command -V true; command -V if; command -V cat",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "echo is a shell function\ntrue is a shell builtin\nif is a shell keyword\ncat is /bin/cat\n"
    );
    assert!(err.is_empty(), "{err}");
    assert_eq!(
        run(&mut sh, "command -V ./missing"),
        (1, "".into(), "".into())
    );
}

#[test]
fn command_builtin_bypasses_functions_for_builtins_and_native_commands() {
    let workspace = Workspace::new();
    workspace.put("input", "native data\n");
    let mut sh = workspace.shell();
    let (status, out, err) = run(
        &mut sh,
        "echo() { command command -- echo \"fn:$1\"; }; cat() { command echo WRONG; }; \
         echo 'two words'; command echo 'builtin arg'; command cat < input > copied; echo still",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "fn:two words\nbuiltin arg\nfn:still\n");
    assert_eq!(
        fs::read(workspace.0.join("copied")).unwrap(),
        b"native data\n"
    );
    assert!(err.is_empty(), "{err}");
}

#[test]
fn command_builtin_default_path_uses_bin_and_keeps_the_child_environment() {
    let workspace = Workspace::new();
    let mut sh = workspace.shell();
    let (status, out, err) = run(
        &mut sh,
        "export PATH=/nowhere; command -pv printenv; command -p printenv PATH > child-path",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "/bin/printenv\n");
    assert_eq!(
        fs::read(workspace.0.join("child-path")).unwrap(),
        b"/nowhere\n"
    );
    assert!(err.is_empty(), "{err}");
}

#[test]
fn command_builtin_propagates_builtin_script_and_launch_statuses() {
    let workspace = Workspace::new();
    workspace.put("script", "#!/bin/sh\nexit 37\n");
    workspace.put("unlaunchable", "plain file\n");
    let mut sh = workspace.shell();
    assert_eq!(run(&mut sh, "command false"), (1, "".into(), "".into()));
    assert_eq!(
        run(&mut sh, "command ./script || echo script:$?"),
        (0, "script:37\n".into(), "".into())
    );
    for (script, expected) in [
        ("command ./unlaunchable", STATUS_REFUSED),
        (
            "absd_command_function_only() { echo WRONG; }; command absd_command_function_only",
            STATUS_NOT_FOUND,
        ),
    ] {
        let (status, out, _) = run(&mut sh, script);
        assert_eq!(status, expected);
        assert!(out.is_empty(), "{out}");
    }
}

#[test]
fn command_builtin_preserves_return_and_errexit_flow() {
    let workspace = Workspace::new();
    let mut sh = workspace.shell();
    assert_eq!(
        run(
            &mut sh,
            "f() { command return 7; echo WRONG; }; f || echo return:$?"
        ),
        (0, "return:7\n".into(), "".into())
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let flow = sh.run_line("set -e; command false; echo WRONG", &mut out, &mut err);
    assert_eq!(flow, Flow::Exit(1));
    assert_eq!(sh.status, 1);
    assert!(out.is_empty() && err.is_empty());
}

#[test]
fn command_builtin_probe_redirects_output_and_rejects_bad_options() {
    let workspace = Workspace::new();
    let mut sh = workspace.shell();
    assert_eq!(
        run(&mut sh, "command -v echo > probe"),
        (0, "".into(), "".into())
    );
    assert_eq!(fs::read(workspace.0.join("probe")).unwrap(), b"echo\n");
    let (status, out, err) = run(&mut sh, "command -v -V echo");
    assert_eq!(status, STATUS_USAGE);
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("command: -v and -V"), "{err}");
    let (status, out, err) = run(&mut sh, "command -z");
    assert_eq!(status, STATUS_NOT_FOUND);
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("command: invalid option -z"), "{err}");
    assert_eq!(run(&mut sh, "command"), (0, "".into(), "".into()));
}

#[test]
fn quiet_conditions_native_false_guards_keep_branch_and_loop_results() {
    for (script, want, code) in [
        ("if /bin/test -e absent; then echo WRONG; else echo false:$?; fi", "false:1\n", 0),
        ("if /bin/test -e absent; then echo WRONG; elif /bin/test -e also-absent; then echo WRONG; else echo else:$?; fi", "else:1\n", 0),
        ("i=0; while /bin/test $i -lt 2; do i=$((i+1)); echo $i; done", "1\n2\n", 0),
        ("i=0; until /bin/test $i -ge 2; do i=$((i+1)); echo $i; done", "1\n2\n", 0),
        ("/bin/test -e absent || echo recovered", "recovered\n", 0),
        ("/bin/test -e absent && echo WRONG", "", 1),
        ("! /bin/test -e absent; echo negated:$?", "negated:0\n", 0),
    ] {
        let ws = Workspace::new();
        let (status, out, err) = run(&mut ws.shell(), script);
        assert_eq!(status, code, "{script}");
        assert_eq!(out, want, "{script}");
        assert_eq!(err, "", "{script}");
    }
}

#[test]
fn quiet_conditions_inherit_through_functions_groups_and_nested_lists() {
    for script in [
        "f() { /bin/test -e absent; }; if f; then echo WRONG; else echo recovered; fi",
        "if { /bin/test -e absent; /bin/test -e also-absent; }; then echo WRONG; else echo recovered; fi",
        "if true && /bin/test -e absent; then echo WRONG; else echo recovered; fi",
        "if { if /bin/test -e absent; then echo WRONG; fi; /bin/test -e absent; }; then echo WRONG; else echo recovered; fi",
    ] {
        let ws = Workspace::new();
        assert_eq!(run(&mut ws.shell(), script), (0, "recovered\n".into(), "".into()), "{script}");
    }
}

#[test]
fn quiet_conditions_preserve_script_native_and_launch_diagnostics() {
    let ws = Workspace::new();
    ws.put("predicate.sh", "#!/bin/sh\necho predicate diagnostic >&2\n/bin/false\n");
    assert_eq!(run(&mut ws.shell(), "if ./predicate.sh; then echo WRONG; else echo recovered:$?; fi"),
               (0, "recovered:1\n".into(), "predicate diagnostic\n".into()));
    let (status, out, err) = run(&mut ws.shell(), "if ./missing-program; then echo WRONG; else echo recovered:$?; fi");
    assert_eq!((status, out), (0, "recovered:127\n".into()));
    assert!(err.contains("missing-program") && err.contains("not found"), "{err:?}");
    let (status, out, err) = run(&mut ws.shell(), "if /bin/cat absent 2> native-errors; then echo WRONG; else echo recovered:$?; fi");
    assert_eq!((status, out, err), (0, "recovered:1\n".into(), "".into()));
    let native = fs::read_to_string(ws.0.join("native-errors")).unwrap();
    assert!(native.contains("absent") && native.contains("No such file"), "{native:?}");
}

#[test]
fn quiet_conditions_preserve_nonunit_statuses_and_negation() {
    for (script, status, out, err) in [
        ("/bin/bash -c 'exit 7' || echo s:$?", 0, "s:7\n", ""),
        ("if /bin/bash -c 'exit 7'; then :; else echo s:$?; fi", 0, "s:7\n", ""),
        ("while /bin/bash -c 'exit 7'; do :; done; echo s:$?", 0, "s:0\n", ""),
        ("/bin/bash -c 'exit 7' && echo WRONG; echo s:$?", 0, "s:7\n", ""),
        ("! /bin/bash -c 'exit 7'; echo s:$?", 0, "s:0\n", ""),
        ("! /bin/true; echo s:$?", 0, "s:1\n", ""),
        ("/bin/bash -c 'exit 7'", 7, "", "absd-sh: /bin/bash: exit status 7\n"),
        ("if /bin/echo x | /bin/bash -c 'cat >/dev/null; exit 7'; then :; else echo s:$?; fi", 0, "s:7\n", ""),
    ] {
        let ws = Workspace::new();
        assert_eq!(run(&mut ws.shell(), script), (status, out.into(), err.into()), "{script}");
    }
}

#[test]
fn quiet_conditions_restore_reporting_for_ordinary_final_commands_and_errors() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    assert_eq!(run(&mut shell, "if /bin/test -e absent; then echo WRONG; fi; /bin/false"),
               (1, "".into(), "absd-sh: /bin/false: exit status 1\n".into()));
    assert_eq!(run(&mut shell, "true && /bin/false"),
               (1, "".into(), "absd-sh: /bin/false: exit status 1\n".into()));
    let (_, _, err) = run(&mut shell, "if echo $((1 / 0)); then echo WRONG; fi");
    assert!(err.contains("division by zero"), "{err:?}");
    assert_eq!(run(&mut shell, "/bin/false"),
               (1, "".into(), "absd-sh: /bin/false: exit status 1\n".into()));
}
#[test]
fn real_script_arguments_status_environment_and_atomic_edit() {
    let ws = Workspace::new();
    ws.put("task.sh", "#!/bin/sh\nexport OPERATOR='field tech'\necho \"$0:$#:$1\"\n/bin/printenv OPERATOR > env.txt\nif /bin/test -f env.txt; then\nfor word in alpha 'beta gamma'; do echo \"$word\" >> result.txt; done\nfi\necho \"$(/bin/cat env.txt)\"\necho \"$(/bin/cat result.txt | /bin/wc -l)\"\n/bin/cp result.txt result.old\n/bin/sed 's/alpha/revised/' result.old > result.new\n/bin/mv result.new result.txt\n");
    let mut shell = ws.shell();
    let (status, out, err) = run(&mut shell, "sh task.sh first");
    assert_eq!(status, 0, "{err}");
    assert_eq!(err, "");
    assert_eq!(out, "task.sh:1:first\nfield tech\n2\n");
    assert_eq!(
        fs::read_to_string(ws.0.join("result.txt")).unwrap(),
        "revised\nbeta gamma\n"
    );
    assert_eq!(
        run(&mut shell, "echo \"${OPERATOR:-private}\"").1,
        "private\n"
    );
}
#[test]
fn direct_shebang_glob_and_quoted_glob() {
    let ws = Workspace::new();
    ws.put("b.txt", "b");
    ws.put("a.txt", "a");
    ws.put(".hidden.txt", "h");
    ws.put(
        "run",
        "#!/bin/sh\nfor file in *.txt; do echo \"$file\"; done\necho '*.txt' \\*\\.txt\n",
    );
    let (status, out, err) = run(&mut ws.shell(), "./run");
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "a.txt\nb.txt\n*.txt *.txt\n");
}
#[test]
fn loops_functions_positional_and_isolated_substitution() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    let (status, out, err) = run(
        &mut shell,
        "set -- 'one two' three; f() { echo \"$1\"; }; for arg; do f \"$arg\"; done; i=0; while /bin/test $i -lt 3; do i=$((i+1)); if /bin/test $i -eq 2; then continue; fi; echo $i; done; echo \"$(i=9; cd /; echo $i)\"; echo $i; until true; do echo wrong; done; case done in d*) echo matched;; esac",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "one two\nthree\n1\n3\n9\n3\nmatched\n");
    assert_eq!(shell.cwd, ws.0.to_str().unwrap());
}

#[test]
fn return_reports_explicit_and_previous_command_status() {
    let ws = Workspace::new();
    let script = r#"
        zero() { return 0; echo WRONG; }
        widest() { return 00255; echo WRONG; }
        saved() { /bin/sh -c 'exit 42'; s=$?; return "$s"; echo WRONG; }
        previous() { widest; return; echo WRONG; }
        entry() { return; echo WRONG; }
        zero; echo zero:$?
        widest; echo widest:$?
        saved; echo saved:$?
        previous; echo previous:$?
        false; entry; echo entry:$?
    "#;
    assert_eq!(
        run(&mut ws.shell(), script),
        (
            0,
            "zero:0\nwidest:255\nsaved:42\nprevious:255\nentry:1\n".into(),
            String::new()
        )
    );
}

#[test]
fn return_unwinds_loops_and_tested_lists_to_the_call_site() {
    let ws = Workspace::new();
    let script = r#"
        set -e
        first() { for i in a b; do return; echo WRONG; done; echo WRONG; }
        f() {
            while true; do
                for i in a b; do false || return 17 && echo WRONG; done
                echo WRONG
            done
            echo WRONG
        }
        g() { until return 0; do echo WRONG; done; echo WRONG; }
        h() { ! return 21; echo WRONG; }
        set -- parent
        false || first ignored || echo first:$?:$1
        false && echo WRONG
        for i in a b; do f ignored || echo f:$?:$1; break; done
        g && echo g:$?
        h || echo h:$?
    "#;
    assert_eq!(
        run(&mut ws.shell(), script),
        (
            0,
            "first:1:parent\nf:17:parent\ng:0\nh:21\n".into(),
            String::new()
        )
    );
}

#[test]
fn return_from_function_triggers_unsuppressed_errexit() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let flow = shell.run_line(
        "set -e; f() { return 7; }; f; echo WRONG",
        &mut out,
        &mut err,
    );
    assert_eq!(
        (flow, shell.status, out.as_slice()),
        (Flow::Exit(7), 7, &[][..]),
        "stderr: {}",
        String::from_utf8_lossy(&err)
    );
}

#[test]
fn return_from_dot_file_triggers_unsuppressed_errexit() {
    let ws = Workspace::new();
    ws.put("child", "return 7; echo WRONG\n");
    let mut shell = ws.shell();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let flow = shell.run_line("set -e; . ./child; echo WRONG", &mut out, &mut err);
    assert_eq!(
        (flow, shell.status, out.as_slice()),
        (Flow::Exit(7), 7, &[][..]),
        "stderr: {}",
        String::from_utf8_lossy(&err)
    );
}

#[test]
fn return_ends_only_the_innermost_function_or_dot_file() {
    let ws = Workspace::new();
    ws.put("inner", "echo inner:$1; return 11; echo WRONG\n");
    ws.put(
        "outer",
        ". inner inner-arg || echo dot:$?:$1; f || echo f:$?:$1; flag=set; return 12; echo WRONG\n",
    );
    ws.put("previous", "return; echo WRONG\n");
    ws.put("empty", "");
    let script = r#"
        set -- original
        f() { return 13; echo WRONG; }
        g() { . outer outer-arg || echo outer:$?:$1; return 14; echo WRONG; }
        g function-arg || echo g:$?:$1:$flag
        false; . previous || echo previous:$?
        false; . empty; echo empty:$?
    "#;
    assert_eq!(
        run(&mut ws.shell(), script),
        (
            0,
            "inner:inner-arg\ndot:11:outer-arg\nf:13:outer-arg\nouter:12:function-arg\ng:14:original:set\nprevious:1\nempty:0\n".into(),
            String::new()
        )
    );
}

#[test]
fn return_in_subshell_or_substitution_keeps_parent_scope() {
    let ws = Workspace::new();
    let script = r#"
        body() ( return 31; echo WRONG )
        f() {
            x=parent
            ( x=child; return 32; echo WRONG ) || echo subshell:$?:$x
            captured=$(echo child; return 33; echo WRONG) || echo capture:$?:$captured
            body || echo compound:$?
            return 34
            echo WRONG
        }
        f || echo f:$?
    "#;
    assert_eq!(
        run(&mut ws.shell(), script),
        (
            0,
            "subshell:32:parent\ncapture:33:child\ncompound:31\nf:34\n".into(),
            String::new()
        )
    );
}

#[test]
fn return_outside_a_function_or_dot_is_a_recoverable_error() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        shell.run_line("set -e; return 19", &mut out, &mut err),
        Flow::Continue
    );
    assert_eq!(shell.status, 2);
    assert!(out.is_empty());
    let err = String::from_utf8(err).unwrap();
    assert!(
        err.contains("return: outside a function or dot script"),
        "{err}"
    );
    assert_eq!(
        run(&mut shell, "return || echo recovered:$?; echo alive"),
        (0, "recovered:2\nalive\n".into(), err)
    );
}

#[test]
fn return_from_fresh_script_cannot_borrow_function_scope() {
    let ws = Workspace::new();
    ws.put("child", "#!/bin/sh\nreturn 9 || echo script:$?\n");
    let (status, out, err) = run(
        &mut ws.shell(),
        r#"f() { sh -c 'return 8 || echo command:$?'; ./child; return 7; }; f || echo f:$?"#,
    );
    assert_eq!(
        (status, out.as_str()),
        (0, "command:2\nscript:2\nf:7\n"),
        "{err}"
    );
    assert_eq!(
        err.matches("return: outside a function or dot script")
            .count(),
        2,
        "{err}"
    );
}

#[test]
fn return_rejects_malformed_operands_without_unwinding() {
    let ws = Workspace::new();
    for operand in [
        "''",
        "' 1'",
        "'1 '",
        "+1",
        "-1",
        "1x",
        "0x10",
        "１",
        "256",
        "999999999999999999999",
    ] {
        let script =
            format!("f() {{ return {operand} || echo invalid:$?; return 9; }}; f || echo f:$?");
        let (status, out, err) = run(&mut ws.shell(), &script);
        assert_eq!(
            (status, out.as_str()),
            (0, "invalid:2\nf:9\n"),
            "{script}: {err}"
        );
        assert!(
            err.contains("return: expected a decimal status from 0 to 255"),
            "{script}: {err}"
        );
    }
    let (status, out, err) = run(
        &mut ws.shell(),
        "f() { return 1 2 || echo invalid:$?; return 9; }; f || echo f:$?",
    );
    assert_eq!((status, out.as_str()), (0, "invalid:2\nf:9\n"), "{err}");
    assert!(err.contains("return: too many arguments"), "{err}");
}

#[test]
fn return_does_not_bypass_unsupported_builtin_preflight() {
    let ws = Workspace::new();
    let (status, out, err) = run(
        &mut ws.shell(),
        "f() { return 0; }; f; echo WRONG > touched; read value",
    );
    assert_eq!((status, out.as_str()), (2, ""));
    assert!(err.contains("unsupported builtin `read`"), "{err}");
    assert!(!ws.0.join("touched").exists());
}

#[test]
fn script_and_compound_redirects_include_native_children() {
    let ws = Workspace::new();
    ws.put("run", "#!/bin/sh\necho first\n/bin/printf 'second\\n'\n");
    let (status, out, err) = run(
        &mut ws.shell(),
        "sh run > result; { echo third; /bin/cat result; } > combined; echo \"$(/bin/cat combined)\"",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "third\nfirst\nsecond\n");
}
#[test]
fn exported_environment_and_local_assignments_have_bounded_scope() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    let (status, out, err) = run(
        &mut shell,
        "X=outer; export X; X='command local' /bin/printenv X > local; /bin/printenv X > outer; echo \"$(/bin/cat local):$(/bin/cat outer)\"; unset X; echo \"${X:-unset}\"",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "command local:outer\nunset\n");
}
#[test]
fn rejected_constructs_produce_usage_errors_and_no_output() {
    let ws = Workspace::new();
    for text in [
        "{ echo bad; } &",
        "echo bad 2>&3",
        "echo bad <<EOF\ndata\nEOF",
        "{ echo bad; } | /bin/cat",
        "echo $((1/0))",
        "sh run < input",
    ] {
        let (status, out, err) = run(&mut ws.shell(), text);
        assert_eq!(status, 2, "{text}: {err}");
        assert_eq!(out, "", "{text}");
        assert!(!err.is_empty(), "{text}");
    }
}
#[test]
fn capture_overflow_is_a_failure() {
    let ws = Workspace::new();
    ws.put("large", &"x".repeat(MAX_SCRIPT_BYTES + 1));
    let (status, _, err) = run(&mut ws.shell(), "value=$(/bin/cat large)");
    assert_ne!(status, 0, "{err}");
    assert!(err.contains("1 MiB"), "{err}");
}
#[test]
fn literal_empty_arguments_and_quoted_at_preserve_boundaries() {
    let ws = Workspace::new();
    let mut shell = ws.shell();
    let (status, out, err) = run(
        &mut shell,
        "set --; /bin/printf '<%s>\\n' \"$@\" > empty1; echo \"$(/bin/cat empty1)\"; set -- '' 'a b'; /bin/printf '<%s>\\n' \"$@\" > empty2; echo \"$(/bin/cat empty2)\"; echo x${unset}y; echo \"${unset:+bad}\"; echo \"${set:=saved}\"; echo $set",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "<>\n<>\n<a b>\nxy\n\nsaved\nsaved\n");
}

#[test]
fn field_splitting_happens_after_concatenation_and_preserves_quoted_at() {
    let ws = Workspace::new();
    let (status, out, err) = run(
        &mut ws.shell(),
        "value=' one two '; set -- $value'last'; echo \"$#:$1:$2:$3\"; set -- a 'b c'; set -- pre\"$@\"post; echo \"$#:$1:$2\"; HOME=/home/operator; echo ~/notes; export value=$value; echo \"$value\"",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "3:one:two:last\n2:prea:b cpost\n/home/operator/notes\n one two \n"
    );
}

#[test]
fn native_pipeline_from_builtin_and_substitution_trailing_newlines() {
    let ws = Workspace::new();
    let (status, out, err) = run(
        &mut ws.shell(),
        "echo \"$(echo 'hello world' | /bin/cat)\"; echo \"$(/bin/printf 'two\\n\\n')\"",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "hello world\ntwo\n");
}

#[test]
fn empty_script_success_does_not_inherit_failed_parent_status() {
    let ws = Workspace::new();
    ws.put("empty", "#!/bin/sh\n# comment\n");
    let (status, out, err) = run(&mut ws.shell(), "false; ./empty; echo $?");
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "0\n");
}

struct Interrupting {
    calls: usize,
    native: Native,
}
impl Host for Interrupting {
    type Source = File;
    type Sink = File;
    fn open_read(&mut self, p: &str) -> io::Result<File> {
        self.native.open_read(p)
    }
    fn open_write(&mut self, p: &str, a: bool) -> io::Result<File> {
        self.native.open_write(p, a)
    }
    fn is_dir(&mut self, p: &str) -> io::Result<bool> {
        self.native.is_dir(p)
    }
    fn session_request(&mut self, r: SessionRequest) -> io::Result<(i32, String)> {
        self.native.session_request(r)
    }
    fn run(&mut self, s: Vec<Stage<File, File>>) -> Vec<Ran> {
        self.native.run(s)
    }
    fn interrupted(&mut self) -> bool {
        self.calls += 1;
        self.calls == 8
    }
}
#[test]
fn interrupt_inside_builtin_substitution_stops_outer_list() {
    let ws = Workspace::new();
    let mut shell = Shell::new(
        Interrupting {
            calls: 0,
            native: Native::default(),
        },
        ws.0.to_str().unwrap().into(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line(
        "echo \"$(while true; do :; done)\"; echo wrong",
        &mut out,
        &mut err,
    );
    assert_eq!(shell.status, 130);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
}

#[test]
fn capture_overflow_in_argument_prevents_the_outer_command() {
    let ws = Workspace::new();
    ws.put("large", &"x".repeat(MAX_SCRIPT_BYTES + 1));
    let (status, out, err) = run(&mut ws.shell(), "echo \"$(/bin/cat large)\"; echo wrong");
    assert_eq!(status, 2, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("1 MiB"));
}
#[test]
fn cd_defaults_to_home_and_tracks_exported_pwd() {
    let ws = Workspace::new();
    let script = format!(
        "HOME='{}'; cd /; cd; echo \"$PWD:$OLDPWD\"; /bin/printenv PWD > pwd; echo \"$(/bin/cat pwd)\"",
        ws.0.display()
    );
    let (status, out, err) = run(&mut ws.shell(), &script);
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, format!("{}:/\n{}\n", ws.0.display(), ws.0.display()));
}

#[test]
fn startup_home_drives_cd_tilde_and_child_environment() {
    let ws = Workspace::new();
    let home = ws.0.to_str().unwrap().to_string();
    let mut shell = ws.shell();
    shell.set_environment([("HOME".into(), home.clone())]);
    let (status, out, err) = run(
        &mut shell,
        "cd /; cd; pwd; echo ~; /bin/printenv HOME PWD > environment",
    );
    assert_eq!((status, err.as_str()), (0, ""));
    assert_eq!(out, format!("{home}\n{home}\n"));
    assert_eq!(fs::read_to_string(ws.0.join("environment")).unwrap(), format!("{home}\n{home}\n"));

    // Startup policy supplies a value; ordinary explicit exports still work.
    assert_eq!(run(&mut shell, "export HOME=/; cd; pwd"), (0, "/\n".into(), "".into()));
}

#[test]
fn quoted_case_patterns_and_named_user_tilde_remain_literal() {
    let ws = Workspace::new();
    let (status, out, err) = run(
        &mut ws.shell(),
        "case abc in 'a*') echo wrong;; a*) echo matched;; esac; echo ~someone",
    );
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "matched\n~someone\n");
}

#[test]
fn operator_replay_script_is_parsed_by_production_language() {
    // Wrong arity takes the fixture's usage path before touching the filesystem.
    let ws = Workspace::new();
    ws.put(
        "operator-smoke",
        include_str!("../../fixtures/shell-operator-smoke.sh"),
    );
    let (status, out, _) = run(&mut ws.shell(), "sh operator-smoke");
    assert_eq!(status, 2);
    assert_eq!(
        out,
        "usage: sh shell-operator-smoke.sh NEW_WRITABLE_DIRECTORY\n"
    );
}

#[test]
fn unsupported_control_builtins_fail_before_any_program_effect() {
    let ws = Workspace::new();
    for name in [
        "read", "exec", "eval", "local", "getopts", "ulimit", "umask", "fg", "bg",
    ] {
        let (status, out, err) = run(
            &mut ws.shell(),
            &format!("echo BEFORE; if false; then {name}; fi; echo AFTER"),
        );
        assert_eq!(status, 2, "{name}: {err}");
        assert!(out.is_empty(), "{name}: {out}");
    }
}
#[test]
fn prefix_assignments_are_sequential_and_restore_only_the_assigned_keys() {
    let ws = Workspace::new();
    ws.put("library", "LIBRARY=loaded; libfn() { echo function; }\n");
    let text = format!(
        "a=1 b=$a; echo [$b]; f() {{ R=done; }}; X=1 f; echo [$R]; X=1 cd '{}'; echo $PWD; X=1 . library; echo [$LIBRARY]; libfn; echo [${{X:-gone}}]",
        ws.0.display()
    );
    let (status, out, err) = run(&mut ws.shell(), &text);
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        format!(
            "[1]\n[done]\n{}\n[loaded]\nfunction\n[gone]\n",
            ws.0.display()
        )
    );
}
#[test]
fn unsupported_ast_forms_are_refused_before_redirections_or_earlier_commands() {
    let ws = Workspace::new();
    for text in [
        "echo BEFORE > touched; /bin/cat missing 2>&3",
        "echo BEFORE; echo ${name%pattern}",
        "echo BEFORE; echo $((1<<2))",
        "echo BEFORE; { echo AFTER; } &",
    ] {
        let (status, out, err) = run(&mut ws.shell(), text);
        assert_eq!(status, 2, "{text}: {err}");
        assert!(out.is_empty(), "{text}: {out}");
        assert!(!ws.0.join("touched").exists());
    }
}
#[test]
fn inline_script_errors_become_status_for_the_callers_conditional() {
    let ws = Workspace::new();
    ws.put("bad", "echo WRONG\nread value\n");
    for call in ["sh bad", ". bad"] {
        let (status, out, err) = run(
            &mut ws.shell(),
            &format!("if {call}; then echo WRONG; else echo recovered:$?; fi; echo AFTER"),
        );
        assert_eq!(status, 0, "{call}: {err}");
        assert_eq!(out, "recovered:2\nAFTER\n");
        assert!(err.contains("unsupported"), "{err}");
    }
}

#[test]
fn real_child_combined_output_preserves_write_order_and_alias_snapshot() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let mut shell = ws.shell();
    let (status, out, err) = run(&mut shell,
        "./dual -c 'printf out; printf err >&2; printf end' > combined 2>&1; echo \"$(/bin/cat combined)\"; echo \"$(./dual -c 'printf out; printf err >&2' 2>&1 > separated)\"; echo \"$(/bin/cat separated)\"");
    assert_eq!(status, 0, "{err}");
    assert_eq!(err, "");
    assert_eq!(out, "outerrend\nerr\nout\n");
    assert_eq!(fs::read(ws.0.join("combined")).unwrap(), b"outerrend");
    assert_eq!(fs::read(ws.0.join("separated")).unwrap(), b"out");
}

#[test]
fn real_stderr_can_retain_the_pipeline_after_stdout_is_redirected() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let (status, out, err) = run(&mut ws.shell(),
        "./dual -c 'printf out; printf err >&2' 2>&1 > separate | /bin/cat > piped; echo \"$(/bin/cat piped)\"; echo \"$(/bin/cat separate)\"");
    assert_eq!(status, 0, "{err}");
    assert_eq!(err, "");
    assert_eq!(out, "err\nout\n");
}

#[test]
fn real_combined_output_larger_than_pipe_capacity_keeps_child_write_order() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let (status, out, err) = run(&mut ws.shell(),
        "./dual -c 'i=0; while test \"$i\" -lt 20000; do printf \"O%s\\n\" \"$i\"; printf \"E%s\\n\" \"$i\" >&2; i=$((i+1)); done' > combined 2>&1");
    assert_eq!(status, 0, "{err}");
    assert!(out.is_empty() && err.is_empty());
    let expected = (0..20000).map(|i| format!("O{i}\nE{i}\n")).collect::<String>();
    assert!(expected.len() > 65536);
    assert_eq!(fs::read(ws.0.join("combined")).unwrap(), expected.as_bytes());
}

#[test]
fn overwritten_pipe_and_refused_stage_deliver_eof_and_leave_the_next_command_usable() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let mut shell = ws.shell();
    let (status, _, err) = run(&mut shell,
        "./dual -c 'printf only' > separate | /bin/cat > empty; /bin/printf after > after");
    assert_eq!(status, 0, "{err}");
    assert_eq!(fs::read(ws.0.join("separate")).unwrap(), b"only");
    assert!(fs::read(ws.0.join("empty")).unwrap().is_empty());
    assert_eq!(fs::read(ws.0.join("after")).unwrap(), b"after");
    let (status, _, err) = run(&mut shell,
        "./missing 2>&1 | /bin/cat > refused-empty; ./dual -c 'printf out; printf err >&2' > out 2> err");
    assert_eq!(status, 0, "{err}");
    assert!(err.contains("not found"));
    assert!(fs::read(ws.0.join("refused-empty")).unwrap().is_empty());
    assert_eq!(fs::read(ws.0.join("out")).unwrap(), b"out");
    assert_eq!(fs::read(ws.0.join("err")).unwrap(), b"err");
}

#[test]
fn later_open_failure_preserves_earlier_truncation_and_never_starts_the_consumer() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    ws.put("opened", "old contents");
    let mut shell = ws.shell();
    let (status, out, err) = run(&mut shell, "./dual -c 'printf effect > effect' > opened 2> .");
    assert_eq!(status, 1, "{err}");
    assert!(out.is_empty() && !err.is_empty());
    assert!(fs::read(ws.0.join("opened")).unwrap().is_empty());
    assert!(!ws.0.join("effect").exists());
    let (status, out, err) = run(&mut shell, "{ echo wrong; } 2> .; echo restored");
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "restored\n");
}

#[test]
fn real_null_redirections_discard_large_output_preserve_alias_order_and_supply_eof() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let (status, out, err) = run(&mut ws.shell(),
        "./dual -c 'i=0; while test \"$i\" -lt 20000; do printf out; printf err >&2; i=$((i+1)); done' >/dev/null 2>&1; echo \"$(./dual -c 'printf out; printf err >&2' 2>&1 >/dev/null)\"; echo \"$(/bin/cat </dev/null)\"");
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "err\n\n");
    assert!(err.is_empty());
    assert!(fs::read_dir(&ws.0).unwrap().all(|entry| entry.unwrap().file_name() == "dual"));
}

#[test]
fn redirected_failure_keeps_status_without_an_extra_shell_line() {
    let ws = Workspace::new();
    std::os::unix::fs::symlink("/bin/sh", ws.0.join("dual")).unwrap();
    let mut shell = ws.shell();
    let (status, out, err) = run(&mut shell, "./dual -c 'printf native >&2; exit 7' >/dev/null 2>&1");
    assert_eq!(status, 7);
    assert!(out.is_empty() && err.is_empty(), "{out:?} {err:?}");
    let (status, _, err) = run(&mut shell, "./dual -c 'exit 7' >/dev/null");
    assert_eq!(status, 7);
    assert_eq!(err, "absd-sh: ./dual: exit status 7\n");
    let (status, _, err) = run(&mut shell, "./dual -c 'printf native >&2; exit 7' 2> error");
    assert_eq!(status, 7);
    assert!(err.is_empty());
    assert_eq!(fs::read(ws.0.join("error")).unwrap(), b"native");
}

#[test]
fn heredoc_literal_expanded_and_tab_stripped_bodies_use_real_native_stdin() {
    let ws = Workspace::new();
    ws.put("match.txt", "must not glob");
    let mut shell = ws.shell();
    let source = "X='one two'; HOME=/wrong; /bin/cat <<'LITERAL' > literal\n$X ~ *.txt \"double\" 'single' $(echo wrong)\nLITERAL\n/bin/cat <<EXPANDED > expanded\n~ *.txt \"$X\" 'single' $(echo hi) $((2+3)) \\$X\nEXPANDED\n/bin/cat <<-TABS > tabs\n\t\tfirst\n \tspace-keeps-tab\n\tTABS\n/bin/cat <<EMPTY > empty\nEMPTY\necho after";
    let (status, out, err) = run(&mut shell, source);
    assert_eq!((status, out.as_str(), err.as_str()), (0, "after\n", ""));
    assert_eq!(fs::read_to_string(ws.0.join("literal")).unwrap(), "$X ~ *.txt \"double\" 'single' $(echo wrong)\n");
    assert_eq!(fs::read_to_string(ws.0.join("expanded")).unwrap(), "~ *.txt \"one two\" 'single' hi 5 $X\n");
    assert_eq!(fs::read_to_string(ws.0.join("tabs")).unwrap(), "first\n \tspace-keeps-tab\n");
    assert_eq!(fs::read(ws.0.join("empty")).unwrap(), b"");
}

#[test]
fn heredoc_large_feed_pipeline_and_early_consumer_exit_close_input() {
    let ws = Workspace::new();
    let body = "payload\n".repeat(20000);
    let source = format!("/bin/cat <<'EOF' | /bin/cat > result\n{body}EOF\n/bin/head -c 0 <<'EARLY'\n{body}EARLY\necho alive");
    let (status, out, err) = run(&mut ws.shell(), &source);
    assert_eq!((status, out.as_str(), err.as_str()), (0, "alive\n", ""));
    assert_eq!(fs::read_to_string(ws.0.join("result")).unwrap(), body);
}

#[test]
fn heredoc_parameter_defaults_keep_tilde_literal_and_positionals_as_text() {
    let ws = Workspace::new();
    let (status, out, err) = run(&mut ws.shell(), "HOME=/unexpected; set -- 'one two' three; /bin/cat <<EOF > result\n${UNSET:-~} ${UNSET:-\"a b\"} $@\nEOF\n");
    assert_eq!((status, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(fs::read_to_string(ws.0.join("result")).unwrap(), "~ a b one two three\n");
}

#[test]
fn heredoc_manual_recipe_uses_an_explicit_writable_directory() {
    let ws = Workspace::new();
    let source = include_str!("../../man/absd-sh.1");
    let section = source.split_once(".Ss Heredocs\n").unwrap().1;
    let block = section.split_once(".Bd -literal -offset indent\n").unwrap().1.split_once(".Ed").unwrap().0;
    // Neither the initial cwd nor HOME is writable. Only translate the
    // documented operator directory to this host fixture; target verbatim
    // execution is checked separately over real SSH.
    use std::os::unix::fs::PermissionsExt;
    let initial = ws.0.join("initial-read-only");
    fs::create_dir(&initial).unwrap();
    fs::set_permissions(&initial, fs::Permissions::from_mode(0o500)).unwrap();
    let mut shell = Shell::new(Native::default(), initial.to_str().unwrap().into());
    let (status, _, err) = run(&mut shell, &format!("HOME='{}'", initial.display()));
    assert_eq!(status, 0, "{err}");
    let block = block.replace("cd /home/operator\n", &format!("cd '{}'\n", ws.0.display()));
    let transcript = ws.0.join("transcript");
    let result = run(&mut shell, &format!("{{\n{block}}} > {}", transcript.display()));
    fs::set_permissions(&initial, fs::Permissions::from_mode(0o700)).unwrap();
    let (status, out, err) = result;
    assert_eq!((status, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(fs::read_to_string(ws.0.join("transcript")).unwrap(), "$HOME stays literal\noperator: field tech\nsum: 5\n");
}

#[test]
fn script_file_heredoc_uses_script_parameters_and_resumes_after_delimiter() {
    let ws = Workspace::new();
    ws.put("run.sh", "/bin/cat <<EOF > result\nargument: $1\n$(echo nested)\nEOF\necho after\n");
    let (status, out, err) = run(&mut ws.shell(), "sh run.sh 'one two'");
    assert_eq!((status, out.as_str(), err.as_str()), (0, "after\n", ""));
    assert_eq!(fs::read_to_string(ws.0.join("result")).unwrap(), "argument: one two\nnested\n");
}

#[test]
fn heredoc_tab_strip_keeps_interior_tabs_and_never_ends_on_trailing_tab() {
    let ws = Workspace::new();
    let source = "/bin/cat <<-EOF > result\n\ta\tb\t\n\tc\t$((1+1))\td\n\tEOF\t\n\techo leaked > leak\n\tEOF\necho after";
    let (status, out, err) = run(&mut ws.shell(), source);
    assert!(!ws.0.join("leak").exists(), "body text executed after a false delimiter");
    assert_eq!((status, out.as_str(), err.as_str()), (0, "after\n", ""));
    assert_eq!(fs::read_to_string(ws.0.join("result")).unwrap(), "a\tb\t\nc\t2\td\nEOF\t\necho leaked > leak\n");
    let (_, _, err) = run(&mut ws.shell(), "/bin/cat <<-'EOF' > quoted\n\ta\tb\t\n\tEOF\n");
    assert!(err.is_empty());
    assert_eq!(fs::read_to_string(ws.0.join("quoted")).unwrap(), "a\tb\t\n");
}

#[test]
fn heredoc_unquoted_backslashes_match_the_native_reference_shell() {
    let ws = Workspace::new();
    let body = r#"a\"b \"c\"
one\
two
\$X \\ \` \' \a
"#;
    let reference = Command::new("/bin/sh").args(["-c", &format!("X=value; cat <<EOF\n{body}EOF\n")]).output().unwrap();
    assert!(reference.status.success());
    let (status, out, err) = run(&mut ws.shell(), &format!("X=value; /bin/cat <<EOF > result\n{body}EOF\n"));
    assert_eq!((status, out.as_str(), err.as_str()), (0, "", ""));
    assert_eq!(fs::read(ws.0.join("result")).unwrap(), reference.stdout);
}

#[test]
fn heredoc_documented_default_quote_bound() {
    let ws = Workspace::new();
    let (status, _, err) = run(&mut ws.shell(), "/bin/cat <<EOF > default\n${UNSET:-'c'}\nEOF\n");
    assert_eq!(status, 0, "{err}");
    assert_eq!(fs::read_to_string(ws.0.join("default")).unwrap(), "c\n");
}

// #172: Bash-observed delimiter recognition must keep body text inert.
fn delimiter172_case(source: &str, expected: &[u8]) {
    let ws = Workspace::new();
    let reference = Command::new("/bin/bash").args(["--noprofile", "--norc", "-c", source]).current_dir(&ws.0).output().unwrap();
    assert!(reference.status.success(), "{:?}", reference.stderr);
    assert_eq!(fs::read(ws.0.join("body")).unwrap(), expected);
    assert!(!ws.0.join("marker").exists());
    fs::remove_file(ws.0.join("body")).unwrap();
    let (status, out, err) = run(&mut ws.shell(), source);
    assert_eq!(status, 0, "{err}");
    assert_eq!(out.as_bytes(), reference.stdout);
    assert_eq!(err.as_bytes(), reference.stderr);
    assert_eq!(fs::read(ws.0.join("body")).unwrap(), expected);
    assert!(!ws.0.join("marker").exists(), "heredoc body executed as a command");
}

#[test]
fn delimiter172_cr_body_unquoted() {
    delimiter172_case("/bin/cat <<EOF > body\npayload\nEOF\r\necho BAD > marker\nEOF\necho done\n", b"payload\nEOF\r\necho BAD > marker\n");
}

#[test]
fn delimiter172_cr_body_quoted() {
    delimiter172_case("/bin/cat <<'EOF' > body\npayload\nEOF\r\necho BAD > marker\nEOF\necho done\n", b"payload\nEOF\r\necho BAD > marker\n");
}

#[test]
fn delimiter172_quoted_cr_delimiter() {
    delimiter172_case("/bin/cat <<'EOF\r' > body\npayload\nEOF\r\r\necho BAD > marker\nEOF\r\necho done\n", b"payload\nEOF\r\r\necho BAD > marker\n");
}

#[test]
fn delimiter172_joined_unquoted_body() {
    delimiter172_case("/bin/cat <<EOF > body\none\\\nEOF\necho BAD > marker\nEOF\necho done\n", b"oneEOF\necho BAD > marker\n");
}

#[test]
fn delimiter172_quoted_body_no_join() {
    delimiter172_case("/bin/cat <<'EOF' > body\none\\\nEOF\necho done\n", b"one\\\n");
}

#[test]
fn delimiter172_joined_delimiter() {
    delimiter172_case("/bin/cat <<EOF > body\npayload\nEO\\\nF\necho done\n", b"payload\n");
}

#[test]
fn delimiter172_quoted_split_stays_body() {
    delimiter172_case("/bin/cat <<'EOF' > body\nEO\\\nF\nEOF\necho done\n", b"EO\\\nF\n");
}

#[test]
fn delimiter172_even_backslashes() {
    delimiter172_case("/bin/cat <<EOF > body\none\\\\\nEOF\necho done\n", b"one\\\n");
}

#[test]
fn delimiter172_odd_backslashes() {
    delimiter172_case("/bin/cat <<EOF > body\none\\\\\\\nEOF\necho BAD > marker\nEOF\necho done\n", b"one\\EOF\necho BAD > marker\n");
}

#[test]
fn delimiter172_tab_join_unquoted() {
    delimiter172_case("/bin/cat <<-EOF > body\t\n\tone\\\n\tEOF\n\techo BAD > marker\n\tEOF\necho done\n", b"one\tEOF\necho BAD > marker\n");
}

#[test]
fn delimiter172_tab_join_quoted() {
    delimiter172_case("/bin/cat <<-'EOF' > body\n\tone\\\n\tEOF\necho done\n", b"one\\\n");
}

#[test]
fn delimiter172_tab_split_delimiter() {
    delimiter172_case("/bin/cat <<-EOF > body\n\tpayload\n\tEO\\\nF\necho done\n", b"payload\n");
}

#[test]
fn delimiter172_tab_empty_prefix_join() {
    for prefix in ["", "\t"] {
        delimiter172_case(&format!("/bin/cat <<-EOF > body\n{prefix}\\\n\tEOF\necho done\n"), b"");
    }
}

#[test]
fn delimiter172_unquoted_cr_delimiter() {
    delimiter172_case("/bin/cat <<EOF\r > body\npayload\nEOF\necho BAD > marker\nEOF\r\necho done\n", b"payload\nEOF\necho BAD > marker\n");
}

// #182: compare exact control-flow output/status with the real host shell.
// Diagnostic wording belongs to ABSD and is asserted independently.
fn loop_control_182_reference(name: &str, script: &str, diagnostic: &str) {
    let ws = Workspace::new();
    let reference = Command::new("/bin/bash")
        .args(["--noprofile", "--norc", "-c", script])
        .env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C")
        .current_dir(&ws.0).output().unwrap();
    let (status, out, err) = run(&mut ws.shell(), script);
    assert_eq!(Some(status), reference.status.code(), "status [{name}]: {script}");
    assert_eq!(out.as_bytes(), reference.stdout, "stdout [{name}]: {script}");
    assert_eq!(err, diagnostic, "ABSD diagnostic [{name}]: {script}");
}

#[test]
fn loop_control_182_guards() {
    for (name, script, diagnostic) in [
        ("break_while", "while break; do echo BODY; done; echo AFTER", ""),
        ("continue_while", "i=0; while { i=$((i+1)); case $i in 1) continue;; *) false;; esac; }; do echo BODY; break; done; echo AFTER:$i", ""),
        ("break_until", "until break; do echo BODY; done; echo AFTER", ""),
        ("continue_until", "i=0; until { i=$((i+1)); case $i in 1) continue;; *) true;; esac; }; do echo BODY; break; done; echo AFTER:$i", ""),
        ("guard_break_last_body_status", "i=0; while { i=$((i+1)); case $i in 1) true;; *) break;; esac; }; do false; done; echo STATUS:$?; echo AFTER", ""),
        ("continue_until_after_failed_body", "i=0; until { i=$((i+1)); case $i in 1) false;; *) continue;; esac; }; do false; done; echo STATUS:$?; echo AFTER:$i", ""),
        ("negated_continue_while_status", "while ! continue; do echo WRONG; done; echo STATUS:$?; echo AFTER", ""),
        ("negated_break_until_status", "until ! break; do echo WRONG; done; echo STATUS:$?; echo AFTER", ""),
        ("negated_break_while_status", "while ! break; do echo WRONG; done; echo STATUS:$?; echo AFTER", ""),
        ("negated_continue_after_failed_body", "i=0; while { i=$((i+1)); case $i in 1) true;; *) ! continue;; esac; }; do false; done; echo STATUS:$?; echo AFTER:$i", ""),
        ("guard_break_until_after_failed_body", "i=0; until { i=$((i+1)); case $i in 1) false;; *) break;; esac; }; do false; done; echo STATUS:$?; echo AFTER:$i", "")
    ] {
        loop_control_182_reference(name, script, diagnostic);
    }
}

#[test]
fn loop_control_182_function_scopes() {
    for (name, script, diagnostic) in [
        ("break_function", "f() { while break; do echo BODY; done; echo F_AFTER; }; f; echo AFTER", ""),
        ("continue_function", "f() { if continue; then echo THEN; else echo ELSE; fi; echo F_AFTER; }; f; echo AFTER", "absd-sh: continue: outside a loop\n"),
        ("function_called_from_loop", "f() { break; echo F_AFTER; }; for i in 1 2; do f; echo BODY:$i; done; echo AFTER", "absd-sh: break: outside a loop\nabsd-sh: break: outside a loop\n"),
        ("function_defined_inside_body", "for i in 1 2; do f() { break; echo F_AFTER; }; f; echo BODY:$i; done; echo AFTER", "absd-sh: break: outside a loop\nabsd-sh: break: outside a loop\n"),
        ("function_own_loop", "f() { for i in 1 2; do echo F:$i; break; done; echo F_AFTER; }; f; echo AFTER", ""),
        ("function_variables", "i=outer; f() { i=inner; break; echo F_AFTER; }; f; echo I:$i", "absd-sh: break: outside a loop\n"),
        ("caller_break_after_function", "f() { :; }; for i in 1 2; do f; echo BODY:$i; break; done; echo AFTER", ""),
        ("caller_continue_after_function", "f() { :; }; for i in 1 2; do f; continue; echo WRONG; done; echo AFTER", "")
    ] {
        loop_control_182_reference(name, script, diagnostic);
    }
}

#[test]
fn loop_control_182_subshell_scopes() {
    for (name, script, diagnostic) in [
        ("subshell_in_body", "for i in 1 2; do (break; echo SUB_AFTER); echo BODY:$i; done; echo AFTER", "absd-sh: break: outside a loop\nabsd-sh: break: outside a loop\n"),
        ("subshell_in_guard", "while (break; echo SUB_AFTER; false); do echo WRONG; done; echo AFTER", "absd-sh: break: outside a loop\n"),
        ("subshell_own_loop", "for i in 1 2; do (for j in 1 2; do break; done; echo SUB_AFTER); echo BODY:$i; done; echo AFTER", ""),
        ("subshell_variables", "i=outer; (i=inner; break; echo SUB_AFTER); echo I:$i", "absd-sh: break: outside a loop\n")
    ] {
        loop_control_182_reference(name, script, diagnostic);
    }
}

#[test]
fn loop_control_182_outer_requests() {
    for (name, script, diagnostic) in [
        ("break_nested_guard", "for i in 1 2; do while break; do echo WRONG; done; echo BODY:$i; done; echo AFTER", ""),
        ("continue_if_in_body", "for i in 1 2; do if continue; then echo WRONG; fi; echo WRONG; done; echo AFTER", ""),
        ("break_if_in_body", "for i in 1 2; do if break; then echo WRONG; fi; echo WRONG; done; echo AFTER", ""),
        ("negated_break_body", "for i in 1 2; do ! break; echo WRONG; done; echo STATUS:$?; echo AFTER", "")
    ] {
        loop_control_182_reference(name, script, diagnostic);
    }
}

#[test]
fn loop_control_182_invalid_controls() {
    // Steward0436 / #182 explicitly supersedes the old bare-break status2
    // assertion with Bash status0, its diagnostic and same-line recovery.
    for (name, script, diagnostic) in [
        ("break_if", "if break; then echo THEN; else echo ELSE; fi; echo AFTER", "absd-sh: break: outside a loop\n"),
        ("continue_if", "if continue; then echo THEN; else echo ELSE; fi; echo AFTER", "absd-sh: continue: outside a loop\n"),
        ("bare_break_status", "break; echo STATUS:$?; echo AFTER", "absd-sh: break: outside a loop\n"),
        ("bare_continue_status", "continue; echo STATUS:$?; echo AFTER", "absd-sh: continue: outside a loop\n")
    ] {
        loop_control_182_reference(name, script, diagnostic);
    }
}

#[test]
fn loop_control_182_bare_controls_and_unsupported_counts() {
    // #182 / steward0436: zero-argument out-of-loop control is diagnostic
    // status0, explicitly replacing the old status2 bare-break assertion.
    for name in ["break", "continue"] {
        let ws = Workspace::new();
        assert_eq!(run(&mut ws.shell(), name),
            (0, "".into(), format!("absd-sh: {name}: outside a loop\n")));
        let (status, out, err) = run(&mut ws.shell(), &format!("{name} 2; echo WRONG"));
        assert_eq!((status, out), (2, "".into()));
        assert!(err.contains("only the innermost loop"), "{err}");
    }
}

#[test]
fn loop_control_182_restores_function_context_on_error_and_exit() {
    for script in [
        "f() { for i in 1; do echo $((1/0)); done; }; for outer in 1; do f; done",
        "f() { for i in 1; do exit 7; done; }; for outer in 1; do f; done",
    ] {
        let ws = Workspace::new();
        let mut shell = ws.shell();
        let (status, out, err) = run(&mut shell, script);
        assert_eq!(out, "");
        if script.contains("1/0") {
            assert_eq!(status, 2);
            assert!(err.contains("division by zero"), "{err}");
        } else {
            assert_eq!(status, 7);
            assert_eq!(err, "");
        }
        assert_eq!(run(&mut shell, "break; echo AFTER"),
            (0, "AFTER\n".into(), "absd-sh: break: outside a loop\n".into()));
    }
}

#[test]
fn native_cc_script_preserves_outputs_on_stage_failure_and_handles_spaces() {
    let ws = Workspace::new();
    ws.put("installed-cc", include_str!("../../operator/cc"));
    ws.put("cc", "#!/bin/absd-sh\necho WRONG >&2; exit 99\n");
    let kit = ws.0.join("compiler kit");
    fs::create_dir_all(kit.join("bin")).unwrap();
    fs::write(kit.join("cc1.rsp"), "-O0\n").unwrap();
    for (tool, stage) in [("cc1-fe-o0", "front"), ("llc", "object"), ("lld", "link")] {
        // Native tools cannot execute on this host. These controlled stage
        // processes exercise the real shell's sequencing and file effects.
        fs::write(kit.join("bin").join(tool), format!(
            "#!/bin/sh\necho {stage} >> stages\nif test \"${{FAIL_STAGE:-}}\" = {stage}; then echo diagnostic >&2; exit 7; fi\nwhile test \"$#\" -gt 0; do if test \"$1\" = -o; then shift; echo {stage} > \"$1\"; exit 0; fi; shift; done\nexit 2\n"
        )).unwrap();
    }
    ws.put("source file.c", "int main(void) { return 0; }\n");
    let mut shell = ws.shell();
    shell.host.installed_cc = Some(ws.0.join("installed-cc"));
    assert_eq!(run(&mut shell, &format!("export ABSD_CC_ROOT='{}'", kit.display())).0, 0);
    for invocation in ["sh installed-cc", "./installed-cc", "cc"] {
        for (failure, stages) in [("front", "front\n"), ("object", "front\nobject\n"), ("link", "front\nobject\nlink\n")] {
            ws.put("output file", "previous program\n");
            ws.put("stages", "");
            run(&mut shell, &format!("export FAIL_STAGE={failure}"));
            let (status, _, error) = run(&mut shell, &format!("{invocation} 'source file.c' -o 'output file'"));
            assert_eq!(status, 7, "{error}");
            assert!(error.contains("diagnostic"), "{error}");
            assert_eq!(fs::read_to_string(ws.0.join("output file")).unwrap(), "previous program\n");
            assert_eq!(fs::read_to_string(ws.0.join("stages")).unwrap(), stages);
        }
        run(&mut shell, "unset FAIL_STAGE");
        let (status, _, error) = run(&mut shell, &format!("{invocation} 'source file.c' -o 'output file'"));
        assert_eq!(status, 0, "{error}");
        assert_eq!(fs::read_to_string(ws.0.join("output file")).unwrap(), "link\n");
        assert!(!fs::read_dir(&ws.0).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().contains(".cc-")));
    }
    fs::create_dir(ws.0.join("existing-directory")).unwrap();
    let (status, _, _) = run(&mut shell, "cc 'source file.c' -o existing-directory");
    assert_eq!(status, 2);
    assert_eq!(fs::read_dir(ws.0.join("existing-directory")).unwrap().count(), 0);
    let (status, _, _) = run(&mut shell, "cc");
    assert_eq!(status, 2);
    let (status, _, _) = run(&mut shell, "cc 'source file.c' -o 'source file.c'");
    assert_eq!(status, 2);
    let (status, _, _) = run(&mut shell, "cc 'source file.c' -o '././source file.c'");
    assert_eq!(status, 2);
    assert_eq!(fs::read_to_string(ws.0.join("source file.c")).unwrap(), "int main(void) { return 0; }\n");
}

// Keep separate from #200's installed-name/SSH routing fixture.
fn multifile_cc() -> (Workspace, Shell<Native>) {
    let ws = Workspace::new();
    ws.put("cc", include_str!("../../operator/cc"));
    let kit = ws.0.join("compiler kit");
    fs::create_dir_all(kit.join("bin")).unwrap();
    for tool in ["cc1-fe-o0", "llc", "lld"] {
        fs::write(
            kit.join("bin").join(tool),
            format!(
                r#"#!/bin/sh
printf '%s\n' '{tool}' >> stages
for arg do printf '<%s>\n' "$arg" >> stages; done
for arg do
    if test "$arg" = "${{FAIL_INPUT:-}}"; then echo 'fixture compile error' >&2; exit 7; fi
done
while test "$#" -gt 0; do
    if test "$1" = -o; then shift; echo '{tool}' > "$1"; exit 0; fi
    shift
done
exit 8
"#
            ),
        )
        .unwrap();
    }
    ws.put("a.c", "int a(void);\n");
    ws.put("b.c", "int b(void);\n");
    ws.put("a.o", "old a object\n");
    ws.put("b.o", "old b object\n");
    let mut shell = ws.shell();
    assert_eq!(
        run(
            &mut shell,
            &format!("export ABSD_CC_ROOT='{}'", kit.display())
        )
        .0,
        0
    );
    (ws, shell)
}

#[test]
fn native_cc_compile_only_default_and_explicit_output() {
    let (ws, mut shell) = multifile_cc();
    for (command, output) in [
        ("./cc -c a.c", "a.o"),
        ("./cc a.c -o 'other object.o' -c", "other object.o"),
    ] {
        ws.put("stages", "");
        let (status, _, error) = run(&mut shell, command);
        assert_eq!(status, 0, "{command}: {error}");
        assert_eq!(fs::read_to_string(ws.0.join(output)).unwrap(), "llc\n");
        let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
        assert!(stages.starts_with("cc1-fe-o0\n"));
        assert!(stages.contains("\nllc\n"));
        assert!(!stages.contains("\nlld\n"));
    }
    fs::create_dir(ws.0.join("sub")).unwrap();
    ws.put("sub/nested.c", "int nested;\n");
    assert_eq!(run(&mut shell, "./cc -c sub/nested.c").0, 0);
    assert!(ws.0.join("nested.o").exists());
}

#[test]
fn native_cc_links_sources_objects_and_mixed_inputs_in_order() {
    let (ws, mut shell) = multifile_cc();
    for (inputs, fronts, objects) in [
        ("a.o b.o", 0, vec!["<./a.o>", "<./b.o>"]),
        ("a.c b.c", 2, vec!["/1.o>", "/2.o>"]),
        ("b.o a.c", 1, vec!["<./b.o>", "/1.o>"]),
    ] {
        ws.put("stages", "");
        let (status, _, error) = run(&mut shell, &format!("./cc {inputs} -o prog"));
        assert_eq!(status, 0, "{inputs}: {error}");
        assert_eq!(fs::read_to_string(ws.0.join("prog")).unwrap(), "lld\n");
        let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
        assert_eq!(stages.matches("cc1-fe-o0\n").count(), fronts);
        let link = stages.split("lld\n").nth(1).unwrap();
        assert!(
            link.find(objects[0]).unwrap() < link.find(objects[1]).unwrap(),
            "{link}"
        );
    }
    assert_eq!(
        fs::read_to_string(ws.0.join("a.o")).unwrap(),
        "old a object\n"
    );
    assert_eq!(
        fs::read_to_string(ws.0.join("b.o")).unwrap(),
        "old b object\n"
    );
}

#[test]
fn native_cc_passes_include_and_definitions_as_literal_arguments_to_each_frontend() {
    let (ws, mut shell) = multifile_cc();
    let (status, _, error) = run(
        &mut shell,
        "./cc -I 'include dir' a.c -D 'VALUE=$(touch BAD); *' b.c -I ./inc -D ENABLED -I '@include' -o prog",
    );
    assert_eq!(status, 0, "{error}");
    let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
    assert_eq!(
        stages
            .matches(
                "<-I>\n<include dir>\n<-D>\n<VALUE=$(touch BAD); *>\n<-I>\n<./inc>\n<-D>\n<ENABLED>"
            )
            .count(),
        2,
        "{stages}"
    );
    assert_eq!(stages.matches("<-I>\n<./@include>").count(), 2);
    assert!(!stages.split("lld\n").nth(1).unwrap().contains("<-I>"));
    assert!(!ws.0.join("BAD").exists());
}

#[test]
fn native_cc_accepts_both_option_spellings_with_literal_operands() {
    let (ws, mut shell) = multifile_cc();
    let mut previous = None;
    for options in [
        "-I 'include dir.c' -D 'VALUE=$(touch BAD); *' -I ./inc.o -D ENABLED -I '@include' -D EMPTY=",
        "'-Iinclude dir.c' '-DVALUE=$(touch BAD); *' -I./inc.o -DENABLED -I@include -DEMPTY=",
    ] {
        ws.put("stages", "");
        let (status, _, error) = run(&mut shell, &format!("./cc a.c {options} b.c -o prog"));
        assert_eq!(status, 0, "{options}: {error}");
        let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
        let expected = "<-I>\n<include dir.c>\n<-D>\n<VALUE=$(touch BAD); *>\n<-I>\n<./inc.o>\n<-D>\n<ENABLED>\n<-I>\n<./@include>\n<-D>\n<EMPTY=>";
        assert_eq!(stages.matches(expected).count(), 2, "{stages}");
        let link = stages.split("lld\n").nth(1).unwrap();
        assert!(!link.contains("<-I>"), "{link}");
        assert!(!link.contains("<-D>"), "{link}");
        assert!(!ws.0.join("BAD").exists());
        // Scratch names include the invocation pid; compare the option block.
        let operands = stages.split("<-x>").next().unwrap();
        if let Some(previous) = &previous {
            assert_eq!(operands, previous);
        }
        previous = Some(operands.to_owned());
    }
    // Object-only links also discard attached options, including .c/.o suffixes.
    ws.put("stages", "");
    assert_eq!(
        run(
            &mut shell,
            "./cc -Iinclude.c a.o -Iinclude.o -DDEBUG b.o -o prog"
        )
        .0,
        0
    );
    let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
    assert!(stages.starts_with("lld\n"), "{stages}");
    assert!(!stages.contains("include"), "{stages}");
    assert!(!stages.contains("DEBUG"), "{stages}");
}

#[test]
fn native_cc_literal_attached_option_acceptance_scenario() {
    let (ws, mut shell) = multifile_cc();
    ws.put(
        "main.c",
        "#include <pair.h>\nint main(void) { return helper(); }\n",
    );
    ws.put(
        "helper.c",
        "#include <pair.h>\nint helper(void) { return 0; }\n",
    );
    fs::create_dir(ws.0.join("include")).unwrap();
    ws.put("include/pair.h", "int helper(void);\n");
    // Installed /bin/cc lookup belongs to #200. Bind the literal command name
    // to this workspace's script so this host fixture cannot invoke host cc.
    assert_eq!(run(&mut shell, "cc() { ./cc \"$@\"; }").0, 0);
    let (status, _, error) = run(
        &mut shell,
        "cc -Iinclude -DDEBUG -c main.c -o main.o; cc -Iinclude -c helper.c -o helper.o; cc main.o helper.o -o program",
    );
    assert_eq!(status, 0, "{error}");
    assert_eq!(error, "");
    for object in ["main.o", "helper.o"] {
        assert_eq!(fs::read_to_string(ws.0.join(object)).unwrap(), "llc\n");
    }
    assert_eq!(fs::read_to_string(ws.0.join("program")).unwrap(), "lld\n");
    let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
    assert_eq!(stages.matches("cc1-fe-o0\n").count(), 2);
    assert_eq!(stages.matches("llc\n").count(), 2);
    assert_eq!(stages.matches("lld\n").count(), 1);
    assert_eq!(stages.matches("<-I>\n<include>").count(), 2);
    assert_eq!(stages.matches("<-D>\n<DEBUG>").count(), 1);
    let link = stages.split("lld\n").nth(1).unwrap();
    assert!(link.find("<./main.o>").unwrap() < link.find("<./helper.o>").unwrap());
}

#[test]
fn native_cc_second_source_failure_preserves_program_and_compile_failure_preserves_object() {
    let (ws, mut shell) = multifile_cc();
    for (command, failure, output, previous) in [
        (
            "./cc a.c b.c -o prog",
            "./b.c",
            "prog",
            "previous program\n",
        ),
        ("./cc -c a.c", "./a.c", "a.o", "old a object\n"),
    ] {
        ws.put(output, previous);
        ws.put("stages", "");
        run(&mut shell, &format!("export FAIL_INPUT='{failure}'"));
        let (status, _, error) = run(&mut shell, command);
        assert_eq!(status, 7, "{error}");
        assert!(error.contains("fixture compile error"));
        assert_eq!(fs::read_to_string(ws.0.join(output)).unwrap(), previous);
        let stages = fs::read_to_string(ws.0.join("stages")).unwrap();
        assert!(!stages.contains("\nlld\n"));
        assert!(
            !fs::read_dir(&ws.0).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".cc-"))
        );
    }
}

#[test]
fn native_cc_refuses_unsupported_forms_and_aliases_before_starting_tools() {
    use std::os::unix::fs::symlink;
    let (ws, mut shell) = multifile_cc();
    fs::hard_link(ws.0.join("b.o"), ws.0.join("hard.o")).unwrap();
    symlink("b.o", ws.0.join("sym.o")).unwrap();
    for args in [
        "a.c -O2 -o prog",
        "a.c -o prog extra.txt",
        "-c a.c b.c",
        "-c a.o",
        "a.o b.o",
        "a.c -o",
        "a.c -I",
        "a.c -D",
        "a.c -D BAD-NAME -o prog",
        "a.c -D 'F(x)=x' -o prog",
        "a.c -DBAD-NAME -o prog",
        "a.c '-DF(x)=x' -o prog",
        "a.c -D@response -o prog",
        "a.c -D9NAME=1 -o prog",
        "a.c -D=VALUE -o prog",
        "a.c -o prog -o other",
        "a.c -o ''",
        "a.c -I '' -o prog",
        "a.c -D '' -o prog",
        "a.c b.o -o ././b.o",
        "a.c b.o -o hard.o",
        "a.c b.o -o sym.o",
    ] {
        ws.put("stages", "");
        let (status, _, error) = run(&mut shell, &format!("./cc {args}"));
        assert_eq!(status, 2, "{args}: {error}");
        assert!(
            error.contains("cc:") && error.contains("usage: cc"),
            "{args}: {error}"
        );
        assert_eq!(
            fs::read_to_string(ws.0.join("stages")).unwrap(),
            "",
            "{args}"
        );
    }
}

// Workspace names are OUTPUT.cc-PID. A name already taken under this shell's pid
// cannot belong to a running cc (absd-sh interprets one script at a time), so
// it is residue: reclaimed when it holds only cc intermediates, otherwise left
// alone and the next suffix used. Other pids' workspaces are never touched.
fn scratch_dirs(ws: &Workspace) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&ws.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("prog.cc-"))
        .collect();
    names.sort();
    names
}

#[test]
fn native_cc_keeps_foreign_content_under_its_pid_and_builds_beside_it() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    // Foreign content beside an intermediate: the directory is not cc's alone, so not even
    // the intermediate may be removed.
    assert_eq!(run(&mut shell, "mkdir prog.cc-$$; echo sentinel > prog.cc-$$/keep; echo mine > prog.cc-$$/1.o").0, 0);
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert_eq!(fs::read_to_string(ws.0.join("prog")).unwrap(), "lld\n");
    // The foreign directory is untouched; the suffixed workspace was removed.
    assert_eq!(scratch_dirs(&ws), vec![format!("prog.cc-{pid}")]);
    assert_eq!(fs::read_to_string(ws.0.join(format!("prog.cc-{pid}/keep"))).unwrap(), "sentinel\n");
    assert_eq!(fs::read_to_string(ws.0.join(format!("prog.cc-{pid}/1.o"))).unwrap(), "mine\n");
    assert!(fs::read_to_string(ws.0.join("stages")).unwrap().contains(&format!("prog.cc-{pid}-1/1.bc")));
}

#[test]
fn native_cc_reclaims_its_own_stale_intermediates_and_leaves_other_pids_alone() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    // Residue under this pid (an earlier holder, e.g. before a reboot), with every
    // intermediate kind cc writes; and residue under another pid with the same kinds.
    for dir in [format!("prog.cc-{pid}"), "prog.cc-1".to_string()] {
        fs::create_dir(ws.0.join(&dir)).unwrap();
        for file in ["1.bc", "1.o", "2.o", "program"] {
            fs::write(ws.0.join(&dir).join(file), "stale\n").unwrap();
        }
    }
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert!(error.is_empty(), "{error}");
    assert_eq!(fs::read_to_string(ws.0.join("prog")).unwrap(), "lld\n");
    // Own residue reclaimed (same name reused, then removed); the other pid's kept whole.
    assert_eq!(scratch_dirs(&ws), vec!["prog.cc-1".to_string()]);
    for file in ["1.bc", "1.o", "2.o", "program"] {
        assert_eq!(fs::read_to_string(ws.0.join("prog.cc-1").join(file)).unwrap(), "stale\n");
    }
    assert!(fs::read_to_string(ws.0.join("stages")).unwrap().contains(&format!("prog.cc-{pid}/1.bc")));
    // An empty directory under this pid is reclaimed the same way.
    fs::create_dir(ws.0.join(format!("prog.cc-{pid}"))).unwrap();
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert_eq!(scratch_dirs(&ws), vec!["prog.cc-1".to_string()]);
}

#[test]
fn native_cc_never_follows_a_link_at_its_workspace_name() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    fs::create_dir(ws.0.join("elsewhere")).unwrap();
    fs::write(ws.0.join("elsewhere/1.o"), "kept\n").unwrap();
    std::os::unix::fs::symlink("elsewhere", ws.0.join(format!("prog.cc-{pid}"))).unwrap();
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert_eq!(fs::read_to_string(ws.0.join("elsewhere/1.o")).unwrap(), "kept\n");
    assert!(fs::symlink_metadata(ws.0.join(format!("prog.cc-{pid}"))).unwrap().file_type().is_symlink());
    assert_eq!(scratch_dirs(&ws), vec![format!("prog.cc-{pid}")]);
}

// Directories under this pid that are not cc's alone are left whole, so the build
// moves to a suffix: a removable-looking foreign name, a hidden entry, a link that
// leads nowhere, and a plain file at the workspace name.
/// Creates a non-cc shape at a workspace name.
type MakeShape = fn(&std::path::Path);

#[test]
fn native_cc_leaves_every_non_cc_shape_under_its_pid_whole() {
    let pid = std::process::id();
    let cases: [(&str, MakeShape); 4] = [
        ("foreign name beside an intermediate", |d: &std::path::Path| {
            fs::create_dir(d).unwrap();
            for f in ["1notes.o", "2.backup.bc", "1.o"] { fs::write(d.join(f), "kept\n").unwrap(); }
        }),
        ("hidden entry beside an intermediate", |d: &std::path::Path| {
            fs::create_dir(d).unwrap();
            for f in [".keep", "1.o"] { fs::write(d.join(f), "kept\n").unwrap(); }
        }),
        ("dangling link", |d: &std::path::Path| {
            std::os::unix::fs::symlink("nowhere", d).unwrap();
        }),
        ("plain file", |d: &std::path::Path| {
            fs::write(d, "kept\n").unwrap();
        }),
    ];
    for (name, make) in cases {
        let (ws, mut shell) = multifile_cc();
        ws.put("stages", "");
        let dir = ws.0.join(format!("prog.cc-{pid}"));
        make(&dir);
        let before: Vec<(String, String)> = if dir.is_dir() && !dir.is_symlink() {
            let mut v: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| {
                let e = e.unwrap();
                (e.file_name().to_string_lossy().into_owned(), fs::read_to_string(e.path()).unwrap())
            }).collect();
            v.sort();
            v
        } else { vec![] };
        let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
        assert_eq!(status, 0, "{name}: {error}");
        assert_eq!(fs::read_to_string(ws.0.join("prog")).unwrap(), "lld\n", "{name}");
        assert!(fs::read_to_string(ws.0.join("stages")).unwrap().contains(&format!("prog.cc-{pid}-1/1.bc")), "{name}");
        assert!(fs::symlink_metadata(&dir).is_ok(), "{name}: removed");
        if !before.is_empty() {
            let mut after: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| {
                let e = e.unwrap();
                (e.file_name().to_string_lossy().into_owned(), fs::read_to_string(e.path()).unwrap())
            }).collect();
            after.sort();
            assert_eq!(after, before, "{name}: contents changed");
        } else if fs::symlink_metadata(&dir).unwrap().file_type().is_symlink() {
            assert_eq!(fs::read_link(&dir).unwrap(), std::path::PathBuf::from("nowhere"), "{name}");
        } else {
            assert_eq!(fs::read_to_string(&dir).unwrap(), "kept\n", "{name}");
        }
        assert_eq!(scratch_dirs(&ws), vec![format!("prog.cc-{pid}")], "{name}");
    }
}

#[test]
fn native_cc_reclaims_multi_digit_indices() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    let dir = ws.0.join(format!("prog.cc-{pid}"));
    fs::create_dir(&dir).unwrap();
    for f in ["12.o", "12.bc", "3.o", "program"] { fs::write(dir.join(f), "stale\n").unwrap(); }
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert!(fs::read_to_string(ws.0.join("stages")).unwrap().contains(&format!("prog.cc-{pid}/1.bc")));
    assert_eq!(scratch_dirs(&ws), Vec::<String>::new());
}

#[test]
fn native_cc_uses_its_last_suffix_before_giving_up() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    // Base and 1..=15 taken: -16 is the last name tried, and it is used.
    let mut names = vec![format!("prog.cc-{pid}")];
    names.extend((1..=15).map(|n| format!("prog.cc-{pid}-{n}")));
    for name in &names {
        fs::create_dir(ws.0.join(name)).unwrap();
        fs::write(ws.0.join(name).join("keep"), "sentinel\n").unwrap();
    }
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 0, "{error}");
    assert!(fs::read_to_string(ws.0.join("stages")).unwrap().contains(&format!("prog.cc-{pid}-16/1.bc")));
    let mut expected = names.clone();
    expected.sort();
    assert_eq!(scratch_dirs(&ws), expected);
}

#[test]
fn native_cc_gives_up_after_its_suffix_limit_without_touching_anything() {
    let (ws, mut shell) = multifile_cc();
    let pid = std::process::id();
    ws.put("stages", "");
    // The base name and suffixes 1..=16 all hold foreign content: cc stops there.
    let mut names = vec![format!("prog.cc-{pid}")];
    names.extend((1..=16).map(|n| format!("prog.cc-{pid}-{n}")));
    for name in &names {
        fs::create_dir(ws.0.join(name)).unwrap();
        fs::write(ws.0.join(name).join("keep"), "sentinel\n").unwrap();
    }
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o prog");
    assert_eq!(status, 1);
    assert!(error.contains("cc: no free workspace name for ./prog"), "{error}");
    assert_eq!(fs::read_to_string(ws.0.join("stages")).unwrap(), "");
    assert!(!ws.0.join("prog").exists());
    let mut expected = names.clone();
    expected.sort();
    assert_eq!(scratch_dirs(&ws), expected);
    for name in &names {
        assert_eq!(fs::read_to_string(ws.0.join(name).join("keep")).unwrap(), "sentinel\n");
    }
}

#[test]
fn native_cc_reports_a_workspace_it_cannot_create() {
    let (ws, mut shell) = multifile_cc();
    ws.put("stages", "");
    // The output's directory does not exist, so no workspace name can be created:
    // not a collision. mkdir runs once more unsilenced to report it (its own
    // stderr is not captured by this host), cc exits 1 rather than walking the
    // suffixes, and no stage runs.
    let (status, _, error) = run(&mut shell, "./cc a.c b.c -o missing/prog");
    assert_eq!(status, 1);
    assert!(!error.contains("no free workspace name"), "{error}");
    assert_eq!(fs::read_to_string(ws.0.join("stages")).unwrap(), "");
    assert!(!ws.0.join("missing").exists());
}

// Linux /bin/sh is the POSIX oracle. Native intentionally adds diagnostics for
// ordinary failed external commands, so compare status/stdout, not stderr text.
#[cfg(target_os = "linux")]
fn errexit_differential(cases: &[&str]) {
    let mut failures = Vec::new();
    for script in cases {
        let ws = Workspace::new();
        ws.put("child", "false; echo CHILD\n");
        ws.put("disable", "set +e; false; echo SOURCE\n");
        ws.put("enable", "set -e; false; echo WRONG\n");
        ws.put("ignored", "false && echo WRONG\n");
        let expected = Command::new("/bin/sh")
            .args(["-c", script])
            .current_dir(&ws.0)
            .env_clear()
            .output()
            .unwrap();
        assert!(expected.stderr.is_empty(), "oracle error for {script:?}: {:?}", expected);
        let (status, out, err) = run(&mut ws.shell(), script);
        let want = (expected.status.code().unwrap(), String::from_utf8(expected.stdout).unwrap());
        if (status, &out) != (want.0, &want.1) || err.contains("unsupported") {
            failures.push(format!("{script}\nexpected {want:?}, got {:?}, stderr {err:?}", (status, out)));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_ordinary_toggle_and_nonunit_status_differential() {
    errexit_differential(&[
        "false; echo CONTINUED",
        "set -e; false; echo WRONG",
        "set -e; true; echo OK",
        "set -e; set +e; false; echo CONTINUED",
        "set +e; false; set -e; false; echo WRONG",
        "set -e; /bin/sh -c 'exit 7'; echo WRONG",
        "set -e; false\necho WRONG",
        "set -- one two; set -e; echo $1:$2; false; echo WRONG",
        "set -e -- one two; echo $1:$2; false; echo WRONG",
        "set -e +e; false; echo CONTINUED",
        "set -e; set +e -- one two; false; echo $1:$2",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_guards_and_short_circuit_differential() {
    errexit_differential(&[
        "set -e; if false; then echo WRONG; else echo ELSE; fi; echo AFTER",
        "set -e; if false; then :; elif false; then :; fi; echo AFTER",
        "set -e; while false; do echo WRONG; done; echo AFTER",
        "set -e; i=0; until /bin/test $i -eq 1; do i=1; echo BODY; done; echo AFTER",
        "set -e; false && echo WRONG; echo AFTER",
        "set -e; true || false; echo AFTER",
        "set -e; false && true && false; echo AFTER",
        "set -e; false || false || echo RECOVERED; echo AFTER",
        "set -e; true && false; echo WRONG",
        "set -e; false || false; echo WRONG",
        "set -e; ! false; echo AFTER",
        "set -e; ! true; echo AFTER",
        "set -e; ! { false; echo INNER; }; echo AFTER",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_ignored_context_propagation_and_compound_status_differential() {
    errexit_differential(&[
        "set -e; f() { false; echo INNER; }; if f; then echo THEN; fi; echo AFTER",
        "set -e; f() { false; echo INNER; }; f && echo RIGHT; echo AFTER",
        "set -e; f() { false; echo INNER; }; f || echo WRONG; echo AFTER",
        "set -e; f() { false; echo INNER; }; ! f; echo AFTER",
        "set -e; if { false; echo INNER; }; then echo THEN; fi; echo AFTER",
        "set -e; if (false; echo INNER); then echo THEN; fi; echo AFTER",
        "set -e; f() { set -e; false; echo INNER; }; if f; then echo THEN; fi; false; echo WRONG",
        "set -e; f() { false && echo WRONG; }; f; echo AFTER",
        "set -e; { false && echo WRONG; }; echo AFTER",
        "set -e; { ! true; }; echo AFTER",
        "set -e; { true || false; }; echo AFTER",
        "set -e; if { false && echo WRONG; }; then :; else echo ELSE; fi; echo AFTER",
        "set -e; { false || false; }; echo WRONG",
        // POSIX's ignored-failure compound exception explicitly excludes subshells.
        "set -e; (false && echo WRONG); echo WRONG",
        "set -e; (! true); echo WRONG",
        "set -e; f() { false; echo WRONG; }; f; echo WRONG",
        "set -e; { false; echo WRONG; }; echo WRONG",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_subshell_and_substitution_option_scope_differential() {
    errexit_differential(&[
        "set -e; (false; echo WRONG); echo WRONG",
        "set -e; (set +e; false; echo INNER); false; echo WRONG",
        "set +e; (set -e; false; echo WRONG); echo OUTER",
        "set -e; x=$(false; echo WRONG); echo WRONG",
        "set -e; x=$(set +e; false; echo INNER); echo $x; false; echo WRONG",
        "set +e; x=$(set -e; false; echo WRONG); echo OUTER:$?",
        "set -e; echo \"$(false; echo WRONG)\"; echo AFTER",
        "set -e; x=$(false) || echo RECOVERED:$?; echo AFTER",
        "set -e; (set +e); x=$(false; echo WRONG); echo WRONG",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_nested_sh_and_source_option_scope_differential() {
    errexit_differential(&[
        "set -e; sh child; echo AFTER",
        "set -e; sh -c 'false; echo CHILD'; echo AFTER",
        "set -e; . ./disable; false; echo AFTER",
        "set +e; . ./enable; echo WRONG",
        "set -e; sh -e child; echo WRONG",
        "set -e; sh -ec 'false; echo WRONG'; echo WRONG",
        "set +e; sh -ec 'false; echo WRONG'; echo OUTER:$?",
        "set -e; . ./child; echo WRONG",
        "set -e; . ./ignored; echo WRONG",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_loop_body_and_pipeline_last_status_differential() {
    errexit_differential(&[
        "set -e; for i in one two; do echo $i; false; echo WRONG; done; echo WRONG",
        "set -e; while true; do false; echo WRONG; done; echo WRONG",
        "set -e; until false; do false; echo WRONG; done; echo WRONG",
        "set -e; for i in one; do false && echo WRONG; done; echo AFTER",
        "set -e; for i in one; do false || echo RECOVERED; done; echo AFTER",
        "set -e; /bin/false | /bin/true; echo AFTER",
        "set -e; /bin/true | /bin/false; echo WRONG",
        "set -e; /bin/false | /bin/false || echo RECOVERED; echo AFTER",
        "set -e; ! /bin/true | /bin/true; echo AFTER",
    ]);
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_cli_session_modes_differential() {
    for (args, input) in [
        (vec!["-e", "-c", "false; echo WRONG"], ""),
        (vec!["-ec", "false; echo WRONG"], ""),
        (vec!["-ce", "false; echo WRONG"], ""),
        (vec!["-ec", "echo $0:$1; false; echo WRONG", "name", "arg"], ""),
        (vec!["-e", "-c", "set +e; false; echo AFTER"], ""),
        (vec!["-e", "child"], ""),
        (vec!["-e", "-s"], "false\necho WRONG\n"),
        (vec!["-es"], "false\necho WRONG\n"),
        (vec!["-se"], "false\necho WRONG\n"),
        (vec!["-e", "-s"], "set +e\nfalse\necho AFTER\n"),
    ] {
        let ws = Workspace::new();
        ws.put("child", "false; echo WRONG\n");
        let mut oracle = Command::new("/bin/sh")
            .args(&args).current_dir(&ws.0).env_clear()
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().unwrap();
        oracle.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let expected = oracle.wait_with_output().unwrap();
        assert!(expected.stderr.is_empty(), "{args:?}: {expected:?}");
        let owned = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mode = parse_args(&owned).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = session(&mut ws.shell(), mode, &mut io::Cursor::new(input), &mut out, &mut err);
        assert_eq!((status, out), (expected.status.code().unwrap(), expected.stdout), "{args:?}: {}", String::from_utf8_lossy(&err));
    }
}

#[test]
fn errexit_preserves_preflight_refusal_boundary() {
    for script in [
        "set -e; echo WRONG > touched; read value",
        "set -e; echo WRONG > touched; echo $(echo WRONG &)",
        "set -e; echo WRONG > touched; /bin/true 2>&3",
    ] {
        let ws = Workspace::new();
        let (status, out, err) = run(&mut ws.shell(), script);
        assert_eq!(status, 2, "{script}: {err}");
        assert!(out.is_empty(), "{script}: {out}");
        assert!(!err.is_empty(), "{script}");
        assert!(!ws.0.join("touched").exists(), "{script}");
    }
}

#[test]
fn errexit_cli_classification_and_invalid_flags() {
    for args in [vec![], vec!["-e"], vec!["-e", "-e"]] {
        let args = args.into_iter().map(String::from).collect::<Vec<_>>();
        assert!(parse_args(&args).unwrap().is_interactive(), "{args:?}");
    }
    for args in [
        vec!["-e", "-c", "true"], vec!["-ec", "true"],
        vec!["-e", "child"], vec!["-es"], vec!["-se", "arg"],
    ] {
        let args = args.into_iter().map(String::from).collect::<Vec<_>>();
        assert!(!parse_args(&args).unwrap().is_interactive(), "{args:?}");
    }
    assert!(Mode::Errexit(Box::new(Mode::Errexit(Box::new(Mode::Interactive)))).is_interactive());
    for args in [
        vec!["-x"], vec!["-ex"], vec!["-e", "-x"],
        vec!["-ec"], vec!["-ce"], vec!["-e", "-c"], vec!["-e", "--unknown"],
    ] {
        let args = args.into_iter().map(String::from).collect::<Vec<_>>();
        assert!(parse_args(&args).is_err(), "accepted {args:?}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_tested_dot_bash_posix_matches_and_dash_diverges() {
    // Observed on development-host: /bin/sh -> /usr/bin/dash (0.5.12-6ubuntu5),
    // /bin/bash -> /usr/bin/bash (5.2.21-2ubuntu4). This deliberately records
    // the disagreement rather than treating dash and Bash POSIX as equivalent.
    let ws = Workspace::new();
    ws.put("child", "false; echo CHILD\n");
    let script = "set -e; if . ./child; then echo THEN; fi; echo AFTER";
    let bash = Command::new("/bin/bash").args(["--posix", "-c", script])
        .current_dir(&ws.0).env_clear().output().unwrap();
    let dash = Command::new("/bin/dash").args(["-c", script])
        .current_dir(&ws.0).env_clear().output().unwrap();
    eprintln!("tested-dot oracle identities: sh={}, bash={}, dash={}",
        fs::canonicalize("/bin/sh").unwrap().display(),
        fs::canonicalize("/bin/bash").unwrap().display(),
        fs::canonicalize("/bin/dash").unwrap().display());
    assert_eq!(bash.status.code(), Some(0));
    assert_eq!(bash.stdout, b"CHILD\nTHEN\nAFTER\n");
    assert!(bash.stderr.is_empty());
    assert_eq!(dash.status.code(), Some(1));
    assert!(dash.stdout.is_empty());
    assert!(dash.stderr.is_empty());
    let (status, out, err) = run(&mut ws.shell(), script);
    assert_eq!((status, out.as_bytes()), (bash.status.code().unwrap(), bash.stdout.as_slice()));
    assert_eq!(err, "");
}

#[test]
#[cfg(target_os = "linux")]
fn errexit_compound_redirection_failure_is_a_fresh_failure() {
    // Every supported compound AST form; function invocation is checked below.
    let forms = [
        "{ echo BODY; }", "(echo BODY)",
        "if true; then echo BODY; fi", "for i in one; do echo BODY; done",
        "while false; do echo BODY; done", "until true; do echo BODY; done",
        "case x in x) echo BODY;; esac",
    ];
    let mut failures = Vec::new();
    for prior in ["false && true", "! true"] {
        for form in forms {
            let ws = Workspace::new();
            assert!(!ws.0.join("absent").exists());
            let script = format!("set -e; {prior}; {form} > ./absent/output; echo WRONG");
            // Dash uses status2 and Bash1 for this redirection; both must stop.
            for (shell, flags) in [("/bin/sh", vec!["-c"]), ("/bin/bash", vec!["--posix", "-c"])] {
                let oracle = Command::new(shell).args(flags).arg(&script)
                    .current_dir(&ws.0).env_clear().output().unwrap();
                assert!(!oracle.status.success() && oracle.stdout.is_empty(), "{shell}: {script}: {oracle:?}");
            }
            let (status, out, err) = run(&mut ws.shell(), &script);
            if status != 1 || !out.is_empty() || !err.contains("absent/output") {
                failures.push(format!("{script}: status={status} out={out:?} err={err:?}"));
            }
        }
    }
    for prior in ["false && true", "! true"] {
        let ws = Workspace::new();
        let script = format!("set -e; f() {{ echo BODY; }} > ./absent/output; {prior}; f; echo WRONG");
        let (status, out, err) = run(&mut ws.shell(), &script);
        assert_eq!((status, out.as_str()), (1, ""), "{script}: {err}");
    }
    for form in forms {
        let ws = Workspace::new();
        let script = format!("set -e; false && true; if {form} > ./absent/output; then echo WRONG; else echo CAUGHT; fi; echo AFTER");
        let (status, out, err) = run(&mut ws.shell(), &script);
        assert_eq!((status, out.as_str()), (0, "CAUGHT\nAFTER\n"), "{script}: {err}");
        let script = format!("set +e; ! true; {form} > ./absent/output; echo AFTER");
        let (status, out, err) = run(&mut ws.shell(), &script);
        assert_eq!((status, out.as_str()), (0, "AFTER\n"), "{script}: {err}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    errexit_differential(&[
        "set -e; { false && true; }; echo AFTER",
        "set -e; case x in x) false && true;; esac; echo AFTER",
        "set -e; for i in one; do false && true; done; echo AFTER",
    ]);
}

#[test]
fn which_reports_external_programs_without_invoking_them() {
    let workspace = Workspace::new();
    workspace.put("tool", "#!/bin/sh\necho WRONG\n");
    let mut sh = workspace.shell();
    let (status, out, err) = run(&mut sh, "which absent11 cat ./tool ./absent11");
    assert_eq!(status, 1, "{err}");
    assert_eq!(out.lines().next(), Some("/bin/cat"));
    assert_eq!(out.lines().count(), 2);
    assert!(out.ends_with("/tool\n"));
    assert_eq!(run(&mut sh, "which cat"), (0, "/bin/cat\n".into(), "".into()));
    assert_eq!(run(&mut sh, "which").0, 2);
}
