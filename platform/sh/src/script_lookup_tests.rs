use super::*;

fn script_shell(text: &[u8]) -> Shell<Fake> {
    let mut host = fake();
    host.files.insert("/bin/cc".into(), text.to_vec());
    // A native attempt must reproduce the guest loader's script refusal.
    host.programs.insert(
        "/bin/cc".into(),
        Err(io::Error::new(io::ErrorKind::InvalidData, "not executable")),
    );
    Shell::new(host, "/tmp".into())
}

#[test]
fn bare_script_uses_bin_lookup_arguments_and_isolated_scope() {
    for interpreter in ["/bin/sh", "/bin/absd-sh"] {
        let mut shell = script_shell(
            format!("#!{interpreter}\necho \"$0:$#:$1:$2\"; export LOCAL=inside; cd /; exit 7\n")
                .as_bytes(),
        );
        shell
            .host
            .files
            .insert("/tmp/cc".into(), b"#!/bin/sh\necho WRONG\n".to_vec());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line("PATH=/tmp cc 'one two' ''", &mut out, &mut err);
        assert_eq!(shell.status, 7, "{}", String::from_utf8_lossy(&err));
        assert_eq!(out, b"/bin/cc:2:one two:\n");
        assert!(err.is_empty());
        assert_eq!(shell.cwd, "/tmp");
        assert!(
            shell.host.runs.is_empty(),
            "script must not reach native loader"
        );
        out.clear();
        shell.run_line("echo ${LOCAL:-outside}", &mut out, &mut err);
        assert_eq!(out, b"outside\n");
    }
}

#[test]
fn bare_script_keeps_explicit_path_interpreter_refusals() {
    for interpreter in ["/bin/other", "/bin/sh -e", "", "/usr/bin/env sh"] {
        let mut shell = script_shell(format!("#!{interpreter}\necho WRONG\n").as_bytes());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        shell.run_line("cc", &mut out, &mut err);
        assert_eq!(shell.status, STATUS_USAGE);
        assert!(out.is_empty());
        assert!(String::from_utf8_lossy(&err).contains("unsupported shebang"));
        assert!(shell.host.runs.is_empty());
    }
}

#[test]
fn bare_script_preserves_redirect_and_authority_refusals() {
    let mut shell = script_shell(b"#!/bin/sh\necho SCRIPT\n");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("cc < /etc/motd", &mut out, &mut err);
    assert_eq!(shell.status, STATUS_USAGE);
    assert!(out.is_empty());
    assert!(shell.host.runs.is_empty());
    assert!(String::from_utf8_lossy(&err).contains("input redirection on interpreted"));
    for prefix in ["ro", "nofs"] {
        let mut shell = script_shell(b"#!/bin/sh\necho WRONG\n");
        shell.run_line(&format!("{prefix} cc"), &mut out, &mut err);
        assert_eq!(shell.status, STATUS_REFUSED);
        assert!(
            out.is_empty(),
            "limited authority must not enter the authority-holding interpreter"
        );
    }
}

#[test]
fn builtin_and_plain_file_dispatch_remain_unchanged() {
    let mut shell = script_shell(b"echo NOT_A_DIRECT_SCRIPT\n");
    shell
        .host
        .files
        .insert("/bin/echo".into(), b"#!/bin/sh\necho WRONG\n".to_vec());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("echo builtin", &mut out, &mut err);
    assert_eq!(out, b"builtin\n");
    out.clear();
    shell.run_line("cc", &mut out, &mut err);
    assert_eq!(shell.status, STATUS_REFUSED);
    assert!(out.is_empty());
    assert_eq!(shell.host.runs[0].0, "/bin/cc");
}

#[test]
fn explicit_script_keeps_original_positional_zero() {
    let mut shell = script_shell(b"#!/bin/sh\necho \"$0:$1\"\n");
    shell
        .host
        .files
        .insert("/tmp/local".into(), b"#!/bin/sh\necho \"$0:$1\"\n".to_vec());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("./local 'one two'", &mut out, &mut err);
    assert_eq!(shell.status, 0);
    assert_eq!(out, b"./local:one two\n");
    assert!(err.is_empty());
}

#[test]
fn bare_script_output_redirection_uses_existing_shell_streams() {
    let mut shell = script_shell(b"#!/bin/absd-sh\necho \"$1\"\n");
    shell.host.writable = true;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    shell.run_line("cc 'one two' > result", &mut out, &mut err);
    assert_eq!(shell.status, 0);
    assert!(out.is_empty() && err.is_empty());
    assert_eq!(shell.host.written.borrow()["/tmp/result"], b"one two\n");
    assert!(shell.host.runs.is_empty());
}
