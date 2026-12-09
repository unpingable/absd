use std::process::{Child, Command, Stdio};
struct Size {
    columns: u16,
    rows: u16,
}
struct Terminal {
    term: Option<String>,
    size: Size,
}
struct Config {
    cwd: String,
}
impl Config {
    fn initial_cwd(&self, _: &str) -> &str {
        &self.cwd
    }
}
struct Fixture {
    config: Config,
}
impl Fixture {
    fn directory(name: &str) -> Self {
        // Adapter directories exist on the host and belong to this --work.
        // They do not stand in for Config's separately tested native mapping.
        let cwd = std::path::PathBuf::from(std::env::var_os("ABSD_SESSION_FIXTURE_ROOT").unwrap())
            .join(name);
        std::fs::create_dir(&cwd).unwrap();
        Self { config: Config { cwd: cwd.to_str().unwrap().to_owned() } }
    }

    fn launch(&self, id: u64, terminal: Option<&Terminal>, probe: &str) -> std::io::Result<Child> {
        let command = "fixture";
        // env is an actual child of the shell; this checks ordinary inheritance.
        let argv = ["/bin/sh", "-c", probe];
        /* NATIVE_COMMAND_CONSTRUCTION */
        spawned
    }
}

#[test]
fn session_children_receive_their_own_scratch_path() {
    let fixture = Fixture::directory("scratch");
    let terminal = Terminal {
        term: Some("xterm".into()),
        size: Size {
            columns: 80,
            rows: 24,
        },
    };
    for (id, terminal, expected) in [
        (1, None, b"/tmp/session-1\n".as_slice()),
        (7, Some(&terminal), b"/tmp/session-7\n".as_slice()),
        (
            u64::MAX,
            None,
            b"/tmp/session-18446744073709551615\n".as_slice(),
        ),
    ] {
        let output = fixture
            .launch(id, terminal, "exec /usr/bin/printenv TMPDIR")
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert!(
            output.status.success(),
            "printenv failed: {:?}",
            output.stderr
        );
        assert_eq!(output.stdout, expected);
        assert!(output.stderr.is_empty());
    }
}

fn home_matches_initial_directory(name: &str) {
    let fixture = Fixture::directory(name);
    let output = fixture.launch(3, None,
        "printf 'HOME='; /usr/bin/printenv HOME; printf 'CWD='; /bin/pwd")
        .unwrap().wait_with_output().unwrap();
    assert!(output.status.success(), "child failed: {:?}", output.stderr);
    assert!(output.stderr.is_empty());
    // The expected directory is the fixture input, not a production helper's result.
    let wanted = format!("HOME={}\nCWD={}\n", fixture.config.cwd, fixture.config.cwd);
    assert_eq!(String::from_utf8(output.stdout).unwrap(), wanted);
}

#[test]
fn home_replaces_hostile_inheritance_for_login_directory() {
    home_matches_initial_directory("login home");
}

#[test]
fn home_follows_a_different_exec_initial_directory() {
    home_matches_initial_directory("exec-root");
}

#[test]
fn terminal_metadata_preserves_inheritance_or_sets_and_removes_term() {
    let fixture = Fixture::directory("term");
    let terminal = |term| Terminal { term, size: Size { columns: 80, rows: 24 } };
    let xterm = terminal(Some("xterm".into()));
    let unknown = terminal(None);
    for (terminal, expected) in [
        (None, "hostile-inherited-term\n"),
        (Some(&xterm), "xterm\n"),
        (Some(&unknown), "<unset>\n"),
    ] {
        let output = fixture.launch(4, terminal, "printf '%s\\n' \"${TERM-<unset>}\"")
            .unwrap().wait_with_output().unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(output.stdout, expected.as_bytes());
    }
}
