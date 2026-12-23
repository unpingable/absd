//! Served worker and optional frontend configuration.

use crate::conn;
use std::path::PathBuf;
use std::time::Duration;

#[cfg(feature = "ssh")]
const HOST_KEY_PATH: &str = "/ssh/host_ed25519_seed";
#[cfg(not(feature = "ssh"))]
const HOST_KEY_PATH: &str = "";
#[cfg(feature = "ssh")]
const AUTHORIZED_KEYS_PATH: &str = "/ssh/authorized_keys";
#[cfg(not(feature = "ssh"))]
const AUTHORIZED_KEYS_PATH: &str = "";
#[cfg(feature = "ssh")]
const ADMIN_KEYS_PATH: &str = "/ssh/admin_keys";
#[cfg(not(feature = "ssh"))]
const ADMIN_KEYS_PATH: &str = "";

/// How an `exec` request's command string becomes a child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecMode {
    /// `<shell> -c <command>`, as OpenSSH runs it: the shell parses.
    Shell,
    /// The command split on ASCII whitespace; the first word names the
    /// program (a bare name is looked up in `bin_dir`). No quoting.
    Argv,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// This worker starts with no transport or optional shell profile.
    pub safe_mode: bool,
    pub listen: String,
    pub host_key: PathBuf,
    pub authorized_keys: PathBuf,
    /// #234: management credential class keys (absent: no management login).
    #[cfg_attr(not(target_os = "absd"), allow(dead_code))]
    pub admin_keys: PathBuf,
    pub shell: PathBuf,
    pub exec_mode: ExecMode,
    pub bin_dir: PathBuf,
    pub limits: conn::Limits,
    pub max_connections: usize,
    pub regenerate_host_key: bool,
    /// Qualification only (a separately built `sshd-controls.elf`, whose
    /// arguments are fixed at build time; scripts/run-contain-matrix.sh):
    /// the `exec` words `qualification-kill-shells` (kill every session's
    /// shell without End) and `qualification-sshd-exit` (exit at once with
    /// sessions running). The installed sshd never has it.
    pub qualification_controls: bool,
}

impl Config {
    #[cfg(any(target_os = "absd", test))]
    pub fn initial_cwd(&self, command: &conn::Command) -> &'static str {
        match command {
            conn::Command::Shell | conn::Command::Sftp => "/home/operator",
            conn::Command::Exec(_) => "/",
        }
    }

    pub fn defaults() -> Self {
        Config {
            safe_mode: false,
            listen: "0.0.0.0:22".into(),
            host_key: HOST_KEY_PATH.into(),
            authorized_keys: AUTHORIZED_KEYS_PATH.into(),
            admin_keys: ADMIN_KEYS_PATH.into(),
            shell: if cfg!(target_os = "absd") { "/bin/absd-sh" } else { "/bin/sh" }.into(),
            // On ABSD an exec runs the named program as sshd's own child
            // (see README "SSH"); the Linux reference runs `sh -c`.
            exec_mode: if cfg!(target_os = "absd") { ExecMode::Argv } else { ExecMode::Shell },
            bin_dir: "/bin".into(),
            limits: conn::Limits {
                auth_timeout: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(1800),
                max_auth_failures: 6,
            },
            max_connections: 4,
            regenerate_host_key: false,
            qualification_controls: false,
        }
    }

    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut config = Self::defaults();
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{flag} needs a value"));
            let millis = |v: String| {
                v.parse::<u64>().map(Duration::from_millis).map_err(|_| format!("{flag}: not a number"))
            };
            match flag.as_str() {
                #[cfg(any(target_os = "absd", test))]
                "--safe-mode" if !config.safe_mode => config.safe_mode = true,
                #[cfg(feature = "ssh")]
                "--listen" => config.listen = value()?,
                #[cfg(feature = "ssh")]
                "--host-key" => config.host_key = value()?.into(),
                #[cfg(feature = "ssh")]
                "--authorized-keys" => config.authorized_keys = value()?.into(),
                #[cfg(feature = "ssh")]
                "--admin-keys" => config.admin_keys = value()?.into(),
                "--shell" => config.shell = value()?.into(),
                "--bin-dir" => config.bin_dir = value()?.into(),
                "--exec" => {
                    config.exec_mode = match value()?.as_str() {
                        "shell" => ExecMode::Shell,
                        "argv" => ExecMode::Argv,
                        other => return Err(format!("--exec {other}: shell or argv")),
                    }
                }
                #[cfg(feature = "ssh")]
                "--auth-timeout-ms" => config.limits.auth_timeout = millis(value()?)?,
                #[cfg(feature = "ssh")]
                "--idle-timeout-ms" => config.limits.idle_timeout = millis(value()?)?,
                #[cfg(feature = "ssh")]
                "--max-auth-failures" => {
                    config.limits.max_auth_failures =
                        value()?.parse().map_err(|_| "--max-auth-failures: not a number")?
                }
                #[cfg(feature = "ssh")]
                "--max-connections" => {
                    config.max_connections =
                        value()?.parse().map_err(|_| "--max-connections: not a number")?
                }
                #[cfg(feature = "ssh")]
                "--regenerate-host-key" => config.regenerate_host_key = true,
                "--qualification-controls" => config.qualification_controls = true,
                other => return Err(format!("unknown argument {other}")),
            }
        }
        Ok(config)
    }

    /// Whether a session command runs as the shell (which keeps the spawn
    /// right, gets spare filesystem channels for its commands, and gets
    /// the session control channel): a `shell` request, any `exec` in shell
    /// mode, and in argv mode an `exec` whose text uses the shell's syntax
    /// (operators, quoting, expansion, assignments or script builtins),
    /// such as `cat > FILE`, the upload half of file transfer, or invokes
    /// the installed cc script.
    pub fn runs_shell(&self, command: &conn::Command) -> bool {
        match command {
            conn::Command::Shell => true,
            conn::Command::Sftp => false,
            conn::Command::Exec(text) => {
                self.exec_mode == ExecMode::Shell || package_launch_exec(text) || shell_syntax(text) || !self.direct(text)
            }
        }
    }

    /// Whether an argv-mode `exec` runs its first word as sshd's own child:
    /// a bare name (`/bin/NAME`) or exactly `/bin/NAME`. sshd reads a
    /// program image with its own filesystem authority, which holds `/bin`
    /// but not the session's mounts, so any other path (an uploaded program
    /// in `/home/operator`, say) runs under `absd-sh -c`, which reads it
    /// with the session's authority instead. Neither way can sshd's own
    /// mounts (`/ssh`) be read for a session.
    fn direct(&self, text: &str) -> bool {
        let Some(first) = text.split_ascii_whitespace().next() else { return true };
        if !first.contains('/') {
            return true;
        }
        // `--bin-dir /bin/` names the same directory as `/bin`.
        let configured = self.bin_dir.to_string_lossy();
        let bin = configured.trim_end_matches('/');
        first
            .strip_prefix(bin)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|name| !name.is_empty() && !name.contains('/') && name != "." && name != "..")
    }

    /// The program a session command runs, as a fault report names it:
    /// the argv[0] `argv` gives (the shell for a line it parses).
    // Unused in the Linux host build outside tests; used on ABSD.
    #[allow(dead_code)]
    pub fn program(&self, command: &conn::Command) -> String {
        self.argv(command)
            .ok()
            .and_then(|argv| argv.into_iter().next())
            .unwrap_or_else(|| conn::program_name(command))
    }

    /// Native SSH and local console sessions share this startup policy.
    pub fn session_argv(
        &self,
        command: &conn::Command,
        has_terminal: bool,
    ) -> Result<Vec<String>, String> {
        let mut argv = self.argv(command)?;
        if !self.safe_mode && has_terminal
            && matches!(command, conn::Command::Shell)
            && matches!(argv[0].as_str(), "/bin/absd-sh" | "/bin/sh")
        {
            argv.push("-l".into());
        }
        Ok(argv)
    }

    /// The program and arguments a session command runs.
    pub fn argv(&self, command: &conn::Command) -> Result<Vec<String>, String> {
        let shell = self.shell.to_string_lossy().into_owned();
        match (command, self.exec_mode) {
            (conn::Command::Shell, _) => Ok(vec![shell]),
            #[cfg(feature = "ssh")]
            (conn::Command::Sftp, _) => Ok(vec![self.bin_dir.join("absd-sftp").to_string_lossy().into_owned()]),
            // The subsystem is an SSH frontend's request; without one there
            // is no worker to run and nothing installed to name.
            #[cfg(not(feature = "ssh"))]
            (conn::Command::Sftp, _) => Err("no file-transfer subsystem in this image".into()),
            (conn::Command::Exec(text), ExecMode::Shell) => Ok(vec![shell, "-c".into(), text.clone()]),
            (conn::Command::Exec(text), ExecMode::Argv) if package_launch_exec(text) || shell_syntax(text) || !self.direct(text) => {
                Ok(vec![shell, "-c".into(), text.clone()])
            }
            (conn::Command::Exec(text), ExecMode::Argv) => {
                let mut words: Vec<String> = text.split_ascii_whitespace().map(str::to_owned).collect();
                let Some(first) = words.first_mut() else { return Err("empty command".into()) };
                if !first.contains('/') {
                    *first = self.bin_dir.join(&*first).to_string_lossy().into_owned();
                }
                Ok(words)
            }
        }
    }
}

/// An `exec` text only the shell can run: a pipeline, a redirection, a
/// list, a quoted word, or the installed compiler script.
fn package_launch_exec(text: &str) -> bool {
    let mut words = text.split_ascii_whitespace();
    matches!(words.next(), Some("pkg" | "/bin/pkg"))
        && words.next() == Some("run")
        && words.next().is_some()
}

fn shell_syntax(text: &str) -> bool {
    if text.contains(['|', '<', '>', '"', '\'', ';', '&', '$', '`', '\\', '*', '?', '[', ']', '~', '(', ')', '{', '}', '\n', '#']) { return true; }
    let mut words = text.split_ascii_whitespace();
    let first = words.next().unwrap_or("");
    // cc and access run sequence native stages; they need the shell's spawn right.
    if matches!(first, "cc" | "/bin/cc") || (first == "access" && words.next() == Some("run")) { return true; }
    first.contains('=') || matches!(first,
        "sh" | "/bin/sh" | "absd-sh" | "/bin/absd-sh" | "cd" | "exit" |
        "status" | "help" | "authpath" | "/bin/authpath" | "task" | "clock" | "hostname" | "config" | "svc" | "true" | "false" | ":" | "export" | "unset" | "alias" | "unalias" |
        "set" | "shift" | "break" | "continue" | "." | "if" | "for" |
        "while" | "until" | "case" | "!" | "ro" | "nofs" | "net" | "shutdown" | "reboot")
}


#[cfg(test)]
mod tests {
    use super::{Config, ExecMode, conn::Command};

    #[test]
    fn safe_shell_skips_login_customization() {
        let config = Config::parse(["--safe-mode".into()]).unwrap();
        assert!(config.safe_mode);
        assert_eq!(config.session_argv(&Command::Shell, true).unwrap().len(), 1);
        assert!(Config::parse(["--safe-mode".into(), "--safe-mode".into()]).is_err());
    }

    #[test]
    fn r2_session_login_flag_is_only_for_the_native_interactive_shell() {
        let mut config = Config::defaults();
        for path in ["/bin/absd-sh", "/bin/sh", "/bin/custom-shell"] {
            config.shell = path.into();
            for exec_mode in [ExecMode::Argv, ExecMode::Shell] {
                config.exec_mode = exec_mode;
                let expected = if path == "/bin/custom-shell" {
                    vec![path]
                } else {
                    vec![path, "-l"]
                };
                assert_eq!(
                    config.session_argv(&Command::Shell, true).unwrap(),
                    expected
                );
                assert_eq!(config.session_argv(&Command::Shell, false).unwrap(), [path]);
                let command = Command::Exec("echo $PATH".into());
                for has_terminal in [true, false] {
                    assert_eq!(
                        config.session_argv(&command, has_terminal).unwrap(),
                        [path, "-c", "echo $PATH"]
                    );
                    #[cfg(feature = "ssh")]
                    assert_eq!(
                        config.session_argv(&Command::Sftp, has_terminal).unwrap(),
                        ["/bin/absd-sftp"]
                    );
                    #[cfg(not(feature = "ssh"))]
                    assert!(config.session_argv(&Command::Sftp, has_terminal).is_err());
                }
            }
        }
    }

    #[test]
    fn shell_requests_start_in_home_while_exec_keeps_root() {
        let mut config = Config::defaults();
        for mode in [ExecMode::Argv, ExecMode::Shell] {
            config.exec_mode = mode;
            assert_eq!(config.initial_cwd(&Command::Shell), "/home/operator");
            for text in ["pwd", "cat relative.txt", "echo quoted > file", "sh -s"] {
                assert_eq!(config.initial_cwd(&Command::Exec(text.into())), "/");
            }
        }
    }

    #[test]
    fn sftp_is_a_direct_worker_without_shell_authority_in_either_exec_mode() {
        let mut config = Config::defaults();
        config.bin_dir = "/trusted/bin".into();
        for mode in [ExecMode::Shell, ExecMode::Argv] {
            config.exec_mode = mode;
            #[cfg(feature = "ssh")]
            assert_eq!(config.argv(&Command::Sftp).unwrap(), ["/trusted/bin/absd-sftp"]);
            #[cfg(not(feature = "ssh"))]
            assert!(config.argv(&Command::Sftp).is_err());
            assert!(!config.runs_shell(&Command::Sftp));
            assert_eq!(config.initial_cwd(&Command::Sftp), "/home/operator");
        }
    }

    #[test]
    fn exec_texts_with_shell_syntax_run_as_the_shell() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        let exec = |text: &str| Command::Exec(text.into());
        assert_eq!(config.argv(&exec("cat /home/operator/f")).unwrap(), ["/bin/cat", "/home/operator/f"]);
        assert!(!config.runs_shell(&exec("cat /home/operator/f")));
        for text in ["cat > /home/operator/f", "cat >> f", "wc -l < f", "ls | wc -l", "echo \"a b\"", "mkdir d && ls d",
                     "cd /etc; pwd", "false || echo no"] {
            assert_eq!(config.argv(&exec(text)).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
            assert!(config.runs_shell(&exec(text)), "{text}");
        }
        assert!(config.runs_shell(&Command::Shell));
        for text in ["pkg run minigzip", "/bin/pkg run minigzip --", "/bin/pkg run pkg-authority-witness"] {
            assert_eq!(config.argv(&exec(text)).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
            assert!(config.runs_shell(&exec(text)), "{text}");
        }
        for text in ["pkg install archive digest", "/bin/pkg list", "/bin/pkg-runner run minigzip"] {
            assert!(!config.runs_shell(&exec(text)), "{text}");
        }
    }

    #[test]
    fn bare_access_run_uses_the_shell_without_rerouting_other_programs() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        let text = "  access run --ro /home/operator -- cat /home/operator/f";
        let command = Command::Exec(text.into());
        assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text]);
        assert!(config.runs_shell(&command));
        for (text, expected) in [
            ("/bin/access run --ro /home/operator -- cat /home/operator/f",
             vec!["/bin/access", "run", "--ro", "/home/operator", "--", "cat", "/home/operator/f"]),
            ("access show /home/operator", vec!["/bin/access", "show", "/home/operator"]),
            ("accessory run -- cat", vec!["/bin/accessory", "run", "--", "cat"]),
            ("cat /home/operator/f", vec!["/bin/cat", "/home/operator/f"]),
        ] {
            let command = Command::Exec(text.into());
            assert_eq!(config.argv(&command).unwrap(), expected, "{text}");
            assert!(!config.runs_shell(&command), "{text}");
        }
    }

    #[test]
    fn shell_expansions_and_script_builtins_keep_the_shell_authority() {
        let mut config = Config::defaults(); config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        for text in ["echo 'two words'", "echo $HOME", "echo `pwd`", "echo *.txt", "echo a?", "echo [ab]", "echo a\\ b", "echo ~", "X=value", "export X", "cd /", "sh task.sh", "/bin/sh task.sh", "set -- a", "echo first\necho second", "# comment"] {
            let command = Command::Exec(text.into());
            assert!(config.runs_shell(&command), "{text}");
            assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
        }
    }

    #[test]
    fn https_fetch_uses_the_existing_net_session_prefix() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        let text = "net https-fetch https://sources.example/source.tar.gz source.tar.gz";
        let lookup = Command::Exec(text.into());
        assert!(config.runs_shell(&lookup));
        assert_eq!(config.argv(&lookup).unwrap(), ["/bin/absd-sh", "-c", text]);
        let explicit = Command::Exec("/bin/net https-fetch".into());
        assert!(!config.runs_shell(&explicit));
    }

    #[test]
    fn svc_runs_only_in_a_session_shell_and_a_direct_program_gets_no_control() {
        // `ssh host svc ...` is run by the authenticated session's shell (the
        // only child sshd gives a session control channel, absd.rs
        // spawn_session); a directly executed program is not a shell and
        // gets none, so it cannot send SERVICE.
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        for text in ["svc status", "svc stop logd@1"] {
            let command = Command::Exec(text.into());
            assert!(config.runs_shell(&command), "{text}");
            assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
        }
        assert!(!config.runs_shell(&Command::Exec("cat /home/operator/f".into())));
        assert!(!config.runs_shell(&Command::Sftp));
    }

    #[test]
    fn authpath_exec_keeps_the_session_shell() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        for text in ["authpath", "authpath check", "authpath run -- /bin/echo", "/bin/authpath inspect 1"] {
            let command = Command::Exec(text.into());
            assert!(config.runs_shell(&command), "{text}");
            assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
        }
    }

    #[test]
    fn resident_cc_exec_keeps_shell_spawn_and_control_authority() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        for text in ["cc hello.c -o hello", "/bin/cc hello.c -o hello"] {
            let command = Command::Exec(text.into());
            assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
            assert!(config.runs_shell(&command), "{text}");
        }
        for (text, expected) in [
            ("cc1-fe-o0 -version", vec!["/bin/cc1-fe-o0", "-version"]),
            ("cc-other hello.c", vec!["/bin/cc-other", "hello.c"]),
            ("/bin/cc-other hello.c", vec!["/bin/cc-other", "hello.c"]),
        ] {
            let command = Command::Exec(text.into());
            assert_eq!(config.argv(&command).unwrap(), expected, "{text}");
            assert!(!config.runs_shell(&command), "{text}");
        }
    }

    #[test]
    fn operator_clock_exec_uses_the_session_shell_without_a_tty() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        // Exec carries no PTY requirement. Both decisions feed the real
        // spawn path: argv chooses the shell; runs_shell gives it control.
        for text in ["task status", "task submit sleep 10", "clock sync", "clock", "clock status", "clock set 1793836800",
                     "  clock   sync  ", "clock 'status'", "clock set \"1793836800\""] {
            let command = Command::Exec(text.into());
            assert_eq!(config.argv(&command).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
            assert!(config.runs_shell(&command), "{text}");
        }
    }

    #[test]
    fn operator_clock_routing_preserves_direct_programs() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        for (text, expected) in [
            ("date --status", vec!["/bin/date", "--status"]),
            ("/bin/https-document --sample", vec!["/bin/https-document", "--sample"]),
            ("clockwork sync", vec!["/bin/clockwork", "sync"]),
            ("/bin/clock sync", vec!["/bin/clock", "sync"]),
        ] {
            let command = Command::Exec(text.into());
            assert_eq!(config.argv(&command).unwrap(), expected, "{text}");
            assert!(!config.runs_shell(&command), "{text}");
        }
    }

    #[test]
    fn only_bin_programs_run_directly() {
        let mut config = Config::defaults();
        config.exec_mode = ExecMode::Argv;
        config.shell = "/bin/absd-sh".into();
        config.bin_dir = "/bin".into();
        let exec = |text: &str| Command::Exec(text.into());
        for (text, argv) in [("wc -l f", vec!["/bin/wc", "-l", "f"]), ("/bin/wc f", vec!["/bin/wc", "f"])] {
            assert_eq!(config.argv(&exec(text)).unwrap(), argv, "{text}");
            assert!(!config.runs_shell(&exec(text)), "{text}");
        }
        for text in ["/home/operator/prog in.txt", "/home/operator/prog", "./prog", "home/operator/prog",
                     "/bin//wc f", "/bin/./wc", "/bin/../home/operator/prog", "/bin/", "/bin", "/binx/wc",
                     "/ssh/host_ed25519_seed", "/tmp/session-1/prog a b"] {
            assert_eq!(config.argv(&exec(text)).unwrap(), ["/bin/absd-sh", "-c", text], "{text}");
            assert!(config.runs_shell(&exec(text)), "{text}");
        }
        assert!(config.argv(&exec("   ")).is_err());
        // A trailing slash in --bin-dir changes nothing: argv() and
        // runs_shell() agree, and /bin/NAME (https-document's admitted
        // form) stays direct.
        config.bin_dir = "/bin/".into();
        for (text, direct) in [("wc f", true), ("/bin/wc f", true), ("/bin/https-document --sample", true),
                               ("/bin//wc f", false), ("/home/operator/prog", false)] {
            let argv = config.argv(&exec(text)).unwrap();
            assert_eq!(argv[0] == "/bin/absd-sh", !direct, "{text}");
            assert_eq!(config.runs_shell(&exec(text)), !direct, "{text}");
        }
    }
}
