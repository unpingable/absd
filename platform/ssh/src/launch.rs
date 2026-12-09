//! Session launch authority and the process rights it selects (#288).
use std::io;

use crate::conn::Command;
pub use crate::conn::RemoteSession;

/// A remote start waiting at the native construction owner. The terminal
/// is the queue-time snapshot; conn sends later resizes once installed.
pub struct Queued {
    pub command: Command,
    pub terminal: Option<crate::tty::Terminal>,
    pub session: RemoteSession,
}

pub enum Source {
    Console,
    Remote(RemoteSession),
}

impl Source {
    /// The shared entrance to preparation, including after queue promotion.
    /// All resource acquisition belongs inside the continuation.
    pub fn prepare<T>(
        &self,
        command: &Command,
        profile: Profile,
        prepare: impl FnOnce(Launch) -> io::Result<T>,
    ) -> io::Result<T> {
        prepare(launch_policy(self, command, profile)?)
    }
}

/// Facts about the selected image and boot. A terminal changes I/O only.
#[derive(Clone, Copy, Default)]
pub struct Profile {
    pub shell: bool,
    pub document: bool,
    pub accounted: bool,
    pub nic: bool,
}

/// The session-control channel the child gets, if any. The channel a shell
/// gets (interrupt, end, its requests to sshd) is never inferred from the
/// spawn right: a spawn-capable direct exec still gets only the
/// keyboard/foreground pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `absd-sh`: the session control channel.
    ShellControl,
    /// A direct exec program: the keyboard/foreground pair only.
    Foreground,
    /// The sftp worker and an attached document: neither.
    None,
}

/// The decision for one session child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Launch {
    /// Whether the child keeps the kernel spawn right (bounded, in the
    /// accounted profile, by its session account's ceiling).
    pub spawn: bool,
    pub role: Role,
    /// The shell's network request channels (only where the boot has a NIC).
    pub network: bool,
    pub accounted: bool,
    pub document: bool,
}

/// Validate the authenticated request at use, then choose the child's
/// containment. This makes no reservations and performs no I/O.
pub fn launch_policy(source: &Source, command: &Command, profile: Profile) -> io::Result<Launch> {
    if let Source::Remote(remote) = source {
        remote.validate(command)?;
    }

    let Profile { shell, document, accounted, nic } = profile;
    let (spawn, role) = match command {
        Command::Sftp => (false, Role::None),
        Command::Shell | Command::Exec(_) => {
            let role = if shell {
                Role::ShellControl
            } else if document {
                Role::None
            } else {
                Role::Foreground
            };
            (shell || accounted, role)
        }
    };
    Ok(Launch { spawn, role, network: role == Role::ShellControl && nic, accounted, document })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(command: &Command, shell: bool, document: bool, accounted: bool, nic: bool) -> Launch {
        launch_policy(&Source::Console, command, Profile { shell, document, accounted, nic }).unwrap()
    }

    fn kinds() -> [(Command, &'static str); 4] {
        [(Command::Shell, "shell"), (Command::Exec("make".into()), "exec"),
         (Command::Exec("ls | wc -l".into()), "exec-shell"), (Command::Sftp, "sftp")]
    }

    /// The table for every request kind x profile x shell/document shape the
    /// backend can present. `shell` is what Config::runs_shell answers: always
    /// for Shell, never for Sftp, and for Exec when it parses the line.
    #[test]
    fn policy_table_for_every_request_kind_and_profile() {
        use Role::*;
        let expected = [
            // kind, shell, document, accounted -> spawn, role
            ("shell", true, false, false, true, ShellControl),
            ("shell", true, false, true, true, ShellControl),
            ("exec", false, false, false, false, Foreground),
            ("exec", false, false, true, true, Foreground),
            ("exec", false, true, false, false, None),
            ("exec", false, true, true, true, None),
            ("exec-shell", true, false, false, true, ShellControl),
            ("exec-shell", true, false, true, true, ShellControl),
            ("sftp", false, false, false, false, None),
            ("sftp", false, false, true, false, None),
        ];
        for (name, shell, document, accounted, spawn, role) in expected {
            let (command, _) = kinds().into_iter().find(|(_, n)| *n == name).unwrap();
            for nic in [false, true] {
                let got = decide(&command, shell, document, accounted, nic);
                assert_eq!((got.spawn, got.role), (spawn, role), "{name} shell={shell} document={document} accounted={accounted}");
                assert_eq!(got.network, shell && nic, "{name}: network channels follow the shell only");
            }
        }
    }

    /// SFTP never keeps the spawn right, whatever else a caller passes.
    #[test]
    fn sftp_never_spawns_in_any_profile() {
        for shell in [false, true] {
            for document in [false, true] {
                for accounted in [false, true] {
                    let got = decide(&Command::Sftp, shell, document, accounted, true);
                    assert!(!got.spawn, "sftp kept the spawn right: shell={shell} document={document} accounted={accounted}");
                    assert_eq!(got.role, Role::None);
                    assert!(!got.network);
                }
            }
        }
    }

    /// The control role is not inferred from the spawn right: an accounted
    /// direct exec spawns and still has no shell control channel.
    #[test]
    fn spawn_right_does_not_imply_shell_control() {
        let got = decide(&Command::Exec("make".into()), false, false, true, true);
        assert!(got.spawn);
        assert_eq!(got.role, Role::Foreground);
        assert!(!got.network);
    }

    /// The legacy profile is unchanged: the shell spawns, direct exec and sftp do not.
    #[test]
    fn legacy_profile_is_unchanged() {
        assert!(decide(&Command::Shell, true, false, false, false).spawn);
        assert!(!decide(&Command::Exec("cat".into()), false, false, false, false).spawn);
        assert!(!decide(&Command::Sftp, false, false, false, false).spawn);
    }
}
