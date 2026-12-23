//! The connection's authority to submit a remote session start.
use std::io;
use std::rc::{Rc, Weak};

use crate::session::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class { Ordinary, Management }

/// Boot-local identity of one authenticated connection. Only its Connection
/// owns a strong reference, which it drops on end (or when dropped itself).
/// The management protocol's printable id and nonce are separate from this
/// in-process witness.
pub struct ConnectionIncarnation(());

impl ConnectionIncarnation {
    pub fn new() -> Self {
        Self(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interface {
    Shell,
    Exec,
    Sftp,
}

impl From<&Command> for Interface {
    fn from(command: &Command) -> Self {
        match command {
            Command::Shell => Self::Shell,
            Command::Exec(_) => Self::Exec,
            Command::Sftp => Self::Sftp,
        }
    }
}

struct SessionContext {
    class: Class,
    incarnation: Weak<ConnectionIncarnation>,
    interface: Interface,
}

/// The context presented for this request and, independently, the connection
/// that owns the start. Waiting for a turn cannot keep either reference live.
#[derive(Default)]
pub struct RemoteSession {
    context: Option<SessionContext>,
    owner: Weak<ConnectionIncarnation>,
}

impl RemoteSession {
    pub fn new(
        owner: Option<&Rc<ConnectionIncarnation>>,
        class: Option<Class>,
        command: &Command,
    ) -> Self {
        let Some(owner) = owner else {
            return Self::default();
        };
        let owner = Rc::downgrade(owner);
        let context = class.map(|class| SessionContext {
            class,
            incarnation: owner.clone(),
            interface: command.into(),
        });
        Self { context, owner }
    }

    pub(crate) fn validate(&self, command: &Command) -> io::Result<()> {
        let Some(ctx) = self.context.as_ref() else {
            return Err(refused("missing authenticated session context"));
        };
        match ctx.class {
            Class::Management => {
                return Err(refused("management credentials cannot launch sessions"));
            }
            Class::Ordinary => {}
        }
        if self.owner.strong_count() == 0 || !self.owner.ptr_eq(&ctx.incarnation) {
            return Err(refused(
                "session context does not belong to the live connection",
            ));
        }
        if ctx.interface != Interface::from(command) {
            return Err(refused(
                "session context does not match the requested interface",
            ));
        }
        Ok(())
    }

    pub fn replace_context(&mut self, from: Self) {
        self.context = from.context;
    }
}

fn refused(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::{Profile, Source};

    #[test]
    fn management_context_is_refused_before_preparation() {
        let incarnation = Rc::new(ConnectionIncarnation::new());
        let command = Command::Exec("make".into());
        let session = RemoteSession::new(Some(&incarnation), Some(Class::Management), &command);
        let error = Source::Remote(session)
            .prepare(&command, Profile::default(), |_| -> io::Result<()> {
                panic!("management context reached preparation");
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            error.to_string(),
            "management credentials cannot launch sessions"
        );
    }
}
