//! Common construction boundary. The caller supplies an authenticated
//! source. Only this owner selects the partition and reserves a start.
//! No connection, socket or transport state enters the native constructor.
use crate::conn::{Cancelled, Command, PendingStart};
use crate::launch::{Launch, Profile, Source};
use crate::session_pool::Origin;
use absd_fsd::session::{Owner, Permit};
use std::io;

pub struct Reserved {
    pub permit: Permit,
    pub source: Source,
}

pub struct Admitted {
    pub permit: Permit,
    pub origin: Origin,
    pub launch: Launch,
}

impl Reserved {
    pub fn reserve(owner: &mut Owner, source: Source) -> io::Result<Self> {
        let permit = match source {
            Source::Console => owner.local(),
            Source::Remote(_) => owner.remote().map_err(|_| closed())?,
        };
        Ok(Self { permit, source })
    }
    pub fn prepare<T>(
        self,
        command: &Command,
        profile: Profile,
        build: impl FnOnce(Admitted) -> io::Result<T>,
    ) -> io::Result<T> {
        if !self.permit.live() {
            return Err(closed());
        }
        let origin = match self.source {
            Source::Console => Origin::Local,
            Source::Remote(_) => Origin::Remote,
        };
        self.source.prepare(command, profile, |launch| {
            build(Admitted {
                permit: self.permit,
                origin,
                launch,
            })
        })
    }
}

impl From<Admitted> for crate::launch::Launch {
    fn from(admitted: Admitted) -> Self {
        admitted.launch
    }
}

pub fn closed() -> io::Error {
    io::Error::other("session start closed")
}

// A completed construction may still be sitting in its ticket when fenced.
// The existing cancellation path owns the child even in that interval.
pub struct Guarded<C>(pub Permit, pub Box<dyn PendingStart<C>>);
impl<C> PendingStart<C> for Guarded<C> {
    fn poll(&mut self) -> Option<io::Result<C>> {
        if !self.0.live() {
            self.1.cancel();
            return Some(Err(closed()));
        }
        self.1.poll()
    }
    fn cancel(&mut self) -> Cancelled {
        self.0.cancel();
        let state=self.1.cancel();
        if state==Cancelled::Retired && self.0.grant().is_none() {self.0.process_ended();}
        state
    }
}

/// A remote start waiting at the native construction owner. The terminal
/// is the queue-time snapshot; conn sends later resizes once installed.
pub struct Queued {
    pub command: Command,
    pub terminal: Option<crate::tty::Terminal>,
    pub reserved: crate::session_owner::Reserved,
}
