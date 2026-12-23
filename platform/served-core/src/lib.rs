#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![cfg_attr(target_os = "absd", feature(absd_fs_ext))]
#![cfg_attr(target_os = "absd", feature(absd_spawn_pending))]
//! Transport-neutral machinery shared by the served worker and its frontends.

macro_rules! say {
    ($($arg:tt)*) => { $crate::oplog::line(format!($($arg)*)) };
}

macro_rules! info {
    ($($arg:tt)*) => { $crate::oplog::info(format!($($arg)*)) };
}

#[cfg(all(feature = "ssh", feature = "no-ssh", target_os = "absd"))]
compile_error!("absd-served-core: `ssh` and `no-ssh` select opposite presentations; choose one");

pub mod session_owner;
pub mod network;

pub mod appnet_session;
pub mod authorized_keys;
pub mod child_wait;
pub mod config;
pub mod config_owner;
pub mod config_request;
pub mod control;
pub mod etc;
pub mod foreground;
pub mod identity;
pub mod launch;
pub mod local_auth;
pub mod login_delay;
pub mod local_console;
pub mod motd;
pub mod oplog;
pub mod owner_readiness;
pub mod pipe_read;
pub mod pipe_write;
pub mod power_button;
pub mod presentation;
pub mod readiness;
pub mod service_request;
pub mod session;
pub mod session_context;
pub mod session_pool;
pub mod start_owner;
pub mod time_policy;
pub mod transport;

#[path = "../../sh/src/fault.rs"]
pub mod fault;
#[path = "../../runtime/src/keyboard_wire.rs"]
pub mod keyboard_wire;

#[cfg(test)]
extern crate alloc;
#[cfg(test)]
#[path = "../../runtime/src/spawn_stages.rs"]
#[allow(dead_code)]
mod spawn_stages;
#[cfg(test)]
mod config_apply_tests;

pub mod keys {
    pub use crate::authorized_keys::{load_authorized, parse_authorized, public_blob};
}
pub use absd_terminal::{keyboard, plain_input, tty};
pub use config::{Config, ExecMode};

pub mod conn {
    pub use crate::session::*;
    pub use crate::session_context::RemoteSession;
}

pub mod capacity {
    pub use crate::identity::Class;
}

#[cfg(feature="ssh")]
pub mod enrollment;
#[cfg(feature="ssh")]
pub mod key_download;
