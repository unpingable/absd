#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![cfg_attr(target_os = "absd", feature(absd_fs_ext))]
#![cfg_attr(target_os = "absd", feature(absd_spawn_pending))]
//! Optional SSH protocol frontend for the transport-neutral served worker.

macro_rules! say {
    ($($arg:tt)*) => { $crate::oplog::line(format!($($arg)*)) };
}

macro_rules! info {
    ($($arg:tt)*) => { $crate::oplog::info(format!($($arg)*)) };
}

#[cfg(any(target_os = "absd", test))]
#[path = "frontend/admission.rs"]
pub mod admission;
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
#[path = "frontend/capacity.rs"]
pub mod capacity;
#[path = "frontend/conn.rs"]
pub mod conn;
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub mod management;
#[cfg(any(target_os = "absd", test))]
pub mod ssh_transport;
#[cfg(any(target_os = "absd", test))]
pub mod split;
#[cfg(any(target_os = "absd", test))]
pub mod ssh_bridge;
#[cfg(any(target_os = "absd", test))]
pub mod transport_wire;
#[cfg(test)]
pub mod engine;
#[cfg(unix)]
#[path = "frontend/linux.rs"]
pub mod linux;

pub use absd_served_core::{
    child_wait, config_owner, config_request, control, etc, foreground, keyboard_wire, launch,
    local_auth, local_console, motd, oplog, owner_readiness, pipe_read, pipe_write, power_button,
    service_request, session, session_context, session_pool, start_owner, time_policy, Config,
    ExecMode,
};
pub use absd_served_core::{appnet_session, transport, network, session_owner};
pub use absd_served_core::{fault, keyboard, plain_input, tty};
pub use absd_ssh_keys as keys;

#[cfg(test)]
extern crate alloc;
#[cfg(test)]
#[path = "../../runtime/src/spawn_stages.rs"]
#[allow(dead_code)]
mod spawn_stages;
#[cfg(test)]
#[path = "frontend/start_owner_tests.rs"]
mod start_owner_tests;
