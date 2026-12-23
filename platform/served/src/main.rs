#![cfg_attr(target_os = "absd", feature(restricted_std))]
#![cfg_attr(target_os = "absd", feature(absd_fs_ext))]
#![cfg_attr(target_os = "absd", feature(absd_spawn_pending))]
//! Transport-neutral ABSD served worker with an optional SSH frontend.

// Account preparation, the control mount and verifier lookup must agree.
#[cfg(all(target_os = "absd", not(any(feature = "ssh", feature = "no-ssh"))))]
compile_error!("select either ssh or no-ssh for the native worker and file server");
#[cfg(all(target_os = "absd", feature = "ssh", feature = "no-ssh"))]
compile_error!("ssh and no-ssh are mutually exclusive");

macro_rules! say {
    ($($arg:tt)*) => { $crate::oplog::line(format!($($arg)*)) };
}

macro_rules! info {
    ($($arg:tt)*) => { $crate::oplog::info(format!($($arg)*)) };
}

pub use absd_served_core::{
    child_wait, config_owner, config_request, control, etc, foreground, keyboard_wire, launch,
    local_auth, local_console, motd, oplog, owner_readiness, pipe_read, pipe_write, power_button,
    presentation, readiness, service_request, session, session_context, session_pool, start_owner, time_policy, Config,
    ExecMode,
};
pub use absd_served_core::{appnet_session, transport};
#[cfg(target_os = "absd")]
pub use absd_served_core::{network, session_owner};
#[cfg(all(feature = "ssh", target_os = "absd"))]
pub use absd_sshd::{split, ssh_bridge, transport_wire};
pub use absd_served_core::{fault, keyboard, plain_input, tty};
#[cfg(not(feature = "ssh"))]
pub use absd_served_core::{conn, keys};
#[cfg(feature = "ssh")]
pub use absd_sshd::{capacity, conn, keys, management};
#[cfg(all(feature = "ssh", target_os = "absd"))]
pub use absd_sshd::{admission, ssh_transport};

#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
mod document;
#[cfg(test)]
mod document_tests;
#[cfg(target_os = "absd")]
mod absd;
#[cfg(any(test,target_os="absd"))]
mod task_record;
#[cfg(test)]
mod absd_nagle_tests;
#[cfg(test)]
mod absd_graphics_tests;
#[cfg(test)]
mod absd_lifetime_tests;
#[cfg(any(test, target_os = "absd"))]
mod net_diagnostics;
#[cfg(target_os = "absd")]
mod time_owner;

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    let config = match Config::parse(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("absd-served: {message}");
            std::process::exit(2);
        }
    };
    #[cfg(all(unix, feature = "ssh"))]
    absd_sshd::linux::run(config);
    #[cfg(all(unix, not(feature = "ssh")))]
    {
        let _ = config;
        eprintln!("absd-served: the no-SSH worker runs on ABSD");
        std::process::exit(2);
    }
    #[cfg(target_os = "absd")]
    absd_runtime::process::poll_nonblocking_waits(true);
    #[cfg(target_os = "absd")]
    absd::run(config);
}
