//! The MWM session as Linux processes: the compositor loop init runs on
//! ABSD, its two clients, and the catalog programs the terminal starts, all
//! compiled from the native source files unchanged.
//!
//! Usage: `mwm-linux --serial PATH --monitor PATH`
//!
//! Both paths are Unix sockets this program creates. The serial socket
//! carries what the native serial line carries, and the session waits for one
//! connection to it before it starts. The monitor socket takes `sendkey`,
//! `stop`, `cont` and `screendump`, the QEMU monitor commands the native
//! session runner uses.
extern crate absd_abi;
extern crate absd_user;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/mwm_session_guest.rs"]
mod session;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/bin/mwm_session_client.rs"]
mod client;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/bin/hello_b.rs"]
mod hello_b;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/bin/exit7.rs"]
mod exit7;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/bin/fault.rs"]
mod fault;

#[allow(unused_attributes, dead_code)]
#[path = "../../user/src/bin/sleeper.rs"]
mod sleeper;

use absd_abi::program;
use absd_user::host::{self, Entry};
use std::os::fd::IntoRawFd;
use std::os::unix::net::UnixListener;

/// The catalog slots the session uses. Slot 30 is the session client, as in
/// the `mwm-session` image.
fn catalog(slot: u64) -> Option<Entry> {
    match slot {
        program::HELLO_B => Some(Entry::Single(hello_b::host_main)),
        program::EXIT7 => Some(Entry::Single(exit7::host_main)),
        program::FAULT => Some(Entry::Single(fault::host_main)),
        program::SLEEPER => Some(Entry::Single(sleeper::host_main)),
        program::EXTERNAL_WORKLOAD => Some(Entry::Multi(client::host_main)),
        _ => None,
    }
}

fn usage() -> ! {
    eprintln!("usage: mwm-linux --serial PATH --monitor PATH");
    std::process::exit(2)
}

fn main() {
    let mut serial = None;
    let mut monitor = None;
    let mut arguments = std::env::args().skip(1);
    while let Some(name) = arguments.next() {
        let value = arguments.next().unwrap_or_else(|| usage());
        match name.as_str() {
            "--serial" => serial = Some(value),
            "--monitor" => monitor = Some(value),
            _ => usage(),
        }
    }
    let (Some(serial), Some(monitor)) = (serial, monitor) else {
        usage()
    };
    let listen = |path: &str| {
        UnixListener::bind(path).unwrap_or_else(|error| {
            eprintln!("mwm-linux: {path}: {error}");
            std::process::exit(2)
        })
    };
    let serial = listen(&serial);
    let monitor = listen(&monitor);
    let (line, _) = serial.accept().unwrap_or_else(|error| {
        eprintln!("mwm-linux: serial: {error}");
        std::process::exit(2)
    });
    let console = host::boot(line.into_raw_fd(), Some(monitor));
    host::set_catalog(catalog);
    let status = match session::run(console) {
        Ok(()) => 0,
        Err(step) => {
            let _ = console.line(format_args!("MWM FAILED {step}\n"));
            1
        }
    };
    std::process::exit(status)
}
