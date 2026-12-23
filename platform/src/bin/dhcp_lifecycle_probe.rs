#![feature(restricted_std)]
//! Embedded no-argument worker for the isolated direct DHCP lifecycle fixture.
#[path = "dhcp_service_probe/lifecycle.rs"]
mod lifecycle;

fn main() -> std::process::ExitCode {
    println!("MANAGED DHCP LIFECYCLE v2");
    match lifecycle::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            println!("DHCP ERROR {error}");
            std::process::ExitCode::from(1)
        }
    }
}
