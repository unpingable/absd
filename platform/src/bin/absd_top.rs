#![feature(restricted_std)]
//! Full-screen, read-only ABSD process monitor.

#[path = "../monitor/interactive.rs"]
mod monitor;

fn main() -> std::process::ExitCode {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    match monitor::execute(&args, false) {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("absd-top: {reason}");
            std::process::ExitCode::FAILURE
        }
    }
}
