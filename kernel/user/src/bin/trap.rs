//! Executes an undefined instruction; the kernel must report the user fault
//! to the parent and reclaim this process without touching anything else.
#![no_std]
#![no_main]

use absd_user::Start;

absd_user::entry!(main);

fn main(start: Start) -> i32 {
    let console = start.console;
    #[cfg(target_arch = "x86_64")]
    let _ = console.write_str("user-trap: executing ud2\n");
    #[cfg(target_arch = "aarch64")]
    let _ = console.write_str("user-trap: executing undefined instruction\n");
    absd_user::probe_undefined();
    96
}
