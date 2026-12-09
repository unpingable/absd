#![feature(restricted_std)]

use std::process::{Command, Stdio};

fn main() {
    absd_runtime::link_anchor();
    match Command::new("/bin/echo")
        .arg("spawn-guidance-child")
        .stdin(Stdio::null())
        .output()
    {
        Err(error) => println!("SPAWN-GUIDANCE kind={:?} message={}", error.kind(), error),
        Ok(_) => {
            eprintln!("SPAWN-GUIDANCE unexpected child completion");
            std::process::exit(2);
        }
    }
}
