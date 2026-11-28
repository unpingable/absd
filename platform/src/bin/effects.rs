#![feature(restricted_std)]
//! `effects`: the file server's effect obligations (absd-coord #134
//! witness (c)). One header line, then one line per operation the file
//! server accepted under a lease's authority: its op id, the kernel pid of
//! the requesting incarnation and its lease, and its state (`pending` until a
//! commit makes it durable, `committed`, `aborted` when the filesystem
//! refused it whole, `unknown` after a device failure). A requester's death
//! changes no state. The header names the boot and file server generation
//! and says the ledger does not recover an earlier generation's obligations.
//! The request changes no filesystem data or authority; answering it may
//! record a settlement a commit already made.

fn refusal(code: i64) -> &'static str {
    match code {
        -2 => "this process has no file server channel",
        -11 => "this process's channel is lent to a running child",
        -13 => "the file server refused this channel",
        -95 => "this file server does not record effects",
        -5 => "the file server's listing was malformed",
        _ => "the file server request failed",
    }
}

fn main() {
    absd_runtime::link_anchor();
    if std::env::args().len() > 1 {
        eprintln!("effects: usage: effects");
        std::process::exit(2);
    }
    match absd_runtime::fsd::effects() {
        Ok(listing) => print!("{}", String::from_utf8_lossy(&listing)),
        Err(code) => {
            eprintln!("effects: {} ({code})", refusal(code));
            std::process::exit(1);
        }
    }
}
