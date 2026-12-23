#![feature(restricted_std)]
//! Query open regular files in the calling session's local view.
#[path = "../cmd_mounts.rs"]
mod cmd_mounts;

fn main() {
    absd_runtime::link_anchor();
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_none() {
        eprintln!("usage: fuser PATH...");
        std::process::exit(2);
    }
    let mut found = false;
    let mut failed = false;
    for path in args {
        let label = path.escape_debug();
        let rows = cmd_mounts::absolute(&path)
            .ok_or(-22)
            .and_then(|p| absd_runtime::fsd::file_users(p.as_bytes()));
        match rows {
            Ok(rows) => {
                eprint!("{label}:");
                if rows.is_empty() {
                    eprint!(" no open files");
                }
                let mut pids = Vec::new();
                for (pid, count) in rows {
                    found = true;
                    if pid == 0 {
                        eprint!(" {count} open without PID attribution");
                    } else {
                        pids.push(pid.to_string());
                    }
                }
                eprintln!();
                if !pids.is_empty() {
                    println!("{}", pids.join(" "));
                }
            }
            Err(code) => {
                failed = true;
                let reason = match code {
                    -2 => "file unavailable in this view",
                    -22 => "expected a regular file",
                    -95 => "local file server inspection unavailable",
                    _ => "could not inspect open files",
                };
                eprintln!("fuser: {label}: {reason} ({code})");
            }
        }
    }
    std::process::exit(if failed { 2 } else { i32::from(!found) });
}
