#![cfg_attr(not(test), feature(restricted_std))]
//! `sync`: returns once the file server has committed every change it has
//! accepted, from every session, and flushed the device: a durability
//! barrier for what was already written. Without it the server commits
//! when a written file is closed, when a session ends, and at most about
//! 200 ms after an unsynced write. It orders nothing still in flight in
//! another process. `sync -v` prints the commit sequence now on the
//! device. Needs the file server.

fn report(out: &mut impl std::io::Write, sequence: u64, verbose: bool) -> std::io::Result<()> {
    if verbose {
        writeln!(out, "commit {sequence}")?;
        writeln!(out, "Saved to disk.")?;
    }
    Ok(())
}

#[cfg(not(test))]
fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verbose = match args.as_slice() {
        [] => false,
        [flag] if flag == "-v" => true,
        _ => {
            eprintln!("sync: usage: sync [-v]");
            std::process::exit(2);
        }
    };
    match absd_runtime::fsd::commit() {
        Ok(sequence) => report(&mut std::io::stdout(), sequence, verbose).unwrap(),
        Err(code) => {
            let reason = match code {
                -2 => "this process has no file server channel",
                -11 => "this process's channel is lent to a running child",
                -13 => "the file server refused this channel",
                _ => "the file server could not commit",
            };
            eprintln!("sync: {reason} ({code})");
            std::process::exit(1);
        }
    }
}

#[test]
fn only_verbose_success_reports_the_commit_and_save() {
    let mut out = Vec::new();
    report(&mut out, 42, false).unwrap();
    assert!(out.is_empty());
    report(&mut out, 42, true).unwrap();
    assert_eq!(out, b"commit 42\nSaved to disk.\n");
}
