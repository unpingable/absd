#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Resolve existing paths within the process's mounted filesystem view.

#[path = "../cmd_flags.rs"]
mod cmd_flags;

use std::io::{self, Write};
use std::path::Path;

fn run() -> i32 {
    const USAGE: &str = "usage: realpath [-e] [-q] [--] PATH ...";
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}\nPrint absolute canonical names for existing paths.");
        return 0;
    }
    let flags = cmd_flags::take("realpath", &mut args, &["-e", "-q", "-eq", "-qe"]);
    if args.is_empty() {
        eprintln!("{USAGE}");
        return 2;
    }
    let quiet = flags.iter().any(|flag| flag.contains('q'));
    let mut output = io::stdout().lock();
    let mut status = 0;
    for path in args {
        let resolved = if path.is_empty() {
            Err(io::Error::new(io::ErrorKind::NotFound, "empty path"))
        } else {
            std::fs::canonicalize(Path::new(&path))
        };
        match resolved {
            Ok(resolved) => {
                if let Err(error) = writeln!(output, "{}", resolved.display()) {
                    eprintln!("realpath: standard output: {error}");
                    return 1;
                }
            }
            Err(error) => {
                if !quiet {
                    eprintln!("realpath: {path:?}: {error}");
                }
                status = 1;
            }
        }
    }
    if let Err(error) = output.flush() {
        eprintln!("realpath: standard output: {error}");
        return 1;
    }
    status
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    std::process::exit(run());
}
