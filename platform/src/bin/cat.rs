#![feature(restricted_std)]
//! Concatenate raw bytes or number lines across the concatenated stream.

#[path = "../cmd_flags.rs"]
mod cmd_flags;

use std::io::{ErrorKind, Read, Write};

enum Failed {
    Input(std::io::Error),
    Output(std::io::Error),
}

struct Numbering {
    nonblank_only: bool,
    next: u64,
    at_start: bool,
}

impl Numbering {
    fn write(&mut self, mut bytes: &[u8], out: &mut impl Write) -> std::io::Result<()> {
        while !bytes.is_empty() {
            if self.at_start && (!self.nonblank_only || bytes[0] != b'\n') {
                write!(out, "{:>6}\t", self.next)?;
                self.next += 1;
            }
            let newline = bytes.iter().position(|byte| *byte == b'\n');
            let length = newline.map_or(bytes.len(), |index| index + 1);
            out.write_all(&bytes[..length])?;
            self.at_start = newline.is_some();
            bytes = &bytes[length..];
        }
        Ok(())
    }
}

fn copy(
    input: &mut impl Read,
    out: &mut impl Write,
    numbering: &mut Option<Numbering>,
) -> Result<(), Failed> {
    let mut buffer = [0u8; 4096];
    loop {
        let count = input.read(&mut buffer).map_err(Failed::Input)?;
        if count == 0 {
            return Ok(());
        }
        match numbering {
            Some(state) => state.write(&buffer[..count], out),
            None => out.write_all(&buffer[..count]),
        }
        .map_err(Failed::Output)?;
    }
}

fn output_failed(error: std::io::Error) -> ! {
    if error.kind() != ErrorKind::BrokenPipe {
        eprintln!("cat: standard output: {error}");
    }
    std::process::exit(1);
}

fn main() {
    absd_runtime::link_anchor();
    let mut paths: Vec<String> = std::env::args().skip(1).collect();
    if paths == ["--help"] {
        println!(
            "usage: cat [-n | -b] [--] [FILE ...]\n-n number all lines; -b number nonempty lines"
        );
        return;
    }
    let flags = cmd_flags::take("cat", &mut paths, &["-n", "-b", "-nb", "-bn"]);
    let mut numbering = (!flags.is_empty()).then(|| Numbering {
        nonblank_only: flags.iter().any(|flag| flag.contains('b')),
        next: 1,
        at_start: true,
    });
    if paths.is_empty() {
        paths.push("-".to_owned());
    }
    let mut out = std::io::stdout().lock();
    let mut status = 0;
    for path in &paths {
        let result = if path == "-" {
            copy(&mut std::io::stdin().lock(), &mut out, &mut numbering)
        } else {
            match std::fs::File::open(path) {
                Ok(mut file) => copy(&mut file, &mut out, &mut numbering),
                Err(error) => Err(Failed::Input(error)),
            }
        };
        match result {
            Ok(()) => {}
            Err(Failed::Input(error)) => {
                let _ = out.flush();
                let name = if path == "-" {
                    "standard input"
                } else {
                    path.as_str()
                };
                eprintln!("cat: {name}: {error}");
                status = 1;
            }
            Err(Failed::Output(error)) => output_failed(error),
        }
    }
    if let Err(error) = out.flush() {
        output_failed(error);
    }
    std::process::exit(status);
}
