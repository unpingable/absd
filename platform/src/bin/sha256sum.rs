#![feature(restricted_std)]
//! Compute SHA-256 digests or check a streaming checksum manifest.

use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, Read, Write};

fn digest(mut input: impl Read) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 4096];
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

const USAGE: &str = "usage: sha256sum [--] [FILE ...] | sha256sum -c LIST";

fn input_digest(path: &str) -> io::Result<String> {
    if path == "-" {
        digest(io::stdin().lock())
    } else {
        std::fs::File::open(path).and_then(digest)
    }
}

fn entry(line: &str) -> Option<(&str, &str)> {
    let (expected, rest) = line.split_at_checked(64)?;
    if !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let name = rest
        .strip_prefix("  ")
        .or_else(|| rest.strip_prefix(" *"))?;
    (!name.is_empty()).then_some((expected, name))
}

fn check(list: &str, input: impl BufRead, output: &mut impl Write) -> io::Result<i32> {
    let mut seen = false;
    let mut status = 0;
    for (index, line) in input.lines().enumerate() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                eprintln!("sha256sum: {list}: {error}");
                return Ok(1);
            }
        };
        if line.is_empty() {
            continue;
        }
        let Some((expected, name)) = entry(&line) else {
            eprintln!("sha256sum: {list}: improperly formatted line {}", index + 1);
            status = 1;
            continue;
        };
        seen = true;
        if list == "-" && name == "-" {
            eprintln!("sha256sum: standard input is already the checksum list");
            status = 1;
            continue;
        }
        match input_digest(name) {
            Ok(actual) if actual.eq_ignore_ascii_case(expected) => writeln!(output, "{name}: OK")?,
            Ok(_) => {
                writeln!(output, "{name}: FAILED")?;
                status = 1;
            }
            Err(error) => {
                writeln!(output, "{name}: FAILED open or read")?;
                eprintln!("sha256sum: {name}: {error}");
                status = 1;
            }
        }
    }
    if !seen {
        eprintln!("sha256sum: {list}: no checksum entries");
        status = 1;
    }
    Ok(status)
}

fn run(args: &[String], output: &mut impl Write) -> io::Result<i32> {
    let mut status = 0;
    let paths = match args {
        [flag] if flag == "--help" => {
            writeln!(output, "{USAGE}\nUse - for standard input.")?;
            return Ok(0);
        }
        [flag, list] if flag == "-c" => {
            return if list == "-" {
                check(list, io::stdin().lock(), output)
            } else {
                match std::fs::File::open(list) {
                    Ok(file) => check(list, BufReader::new(file), output),
                    Err(error) => {
                        eprintln!("sha256sum: {list}: {error}");
                        Ok(1)
                    }
                }
            };
        }
        [flag, paths @ ..] if flag == "--" => paths,
        paths
            if paths
                .iter()
                .all(|path| !path.starts_with('-') || path == "-") =>
        {
            paths
        }
        _ => {
            eprintln!("sha256sum: {USAGE}");
            return Ok(2);
        }
    };
    let stdin = ["-".to_owned()];
    for path in if paths.is_empty() { &stdin } else { paths } {
        if path.contains(['\n', '\r']) {
            eprintln!("sha256sum: cannot represent path in checksum list: {path:?}");
            status = 1;
            continue;
        }
        match input_digest(path) {
            Ok(hex) => writeln!(output, "{hex}  {path}")?,
            Err(error) => {
                eprintln!("sha256sum: {path}: {error}");
                status = 1;
            }
        }
    }
    Ok(status)
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mut output = io::stdout().lock();
    let status = match run(&args, &mut output).and_then(|status| output.flush().map(|()| status)) {
        Ok(status) => status,
        Err(error) => {
            eprintln!("sha256sum: standard output: {error}");
            1
        }
    };
    std::process::exit(status);
}
