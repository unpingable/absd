#![feature(restricted_std)]
//! Count newlines, words, UTF-8 characters (on request), and bytes of each
//! file (standard input when none is given), in that order, with a `total`
//! line for several files. With flags, only the counts asked for. Words
//! are runs of bytes other than ASCII whitespace. Columns are right-aligned
//! to the widest number printed. Exit 1 if a file cannot be read.

use std::io::{self, Read, Write};

#[derive(Default, Clone, Copy)]
struct Counts {
    lines: u64,
    words: u64,
    bytes: u64,
    chars: u64,
}

fn invalid_utf8() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 for -m")
}

fn count(mut input: impl Read, chars: bool) -> std::io::Result<Counts> {
    let mut counts = Counts::default();
    let mut in_word = false;
    let mut buffer = [0u8; 4096];
    let mut pending = 0;
    loop {
        let n = input.read(&mut buffer[pending..])?;
        if n == 0 {
            return if pending == 0 {
                Ok(counts)
            } else {
                Err(invalid_utf8())
            };
        }
        let end = pending + n;
        counts.bytes += n as u64;
        for &byte in &buffer[pending..end] {
            if byte == b'\n' {
                counts.lines += 1;
            }
            if byte.is_ascii_whitespace() || byte == 0x0b {
                in_word = false;
            } else if !in_word {
                in_word = true;
                counts.words += 1;
            }
        }
        if chars {
            match std::str::from_utf8(&buffer[..end]) {
                Ok(text) => {
                    counts.chars += text.chars().count() as u64;
                    pending = 0;
                }
                Err(error) if error.error_len().is_none() => {
                    let valid = error.valid_up_to();
                    counts.chars += std::str::from_utf8(&buffer[..valid])
                        .unwrap()
                        .chars()
                        .count() as u64;
                    buffer.copy_within(valid..end, 0);
                    pending = end - valid;
                }
                Err(_) => return Err(invalid_utf8()),
            }
        }
    }
}

fn main() {
    absd_runtime::link_anchor();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    const USAGE: &str = "usage: wc [-lwmc] [--] [FILE ...]";
    if args == ["--help"] {
        println!("{USAGE}\nUse - or omit FILE to read standard input.");
        return;
    }
    let (mut lines, mut words, mut chars, mut bytes) = (false, false, false, false);
    while let Some(flag) = args
        .first()
        .filter(|a| a.starts_with('-') && a.len() > 1)
        .cloned()
    {
        if flag == "--" {
            args.remove(0);
            break;
        }
        for letter in flag[1..].chars() {
            match letter {
                'l' => lines = true,
                'w' => words = true,
                'm' => chars = true,
                'c' => bytes = true,
                _ => {
                    eprintln!("wc: unknown option -{letter}\n{USAGE}");
                    std::process::exit(2);
                }
            }
        }
        args.remove(0);
    }
    if !(lines || words || chars || bytes) {
        (lines, words, bytes) = (true, true, true);
    }
    let mut rows: Vec<(Counts, Option<String>)> = Vec::new();
    let mut status = 0;
    if args.is_empty() {
        match count(std::io::stdin().lock(), chars) {
            Ok(counts) => rows.push((counts, None)),
            Err(error) => {
                eprintln!("wc: standard input: {error}");
                status = 1;
            }
        }
    }
    for path in &args {
        let result = if path == "-" {
            count(io::stdin().lock(), chars)
        } else {
            std::fs::File::open(path).and_then(|file| count(file, chars))
        };
        match result {
            Ok(counts) => rows.push((counts, Some(path.clone()))),
            Err(error) => {
                let label = if path == "-" { "standard input" } else { path };
                eprintln!("wc: {label}: {error}");
                status = 1;
            }
        }
    }
    if args.len() > 1 {
        let mut total = Counts::default();
        for (counts, _) in &rows {
            total.lines += counts.lines;
            total.words += counts.words;
            total.chars += counts.chars;
            total.bytes += counts.bytes;
        }
        rows.push((total, Some("total".to_owned())));
    }
    let fields = |c: &Counts| {
        let mut v = Vec::new();
        if lines {
            v.push(c.lines);
        }
        if words {
            v.push(c.words);
        }
        if chars {
            v.push(c.chars);
        }
        if bytes {
            v.push(c.bytes);
        }
        v
    };
    let width = rows
        .iter()
        .flat_map(|(c, _)| fields(c))
        .map(|n| n.to_string().len())
        .max()
        .unwrap_or(1);
    let mut output = io::stdout().lock();
    for (counts, name) in &rows {
        let mut line: Vec<String> = fields(counts)
            .iter()
            .map(|n| format!("{n:>width$}"))
            .collect();
        if let Some(name) = name {
            line.push(name.clone());
        }
        if let Err(error) = writeln!(output, "{}", line.join(" ")) {
            eprintln!("wc: standard output: {error}");
            std::process::exit(1);
        }
    }
    if let Err(error) = output.flush() {
        eprintln!("wc: standard output: {error}");
        status = 1;
    }
    std::process::exit(status);
}
