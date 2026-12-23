#![feature(restricted_std)]
use std::fs::File;
use std::io::{self, Read, Write};

fn identify(bytes: &[u8]) -> &'static str {
    if bytes.is_empty() {
        return "empty";
    }
    if bytes.starts_with(b"\x7fELF") {
        return match (bytes.get(4..7), bytes.get(16..20)) {
            (Some([2, 1, 1]), Some([2, 0, 62, 0])) => "ELF 64-bit LSB executable, x86-64",
            (Some([2, 1, 1]), Some([1, 0, 62, 0])) => "ELF 64-bit LSB relocatable, x86-64",
            (Some([2, 1, 1]), Some([3, 0, 62, 0])) => "ELF 64-bit LSB shared object or PIE, x86-64",
            _ => "ELF data",
        };
    }
    if bytes.starts_with(b"\x1f\x8b\x08") {
        return "gzip compressed data";
    }
    if bytes.starts_with(b"!<arch>\n") {
        return "ar archive";
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return "Zip archive";
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "PNG image";
    }
    if bytes.get(257..262) == Some(b"ustar") {
        return "tar archive";
    }
    if bytes.starts_with(b"#!") && !bytes.starts_with(b"#![") {
        return "interpreter script";
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t' | '\x0c'))
    {
        return if text.is_ascii() {
            "ASCII text"
        } else {
            "UTF-8 text"
        };
    }
    "data"
}

fn describe(path: &str) -> io::Result<&'static str> {
    let meta = std::fs::metadata(path)?;
    if meta.is_dir() {
        return Ok("directory");
    }
    if !meta.is_file() {
        return Ok("special file");
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(4096).read_to_end(&mut bytes)?;
    Ok(identify(&bytes))
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().is_some_and(|s| s == "--") {
        args.next();
    }
    if args.peek().is_none() {
        eprintln!("usage: file [--] PATH ...");
        std::process::exit(2);
    }
    let mut failed = false;
    let mut out = io::stdout().lock();
    for path in args {
        let label = path.escape_debug();
        match describe(&path) {
            Ok(kind) => {
                if writeln!(out, "{label}: {kind}").is_err() {
                    std::process::exit(1)
                }
            }
            Err(e) => {
                eprintln!("file: {label}: {e}");
                failed = true;
            }
        }
    }
    if failed {
        std::process::exit(1);
    }
}

#[test]
fn common_inputs() {
    assert_eq!(identify(b"#![feature(restricted_std)]"), "ASCII text");
    assert_eq!(identify(b""), "empty");
    assert_eq!(identify(b"#!/bin/sh\n"), "interpreter script");
    assert_eq!(identify(b"hello\n"), "ASCII text");
    assert_eq!(identify("café".as_bytes()), "UTF-8 text");
    assert_eq!(identify(b"\x1f\x8b\x08"), "gzip compressed data");
    assert_eq!(identify(b"abc\0def"), "data");
    let mut elf = [0; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16] = 2;
    elf[18] = 62;
    for n in 0..20 {
        assert!(!identify(&elf[..n]).contains("executable"));
    }
    assert_eq!(identify(&elf), "ELF 64-bit LSB executable, x86-64");
}
