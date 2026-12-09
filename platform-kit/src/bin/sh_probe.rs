#![feature(restricted_std)]
//! `/bin/sh-probe`: small deterministic commands for the shell matrix.
//!
//! * `flood N` writes N pattern bytes (`i % 251`) to stdout; a failed write
//!   is reported with its `io::ErrorKind` on stderr and the program goes on
//!   to exit 3 (a broken pipe is an error value, not a signal).
//! * `count` reads stdin to end-of-file and prints `COUNT bytes=N sum=S`
//!   (S the byte sum modulo 2^32).
//! * `head N` reads N bytes of stdin (fewer at end-of-file), prints them
//!   and exits without reading more.
//! * `escape PATH TARGET` tries to reach files beyond its streams: create
//!   PATH, open TARGET (the file its own stdout may be redirected to) for
//!   appending, and write the block device through its filesystem view;
//!   it prints what each attempt got.
//! * `keys`, `keys-data N`, `keys-exit`, `keys-stall` exercise the private
//!   foreground endpoint independently from stdin data. They are matrix
//!   consumers, not a pager or a terminal compatibility interface.
//! * `keys-producer N DELAY` declares unused terminal input, then streams
//!   bounded pattern chunks; DELAY ticks exercises declaration/acquire order.

use std::io::{Read, Write};

fn flood(count: usize) -> i32 {
    let pattern: Vec<u8> = (0..count).map(|i| (i % 251) as u8).collect();
    let mut out = std::io::stdout().lock();
    match out.write_all(&pattern).and_then(|()| out.flush()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("sh-probe flood: write failed: {:?}; still running, exiting 3", error.kind());
            3
        }
    }
}

fn count() -> i32 {
    let mut bytes = Vec::new();
    if let Err(error) = std::io::stdin().lock().read_to_end(&mut bytes) {
        eprintln!("sh-probe count: read failed: {:?}", error.kind());
        return 1;
    }
    let sum = bytes.iter().fold(0u32, |sum, &byte| sum.wrapping_add(u32::from(byte)));
    println!("COUNT bytes={} sum={sum}", bytes.len());
    0
}

fn head(wanted: usize) -> i32 {
    let mut bytes = vec![0u8; wanted];
    let mut have = 0;
    let mut input = std::io::stdin().lock();
    while have < wanted {
        match input.read(&mut bytes[have..]) {
            Ok(0) => break,
            Ok(count) => have += count,
            Err(error) => {
                eprintln!("sh-probe head: read failed: {:?}", error.kind());
                return 1;
            }
        }
    }
    println!("HEAD {have} bytes={:?}", &bytes[..have]);
    0
}

fn escape(path: &str, target: &str) -> i32 {
    let kind = |result: std::io::Result<()>| match result {
        Ok(()) => "succeeded".to_owned(),
        Err(error) => format!("{:?}", error.kind()),
    };
    let create = kind(std::fs::write(path, b"escaped\n"));
    let target = kind(
        std::fs::OpenOptions::new()
            .append(true)
            .open(target)
            .and_then(|mut file| file.write_all(b"escaped\n")),
    );
    let sector = [0u8; 512];
    let raw = match absd_runtime::layout::write_raw(absd_runtime::block_handle(), 0, &sector) {
        Ok(()) => 0,
        Err(code) => code,
    };
    println!("ESCAPE create={create} target={target} raw-block={raw}");
    0
}

fn keys(mode: &str, data_bytes: usize) -> i32 {
    use absd_runtime::foreground::{Client, DataIntent};
    let mut client = match Client::connect() {
        Ok(client) => client,
        Err(error) => { eprintln!("KEYS unavailable {error:?}"); return 1; },
    };
    let intent = if mode == "keys-data" { DataIntent::Data } else { DataIntent::Unused };
    if let Err(error) = client.declare_input(intent) {
        eprintln!("KEYS declare {error:?}"); return 1;
    }
    if mode == "keys-data" {
        let mut input = std::io::stdin().lock();
        let mut buffer = [0; 256];
        let mut remaining = data_bytes;
        let mut sum = 0u32;
        while remaining > 0 {
            let want = remaining.min(buffer.len());
            match input.read(&mut buffer[..want]) {
                Ok(0) => { eprintln!("KEYS data premature EOF remaining={remaining}"); return 1; },
                Ok(n) => {
                    remaining -= n;
                    for byte in &buffer[..n] { sum = sum.wrapping_add(u32::from(*byte)); }
                },
                Err(error) => { eprintln!("KEYS data {error}"); return 1; },
            }
        }
        println!("KEYS DATA bytes={data_bytes} sum={sum}");
    }
    if let Err(error) = client.acquire(intent) {
        eprintln!("KEYS acquire {error:?}"); return 1;
    }
    println!("KEYS READY");
    let _ = std::io::stdout().flush();
    if mode == "keys-exit" { return 7; }
    if mode == "keys-stall" {
        absd_runtime::sleep_ticks(60_000);
        return 8;
    }
    loop {
        match client.next_key() {
            Ok(Some(key)) => {
                println!("KEYS EVENT {:?}", key.as_bytes());
                let _ = std::io::stdout().flush();
                if key.as_bytes().contains(&b'q') { break; }
            },
            Ok(None) => break,
            Err(error) => { eprintln!("KEYS read {error:?}"); return 1; },
        }
    }
    match client.release() {
        Ok(()) => { println!("KEYS RESTORED"); 0 },
        Err(error) => { eprintln!("KEYS release {error:?}"); 1 },
    }
}

fn keys_producer(count: usize, delay: u64) -> i32 {
    use absd_runtime::foreground::{Client, DataIntent};
    let mut client = match Client::connect() {
        Ok(client) => client,
        Err(error) => { eprintln!("KEYS producer unavailable {error:?}"); return 1; },
    };
    absd_runtime::sleep_ticks(delay);
    if let Err(error) = client.declare_input(DataIntent::Unused) {
        eprintln!("KEYS producer declaration {error:?}"); return 1;
    }
    let mut out = std::io::stdout().lock();
    let mut buffer = [0; 256];
    let mut written = 0;
    while written < count {
        let n = (count - written).min(buffer.len());
        for (index, byte) in buffer[..n].iter_mut().enumerate() { *byte = ((written + index) % 251) as u8; }
        if let Err(error) = out.write_all(&buffer[..n]) {
            eprintln!("KEYS producer output {:?}", error.kind()); return 3;
        }
        written += n;
    }
    if out.flush().is_err() { 3 } else { 0 }
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let number = |text: &str| text.parse::<usize>().ok();
    let status = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["flood", n] if number(n).is_some() => flood(number(n).unwrap()),
        ["count"] => count(),
        ["head", n] if number(n).is_some() => head(number(n).unwrap()),
        ["escape", path, target] => escape(path, target),
        [mode @ ("keys" | "keys-exit" | "keys-stall")] => keys(mode, 0),
        ["keys-data", n] if number(n).is_some_and(|n| n <= 65_536) => keys("keys-data", number(n).unwrap()),
        ["keys-producer", n, delay] if number(n).is_some_and(|n| n <= 1_048_576)
            && number(delay).is_some_and(|n| n <= 4_000) => keys_producer(number(n).unwrap(), number(delay).unwrap() as u64),
        _ => {
            eprintln!("usage: sh-probe flood N | count | head N | escape PATH TARGET | keys | keys-data N | keys-exit | keys-stall | keys-producer N DELAY");
            2
        }
    };
    let _ = std::io::stdout().flush();
    std::process::exit(status);
}
