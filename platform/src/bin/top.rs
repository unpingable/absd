#![feature(restricted_std)]
//! Repeated read-only process observations.

#[allow(dead_code)] // ps also uses fields from the shared rows for JSON output.
#[path = "../process_rows.rs"]
mod process_rows;

use absd_runtime::observation;
use std::io::{self, Write};

const USAGE: &str = "usage: top [-b] [-n COUNT] [-d SECONDS] [-o pid|handles | --memory]";

struct Options {
    count: Option<u64>,
    delay: u64,
    handles: bool,
    memory_only: bool,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut result = Options {
        count: None,
        delay: 2,
        handles: false,
        memory_only: false,
    };
    let mut args = args.iter();
    let mut sort_requested = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "-b" => continue,
            "--memory" => {
                result.memory_only = true;
                continue;
            }
            "-n" | "-d" | "-o" => {}
            _ => return Err(format!("unknown option {flag}")),
        }
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if flag == "-o" {
            sort_requested = true;
            result.handles = match value.as_str() {
                "pid" => false,
                "handles" => true,
                _ => return Err(format!("invalid sort order {value:?}")),
            };
        } else {
            let value = value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("invalid value for {flag}: {value:?}"))?;
            if flag == "-n" {
                result.count = Some(value);
            } else if value <= 3600 {
                result.delay = value;
            } else {
                return Err("-d must be at most 3600 seconds".into());
            }
        }
    }
    if sort_requested && result.memory_only {
        return Err("-o only applies to process tables".into());
    }
    Ok(result)
}

fn read_processes(handles: bool) -> Result<Vec<process_rows::Row>, String> {
    let capacity = observation::capacity()
        .map_err(|code| format!("process capacity unavailable code={code}"))?;
    let mut rows = Vec::new();
    for slot in 0..capacity.processes {
        if let Some(row) = process_rows::read_slot(slot as u64)? {
            rows.push(row);
        }
    }
    if handles {
        rows.sort_unstable_by_key(|row| (std::cmp::Reverse(row.handles), row.pid));
    } else {
        rows.sort_unstable_by_key(|row| row.pid);
    }
    Ok(rows)
}

fn snapshot(out: &mut impl Write, count: u64, options: &Options) -> Result<(), String> {
    let started = absd_runtime::boot_millis() / 1000;
    let rows = if options.memory_only {
        None
    } else {
        Some(read_processes(options.handles)?)
    };
    let memory = absd_runtime::frame_stats();
    let mut write_snapshot = || -> io::Result<()> {
        if count > 1 {
            writeln!(out)?;
        }
        if let Some(rows) = &rows {
            writeln!(
                out,
                "top: snapshot {count}, boot elapsed {started}s, {} observed process slots",
                rows.len()
            )?;
        } else {
            writeln!(out, "top: snapshot {count}, boot elapsed {started}s")?;
        }
        match &memory {
            Ok(frames) => writeln!(
                out,
                "allocator frames: {} free, {} allocated, {} bytes/frame",
                frames.free_frames, frames.allocated_frames, frames.frame_bytes
            )?,
            Err(code) => writeln!(out, "allocator frames: unknown (kernel refused: {code})")?,
        }
        if let Some(rows) = &rows {
            writeln!(out, "  PID  PPID STATE     WAIT       HANDLES CPU IMAGE")?;
            for row in rows {
                writeln!(out, "{}", process_rows::human(row))?;
            }
        }
        out.flush()
    };
    write_snapshot().map_err(|error| format!("standard output: {error}"))?;
    memory
        .map(|_| ())
        .map_err(|code| format!("allocator snapshot unavailable code={code}"))
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!(
            "{USAGE}\nPrint repeated snapshots. CPU utilization and per-process memory are unavailable."
        );
        return;
    }
    let options = options(&args).unwrap_or_else(|error| {
        eprintln!("top: {error}\n{USAGE}");
        std::process::exit(2)
    });
    let mut stdout = io::stdout().lock();
    for count in 1.. {
        if let Err(error) = snapshot(&mut stdout, count, &options) {
            eprintln!("top: {error}");
            std::process::exit(1);
        }
        if options.count == Some(count) {
            break;
        }
        absd_runtime::sleep_ticks(options.delay * 1001);
    }
}
