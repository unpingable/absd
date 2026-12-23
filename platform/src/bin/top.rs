#![feature(restricted_std)]
//! Repeated read-only process observations.

#[allow(dead_code)] // ps also uses fields from the shared rows for JSON output.
#[path = "../process_rows.rs"]
mod process_rows;
#[path = "../monitor/interactive.rs"]
mod monitor;

use process_rows::{Row, Snapshot};
use std::cmp::Reverse;
use std::io::{self, Write};

const USAGE: &str = "usage: top [-b] [-n COUNT] [-d SECONDS] [-o cpu|pid|handles | --memory]";

#[derive(PartialEq, Eq)]
enum Sort {
    Cpu,
    Pid,
    Handles,
}

struct Options {
    count: Option<u64>,
    delay: u64,
    sort: Sort,
    memory_only: bool,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut result = Options {
        count: None,
        delay: 2,
        sort: Sort::Cpu,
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
            result.sort = match value.as_str() {
                "cpu" => Sort::Cpu,
                "pid" => Sort::Pid,
                "handles" => Sort::Handles,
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

/// Tenths of one logical CPU's capacity. Requires a comparable boot
/// interval and the same incarnation, even if its slot or CPU changed.
fn usage(snapshot: &Snapshot, previous: Option<&Snapshot>, row: &Row) -> Option<u64> {
    let previous = previous?;
    if snapshot.boot.is_none() || snapshot.boot != previous.boot || row.incarnation.is_none() {
        return None;
    }
    let elapsed = snapshot.tick.checked_sub(previous.tick)?;
    let old = previous
        .rows
        .iter()
        .find(|p| p.incarnation == row.incarnation)?;
    let delta = row.cpu_ticks?.checked_sub(old.cpu_ticks?)?;
    if delta > elapsed || elapsed == 0 {
        return None;
    }
    Some((u128::from(delta) * 1000 / u128::from(elapsed)) as u64)
}

fn snapshot(
    out: &mut impl Write,
    count: u64,
    options: &Options,
    previous: Option<&Snapshot>,
) -> Result<Option<Snapshot>, String> {
    let processes = if options.memory_only {
        None
    } else {
        Some(Snapshot::read(absd_runtime::diagnostics_handle())?)
    };
    let memory = absd_runtime::frame_stats();
    let mut write_snapshot = || -> io::Result<()> {
        if count > 1 {
            writeln!(out)?;
        }
        if let Some(processes) = &processes {
            writeln!(
                out,
                "top: snapshot {count}, {} observed processes",
                processes.rows.len()
            )?;
            writeln!(out, "{}", process_rows::load_line(processes.load_milli))?;
        } else {
            writeln!(out, "top: snapshot {count}")?;
        }
        match &memory {
            Ok(frames) => writeln!(
                out,
                "allocator frames: {} free, {} allocated, {} bytes/frame",
                frames.free_frames, frames.allocated_frames, frames.frame_bytes
            )?,
            Err(code) => writeln!(out, "allocator frames: n/a (kernel refused: {code})")?,
        }
        if let Some(processes) = &processes {
            let mut rows: Vec<_> = processes
                .rows
                .iter()
                .map(|row| (row, usage(processes, previous, row)))
                .collect();
            match options.sort {
                Sort::Cpu => rows.sort_unstable_by_key(|(row, rate)| {
                    (Reverse(*rate), Reverse(row.cpu_ticks), row.pid)
                }),
                Sort::Pid => rows.sort_unstable_by_key(|(row, _)| row.pid),
                Sort::Handles => {
                    rows.sort_unstable_by_key(|(row, _)| (Reverse(row.handles), row.pid))
                }
            }
            writeln!(out, "{}  CPU%", process_rows::HEADER)?;
            for (row, rate) in rows {
                let cpu =
                    rate.map_or_else(|| "n/a".into(), |n| format!("{}.{:01}", n / 10, n % 10));
                let mut line = process_rows::human_accounted(row);
                let end = line.find('\n').unwrap_or(line.len());
                line.insert_str(end, &format!(" cpu_pct={cpu}"));
                writeln!(out, "{line}")?;
            }
            for &row in &processes.obligations {
                writeln!(out, "{}", process_rows::human_obligation(row))?;
            }
        }
        out.flush()
    };
    write_snapshot().map_err(|error| format!("standard output: {error}"))?;
    memory.map_err(|code| format!("allocator snapshot unavailable code={code}"))?;
    Ok(processes)
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() {
        match monitor::execute(&args, true) {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => {
                eprintln!("top: {error}");
                std::process::exit(1);
            }
        }
    }
    if args == ["--help"] {
        println!(
            "{USAGE}\nInteractive by default on a terminal (q quits). Use -b for repeated snapshots. CPU% measures change between comparable samples."
        );
        return;
    }
    let options = options(&args).unwrap_or_else(|error| {
        eprintln!("top: {error}\n{USAGE}");
        std::process::exit(2)
    });
    let mut stdout = io::stdout().lock();
    let mut previous = None;
    for count in 1.. {
        previous =
            snapshot(&mut stdout, count, &options, previous.as_ref()).unwrap_or_else(|error| {
                eprintln!("top: {error}");
                std::process::exit(1);
            });
        if options.count == Some(count) {
            break;
        }
        absd_runtime::sleep_ticks(options.delay * 1001);
    }
}
