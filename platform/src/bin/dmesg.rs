#![feature(restricted_std)]
//! Boot-scoped retained kernel diagnostics, without a file-server dependency.
#[path = "../dmesg_format.rs"]
mod format;
#[path = "../dmesg_frames.rs"]
mod frames;
use absd_runtime::kernel_log::{self, Cursor, EMERGENCY, INFERRED, LOSS, PARTIAL, TRUNCATED};
use std::io::{self, Write};
fn usage() -> ! {
    eprintln!(
        "usage: dmesg [-w|--follow] [--level LEVEL] [--source SOURCE] [--since SEQUENCE]\n       dmesg --frames [-w|--follow] [--since SEQUENCE [--boot ID --dropped-total N]]\nlevels: emerg alert crit err warn notice info debug (includes more severe)"
    );
    std::process::exit(2)
}
fn main() {
    absd_runtime::link_anchor();
    let (mut follow, mut ceiling, mut source, mut cursor) = (false, 7, None, Cursor::new());
    let (mut export, mut filtered, mut dropped_total, mut resume_boot) = (false, false, None, None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-w" | "--follow" => follow = true,
            "--frames" => export = true,
            "--boot" => resume_boot = Some(args.next().unwrap_or_else(|| usage())),
            "--dropped-total" => {
                dropped_total = Some(
                    args.next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or_else(|| usage()),
                )
            }
            "--level" => {
                filtered = true;
                ceiling = args
                    .next()
                    .and_then(|n| format::level(&n))
                    .unwrap_or_else(|| usage())
            }
            "--source" => {
                filtered = true;
                source = Some(args.next().unwrap_or_else(|| usage()).into_bytes())
            }
            "--since" => {
                cursor = Cursor::at(
                    args.next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or_else(|| usage()),
                )
            }
            _ => usage(),
        }
    }
    let boot_id = absd_runtime::boot_id()
        .ok()
        .map(|id| id.iter().map(|b| format!("{b:02x}")).collect::<String>());
    if export {
        // The export is lossless: a filter would turn records into silence.
        // A drop total means something only in the boot that produced it.
        if filtered || dropped_total.is_some() != resume_boot.is_some() {
            usage();
        }
        if resume_boot.is_some() && resume_boot != boot_id {
            eprintln!(
                "dmesg: resume boot {} is not this boot ({})",
                resume_boot.as_deref().unwrap_or(""),
                boot_id.as_deref().unwrap_or("unknown")
            );
            std::process::exit(1)
        }
        export_frames(boot_id.as_deref(), follow, cursor, dropped_total);
    }
    // The resume token belongs to the export only.
    if dropped_total.is_some() || resume_boot.is_some() {
        usage();
    }
    let boot = boot_id.unwrap_or_else(|| "unknown".into());
    let mut out = io::stdout().lock();
    if writeln!(
        out,
        "# kernel log boot={boot} (sequences and ticks scoped to this boot)"
    )
    .is_err()
    {
        return;
    }
    let (mut snapshot_end, mut dropped, mut first) = (None, 0, true);
    loop {
        let read = match kernel_log::read(&mut cursor) {
            Ok(r) => r,
            Err(-11) => {
                absd_runtime::sleep_ticks(10);
                continue;
            }
            Err(code) => {
                eprintln!("dmesg: kernel log read refused ({code})");
                std::process::exit(1)
            }
        };
        let end = *snapshot_end.get_or_insert(read.end);
        if first
            && read.oldest > 1
            && read.lost == 0
            && writeln!(
                out,
                "# retained history begins at sequence {}; earlier records overwritten",
                read.oldest
            )
            .is_err()
        {
            return;
        }
        if read.lost != 0
            && writeln!(
                out,
                "# lost {} overwritten records; retained oldest={}",
                read.lost, read.oldest
            )
            .is_err()
        {
            return;
        }
        if read.producer_dropped != dropped {
            dropped = read.producer_dropped;
            if writeln!(
                out,
                "# producer contention drops={dropped} (bytes or complete emit attempts)"
            )
            .is_err()
            {
                return;
            }
        }
        first = false;
        if let Some(record) = read.record {
            if !follow && record.sequence >= end {
                return;
            }
            // A damaged fragment may have lost its original severity prefix.
            // Never hide that loss merely because its fallback level is info.
            if (record.severity <= ceiling || record.flags & LOSS != 0)
                && source.as_ref().is_none_or(|s| s == record.source())
            {
                let ticks = record.ticks.map_or_else(|| "?".into(), |n| n.to_string());
                let flags = format!(
                    "{}{}{}{}{}",
                    if record.flags & TRUNCATED != 0 {
                        " truncated"
                    } else {
                        ""
                    },
                    if record.flags & PARTIAL != 0 {
                        " partial"
                    } else {
                        ""
                    },
                    if record.flags & EMERGENCY != 0 {
                        " emergency"
                    } else {
                        ""
                    },
                    if record.flags & INFERRED != 0 {
                        " inferred"
                    } else {
                        ""
                    },
                    if record.flags & LOSS != 0 {
                        " damaged"
                    } else {
                        ""
                    }
                );
                if writeln!(
                    out,
                    "{} ticks={} {} {}{}: {}",
                    record.sequence,
                    ticks,
                    format::LEVELS[record.severity as usize],
                    format::safe_text(record.source()),
                    flags,
                    format::safe_text(record.text())
                )
                .is_err()
                {
                    return;
                }
            }
        }
        if out.flush().is_err() {
            return;
        }
        if !follow && read.next >= end {
            return;
        }
        if read.next >= read.end {
            absd_runtime::sleep_ticks(100);
        }
    }
}

/// `--frames`: absd-klog-frames v1. Exits 0 when a snapshot completes or
/// output closes, 1 on a kernel refusal or a contradiction in what it read.
fn export_frames(
    boot: Option<&str>,
    follow: bool,
    mut cursor: Cursor,
    dropped_total: Option<u64>,
) -> ! {
    let mut out = io::stdout().lock();
    let mut exporter = frames::Exporter::new(cursor.next(), follow, dropped_total);
    let header = frames::header(boot, follow, cursor.next(), dropped_total);
    if writeln!(out, "{header}").is_err() {
        std::process::exit(0)
    }
    loop {
        let used = cursor.next();
        let read = match kernel_log::read(&mut cursor) {
            Ok(r) => r,
            Err(-11) => {
                absd_runtime::sleep_ticks(10);
                continue;
            }
            Err(code) => {
                eprintln!("dmesg: kernel log read refused ({code})");
                std::process::exit(1)
            }
        };
        let observed = frames::Observed {
            record: read.record.as_ref().map(|r| frames::Entry {
                sequence: r.sequence,
                ticks: r.ticks,
                severity: r.severity,
                flags: r.flags,
                source: r.source(),
                text: r.text(),
            }),
            next: read.next,
            oldest: read.oldest,
            end: read.end,
            lost: read.lost,
            producer_dropped: read.producer_dropped,
        };
        let (lines, done) = match exporter.read(used, &observed) {
            Ok(step) => step,
            Err(why) => {
                eprintln!("dmesg: kernel log contradiction: {why}");
                std::process::exit(1)
            }
        };
        for line in lines {
            if writeln!(out, "{line}").is_err() {
                std::process::exit(0)
            }
        }
        if out.flush().is_err() || done {
            std::process::exit(0)
        }
        // Resume exactly where the export stands, never past an undelivered record.
        cursor = Cursor::at(exporter.next());
        if read.next >= read.end {
            absd_runtime::sleep_ticks(100);
        }
    }
}
