#![cfg_attr(target_os = "absd", feature(restricted_std, absd_fs_ext))]
//! Apparent file sizes within the caller's filesystem view.

#[path = "../size_units.rs"]
mod size_units;

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{self, Write};
#[cfg(target_os = "absd")]
use std::os::absd::fs::MetadataExt;
#[cfg(not(target_os = "absd"))]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: du [-A] [-a | -s] [-b | -h | -k] [--] [PATH ...]";

#[derive(Default)]
enum Units {
    #[default]
    Kibibytes,
    Bytes,
    Human,
}

#[derive(Default)]
struct Options {
    all: bool,
    summary: bool,
    units: Units,
}

fn parse(args: Vec<OsString>) -> Result<(Options, Vec<OsString>), String> {
    let mut options = Options::default();
    let mut operands = Vec::new();
    let mut flags = true;
    for arg in args {
        match arg.to_str() {
            Some("--") if flags => flags = false,
            Some(flag) if flags && flag.starts_with('-') && flag.len() > 1 => {
                for option in flag[1..].chars() {
                    match option {
                        'A' => {}
                        'a' => options.all = true,
                        's' => options.summary = true,
                        'b' => options.units = Units::Bytes,
                        'k' => options.units = Units::Kibibytes,
                        'h' => options.units = Units::Human,
                        _ => return Err(format!("unknown option -{option}")),
                    }
                }
            }
            _ => {
                flags = false;
                operands.push(arg);
            }
        }
    }
    if options.all && options.summary {
        return Err("-a and -s are mutually exclusive".into());
    }
    if operands.is_empty() {
        operands.push(".".into());
    }
    Ok((options, operands))
}

fn link_identity(meta: &Metadata) -> Option<(u64, u64)> {
    #[cfg(target_os = "absd")]
    {
        (meta.links() > 1).then(|| (meta.filesystem_id(), meta.object_serial()))
    }
    #[cfg(not(target_os = "absd"))]
    {
        (meta.nlink() > 1).then(|| (meta.dev(), meta.ino()))
    }
}

enum Visit {
    Enter(PathBuf, io::Result<Metadata>, bool),
    Leave(PathBuf, bool),
}

fn children(path: &Path) -> io::Result<Vec<(PathBuf, io::Result<Metadata>)>> {
    let mut entries = fs::read_dir(path)?
        .map(|entry| entry.map(|entry| (entry.path(), entry.metadata())))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn report(path: &Path, error: impl std::fmt::Display) {
    eprintln!("du: {}: {error}", path.display());
}

fn add_size(total: &mut Option<u64>, size: Option<u64>, path: &Path) {
    *total = match (*total, size) {
        (Some(total), Some(size)) => {
            let sum = total.checked_add(size);
            if sum.is_none() {
                report(path, "apparent size exceeds the counter range");
            }
            sum
        }
        _ => None,
    };
}

fn print_size(out: &mut impl Write, path: &Path, bytes: u64, options: &Options) -> io::Result<()> {
    let size = match options.units {
        Units::Bytes => bytes.to_string(),
        Units::Kibibytes => bytes.div_ceil(1024).to_string(),
        Units::Human => size_units::human_size(bytes),
    };
    writeln!(out, "{size}\t{}", path.display())
}

fn walk(path: PathBuf, options: &Options, out: &mut impl Write) -> io::Result<bool> {
    let metadata = fs::symlink_metadata(&path);
    let mut todo = vec![Visit::Enter(path, metadata, true)];
    let mut totals = vec![Some(0)];
    let mut links = HashSet::new();
    while let Some(task) = todo.pop() {
        match task {
            Visit::Enter(path, metadata, root) => {
                let meta = match metadata {
                    Ok(meta) => meta,
                    Err(error) => {
                        report(&path, error);
                        *totals.last_mut().unwrap() = None;
                        continue;
                    }
                };
                if meta.is_dir() {
                    match children(&path) {
                        Ok(entries) => {
                            totals.push(Some(0));
                            todo.push(Visit::Leave(path, root));
                            todo.extend(
                                entries
                                    .into_iter()
                                    .rev()
                                    .map(|(path, metadata)| Visit::Enter(path, metadata, false)),
                            );
                        }
                        Err(error) => {
                            report(&path, error);
                            *totals.last_mut().unwrap() = None;
                        }
                    }
                } else if meta.is_file() && link_identity(&meta).is_none_or(|id| links.insert(id)) {
                    if root || options.all {
                        print_size(out, &path, meta.len(), options)?;
                    }
                    add_size(totals.last_mut().unwrap(), Some(meta.len()), &path);
                } else if root {
                    print_size(out, &path, 0, options)?;
                }
            }
            Visit::Leave(path, root) => {
                let size = totals.pop().unwrap();
                if let Some(bytes) = size
                    && (root || !options.summary)
                {
                    print_size(out, &path, bytes, options)?;
                }
                add_size(totals.last_mut().unwrap(), size, &path);
            }
        }
    }
    Ok(totals[0].is_some())
}

fn run() -> i32 {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}\nReport apparent regular-file sizes in KiB (-b for bytes).");
        return 0;
    }
    let (options, operands) = match parse(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("du: {error}\n{USAGE}");
            return 2;
        }
    };
    let mut out = io::stdout().lock();
    let mut success = true;
    for path in operands {
        match walk(path.into(), &options, &mut out) {
            Ok(complete) => success &= complete,
            Err(error) => {
                eprintln!("du: standard output: {error}");
                return 1;
            }
        }
    }
    if let Err(error) = out.flush() {
        eprintln!("du: standard output: {error}");
        return 1;
    }
    i32::from(!success)
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    std::process::exit(run());
}
