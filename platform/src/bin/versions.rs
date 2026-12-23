#![cfg_attr(target_os = "absd", feature(restricted_std))]
#[path = "../cmd_mounts.rs"]
mod cmd_mounts;
#[path = "../versions_show.rs"]
mod versions_show;
use std::io::{self, Write};
use versions_show::show;

const HELP: &str = "versions status | list [PATH] | show NUMBER FILE
versions save NAME FILE... | preview NUMBER FILE | restore NUMBER FILE
versions enable DIR | disable DIR | limits COUNT BYTES
versions purge FILE | drop NAME | repair NUMBER FILE | reclaim

Restore, purge and drop ask for confirmation. See man versions.";

fn ask(prompt: &str) -> Result<bool, String> {
    eprint!("{prompt} Type yes to continue: ");
    io::stderr().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| e.to_string())?;
    Ok(answer.trim() == "yes")
}

fn request(args: &[String]) -> Result<Vec<u8>, String> {
    absd_runtime::fsd::versions(args.join("\0").as_bytes()).map_err(|code| {
        match code {
            -2 => "File, directory or version unavailable. Check versions list.",
            -11 if args[0] == "repair" => "Repair refused. Check that the current file matches the saved version and retry when idle.",
            -11 => "The selection changed or the channel is busy. Preview again.",
            -13 => "Use the operator's full writable home with an eligible personal file.",
            -17 => "That name or directory is already in use.",
            -22 => "Invalid request. See versions --help.",
            -28 => "Not enough space or history capacity. Check df and versions status.",
            -74 => "History is damaged or incompatible. Keep the original disk for recovery.",
            -116 => "Storage outcome uncertain. Check recovery status before retrying.",
            _ => return format!("File server error {code}. Check the files and versions status."),
        }
        .to_string()
    })
}
fn run(mut args: Vec<String>) -> Result<(), String> {
    if args.is_empty() {
        args.push("status".into())
    }
    let op = args[0].clone();
    let start = match (op.as_str(), args.len()) {
        ("--help" | "help", 1) => {
            println!("{HELP}");
            return Ok(());
        }
        ("status" | "reclaim", 1) | ("limits", 3) | ("drop", 2) => args.len(),
        ("list", 1 | 2) | ("enable" | "disable" | "purge", 2) => 1,
        ("show" | "repair" | "preview" | "restore", 3) | ("save", 3..) => 2,
        _ => return Err(HELP.into()),
    };
    for path in &mut args[start..] {
        if path.is_empty() {
            return Err("Empty path.".into());
        }
        *path = cmd_mounts::absolute(path).ok_or("Cannot resolve path.")?;
    }
    if op == "show" {
        let mut out = io::stdout().lock();
        return show(&mut args, &mut out, request);
    }
    if matches!(op.as_str(), "preview" | "restore" | "purge" | "drop") {
        if op == "restore" {
            args[0] = "preview".into();
        }
        let report = String::from_utf8(request(&args)?).map_err(|_| "Unreadable preview.")?;
        let (summary, token) = report
            .split_once("Confirmation token\n")
            .ok_or("Incomplete preview.")?;
        println!("{}", summary.trim_end());
        if op == "preview"
            || !ask(if op == "restore" {
                "Restore these bytes?"
            } else {
                "Remove the listed entries?"
            })?
        {
            return Ok(());
        }
        args[0] = op;
        args.push(token.trim().into());
    }
    io::stdout()
        .write_all(&request(&args)?)
        .map_err(|e| e.to_string())
}
#[cfg(not(target_os = "absd"))]
fn main() {}

#[cfg(target_os = "absd")]
fn main() {
    absd_runtime::link_anchor();
    if let Err(e) = run(std::env::args().skip(1).collect()) {
        eprintln!("versions: {e}");
        std::process::exit(1);
    }
}
