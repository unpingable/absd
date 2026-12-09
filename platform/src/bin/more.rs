#![feature(restricted_std)]
//! Page files or standard input with the shared bounded pager.
#[path = "../foreground_pager.rs"]
mod foreground;
#[path = "../pager.rs"]
mod pager;
use pager::{Pager, stream};

const USAGE: &str = "usage: more [-B] [-n LINES] [--] [FILE ...]";
const MAX_BUDGET: usize = 64;

struct Options {
    files: Vec<String>,
    budget: Option<usize>,
    history: bool,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut budget = None;
    let mut history = false;
    let mut files = Vec::new();
    let mut operands = false;
    let mut at = 0;
    while at < args.len() {
        match args[at].as_str() {
            "--" if !operands => operands = true,
            "-B" if !operands => history = true,
            "-n" if !operands => {
                at += 1;
                let value = args
                    .get(at)
                    .ok_or_else(|| "-n requires a line count".to_string())?;
                budget = Some(
                    value
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=MAX_BUDGET).contains(n))
                        .ok_or_else(|| format!("invalid line budget {value}"))?,
                );
            }
            option if option != "-" && option.starts_with('-') && !operands => {
                return Err(format!("unknown option {option}"));
            }
            file => files.push(file.to_string()),
        }
        at += 1;
    }
    Ok(Options {
        files,
        budget,
        history,
    })
}

fn pager_for<K: pager::Keys>(keys: &mut K, budget: Option<usize>) -> Pager<'_, K> {
    match budget {
        Some(budget) => Pager::new(keys, budget),
        None => Pager::unknown(keys),
    }
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("more: {message}");
    std::process::exit(1)
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!(
            "{USAGE}\nUse - or omit FILE to read standard input. Space advances, Enter advances one line, q quits. -B enables bounded backtracking."
        );
        return;
    }
    let options = match options(&args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("more: {error}; {USAGE}");
            std::process::exit(2)
        }
    };
    let mut output = std::io::stdout().lock();
    let mut client = match foreground::connect() {
        Ok(client) => client,
        Err(error) => fail(format!("keyboard: {error:?}")),
    };
    let default = ["-".to_string()];
    let files = if options.files.is_empty() {
        &default[..]
    } else {
        &options.files
    };
    // The foreground transport binds input intent for the lifetime of the child.
    let intent = if files.iter().any(|file| file == "-") {
        foreground::DataIntent::Data
    } else {
        foreground::DataIntent::Unused
    };
    let mut stdin = std::io::stdin().lock();
    for file in files {
        let mut opened;
        let mut input: &mut dyn std::io::Read = if file == "-" {
            &mut stdin
        } else {
            opened =
                std::fs::File::open(file).unwrap_or_else(|error| fail(format!("{file}: {error}")));
            &mut opened
        };
        if let Some(client) = client.as_mut() {
            if let Err(error) = client.acquire(intent) {
                fail(format!("keyboard: {error:?}"));
            }
            let mut keys = foreground::ForegroundKeys::new(client);
            let pager = pager_for(&mut keys, options.budget);
            let mut pager = if options.history {
                pager.with_history()
            } else {
                pager
            };
            if let Err(error) = pager.page(&mut input, &mut output) {
                fail(error.message());
            }
            if pager.stopped() {
                break;
            }
        } else if let Err(error) = stream(&mut input, &mut output) {
            fail(error);
        }
    }
}
