#![feature(restricted_std)]
//! Page files or standard input with the shared bounded pager.
#[path = "../foreground_pager.rs"]
mod foreground;
#[path = "../pager.rs"]
mod pager;
use pager::{Pager, stream};

const MAX_BUDGET: usize = 64;

struct Options {
    files: Vec<String>,
    budget: Option<usize>,
}

fn options(args: &[String]) -> Result<Options, String> {
    let mut budget = None;
    let mut files = Vec::new();
    let mut operands = false;
    let mut at = 0;
    while at < args.len() {
        match args[at].as_str() {
            "--" if !operands => operands = true,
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
            option if option.starts_with('-') && !operands => {
                return Err(format!("unknown option {option}"));
            }
            file => files.push(file.to_string()),
        }
        at += 1;
    }
    Ok(Options { files, budget })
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
    let options = match options(&args) {
        Ok(options) => options,
        Err(error) => {
            eprintln!("more: {error}; usage: more [-n LINES] [--] [FILE ...]");
            std::process::exit(2)
        }
    };
    let mut output = std::io::stdout().lock();
    let mut client = match foreground::connect() {
        Ok(client) => client,
        Err(error) => fail(format!("keyboard: {error:?}")),
    };
    if let Some(client) = client.as_mut() {
        for file in &options.files {
            let mut input =
                std::fs::File::open(file).unwrap_or_else(|error| fail(format!("{file}: {error}")));
            if let Err(error) = client.acquire(foreground::DataIntent::Unused) {
                fail(format!("keyboard: {error:?}"));
            }
            let mut keys = foreground::ForegroundKeys::new(client);
            let mut pager = pager_for(&mut keys, options.budget);
            let result = pager.page(&mut input, &mut output);
            let stopped = pager.stopped();
            if let Err(error) = result {
                fail(error.message());
            }
            if stopped {
                break;
            }
        }
        if options.files.is_empty() {
            let mut input = std::io::stdin().lock();
            if let Err(error) = client.acquire(foreground::DataIntent::Data) {
                fail(format!("keyboard: {error:?}"));
            }
            let mut keys = foreground::ForegroundKeys::new(client);
            if let Err(error) = pager_for(&mut keys, options.budget).page(&mut input, &mut output) {
                fail(error.message());
            }
        }
    } else {
        for file in &options.files {
            let mut input =
                std::fs::File::open(file).unwrap_or_else(|error| fail(format!("{file}: {error}")));
            if let Err(error) = stream(&mut input, &mut output) {
                fail(error);
            }
        }
        if options.files.is_empty()
            && let Err(error) = stream(&mut std::io::stdin().lock(), &mut output)
        {
            fail(error);
        }
    }
}
