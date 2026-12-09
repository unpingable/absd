//! Command-line and stream dispatch shared by head and tail.
use std::io::{self, BufRead, BufReader, Write};

pub enum Count {
    Lines(u64),
    Bytes(u64),
    /// `+N`: tail starts at line N, counted from 1, and prints to the end.
    LinesFrom(u64),
    /// `+N`: tail starts at byte N, counted from 1, and prints to the end.
    BytesFrom(u64),
}

pub struct Options {
    pub count: Count,
    pub follow: bool,
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_count(lines: bool, value: &str) -> Result<Count, String> {
    // Parse the sign separately so that a leading plus retains its meaning.
    let (from_start, digits) = match value.strip_prefix('+') {
        Some(digits) => (true, digits),
        None => (false, value),
    };
    let invalid = || format!("invalid count {value:?}");
    if !decimal(digits) {
        return Err(invalid());
    }
    let n = digits.parse().map_err(|_| invalid())?;
    Ok(match (lines, from_start) {
        (true, false) => Count::Lines(n),
        (false, false) => Count::Bytes(n),
        (true, true) => Count::LinesFrom(n),
        (false, true) => Count::BytesFrom(n),
    })
}

fn parse(args: &[String], supports_follow: bool) -> Result<(Options, &[String]), String> {
    let mut options = Options {
        count: Count::Lines(10),
        follow: false,
    };
    let mut at = 0;
    while let Some(word) = args.get(at) {
        let short = match word.as_str() {
            "--" => {
                at += 1;
                break;
            }
            "--follow" if supports_follow => {
                options.follow = true;
                at += 1;
                continue;
            }
            "-" => break,
            option if option.starts_with("--") => return Err(format!("unknown option {option}")),
            option if option.starts_with('-') => &option[1..],
            option if supports_follow && option.strip_prefix('+').is_some_and(decimal) => {
                options.count = parse_count(true, option)?;
                at += 1;
                continue;
            }
            _ => break,
        };
        at += 1;
        if decimal(short) {
            options.count = parse_count(true, short)?;
            continue;
        }

        let mut flags = short.chars();
        while let Some(flag) = flags.next() {
            match flag {
                'f' if supports_follow => options.follow = true,
                'n' | 'c' => {
                    let mut value = flags.as_str();
                    if value.is_empty() {
                        value = args
                            .get(at)
                            .ok_or_else(|| format!("-{flag} requires a count"))?;
                        at += 1;
                    }
                    options.count = parse_count(flag == 'n', value)?;
                    break;
                }
                _ => return Err(format!("unknown option -{flag}")),
            }
        }
    }
    let files = &args[at..];
    if options.follow && !matches!(files, [path] if path != "-") {
        return Err("-f requires exactly one named file".into());
    }
    Ok((options, files))
}

pub fn run(
    name: &str,
    supports_follow: bool,
    file: impl Fn(&str, &Options, &str, &mut dyn Write) -> io::Result<()>,
    stream: impl Fn(&mut dyn BufRead, &Count, &mut dyn Write) -> io::Result<()>,
) -> i32 {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let follow = if supports_follow {
        " [-f|--follow]"
    } else {
        ""
    };
    let from_start = if supports_follow { " | +NUM" } else { "" };
    let usage =
        format!("usage: {name} [-n LINES | -c BYTES | -NUM{from_start}]{follow} [--] [FILE ...]");
    if args == ["--help"] {
        println!("{usage}\nUse - or omit FILE to read standard input.");
        return 0;
    }
    let (options, files) = match parse(&args, supports_follow) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("{name}: {error}\n{usage}");
            return 2;
        }
    };
    let default = ["-".to_string()];
    let files = if files.is_empty() {
        &default[..]
    } else {
        files
    };
    let mut input = BufReader::with_capacity(4096, io::stdin().lock());
    let mut output = io::stdout().lock();
    let mut status = 0;
    for (index, path) in files.iter().enumerate() {
        let label = if path == "-" { "standard input" } else { path };
        let header = if files.len() > 1 {
            let separator = if index == 0 { "" } else { "\n" };
            format!("{separator}==> {label} <==\n")
        } else {
            String::new()
        };
        let result = if path == "-" {
            output
                .write_all(header.as_bytes())
                .and_then(|()| stream(&mut input, &options.count, &mut output))
        } else {
            file(path, &options, &header, &mut output)
        };
        if let Err(error) = result {
            eprintln!("{name}: {label}: {error}");
            status = 1;
        }
    }
    if let Err(error) = output.flush() {
        eprintln!("{name}: standard output: {error}");
        status = 1;
    }
    status
}
