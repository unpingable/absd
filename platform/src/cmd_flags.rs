#![allow(dead_code)]
//! Shared by the /bin commands: leading `-x` words are options, `--` ends
//! them, and an option the command does not have is a usage error (status
//! 2) rather than a path. A file whose name starts with `-` is reached as
//! `./-name` or after `--`; `-` alone is never an option.

/// Removes the leading options from `args` and returns them. Exits with
/// status 2 on an option not in `known`.
pub fn take(name: &str, args: &mut Vec<String>, known: &[&str]) -> Vec<String> {
    take_options(name, args, known, false)
}

/// Like `take`, also accepting clusters of registered one-letter flags.
pub fn take_clustered(name: &str, args: &mut Vec<String>, known: &[&str]) -> Vec<String> {
    take_options(name, args, known, true)
}

fn take_options(
    name: &str,
    args: &mut Vec<String>,
    known: &[&str],
    clustered: bool,
) -> Vec<String> {
    let mut taken = Vec::new();
    while let Some(first) = args.first() {
        if first == "--" {
            args.remove(0);
            break;
        }
        if !first.starts_with('-') || first == "-" {
            break;
        }
        if known.contains(&first.as_str()) {
            taken.push(args.remove(0));
        } else if clustered && !first.starts_with("--") {
            for letter in first[1..].chars() {
                let flag = format!("-{letter}");
                if !known.contains(&flag.as_str()) {
                    unknown(name, &flag, known);
                }
                taken.push(flag);
            }
            args.remove(0);
        } else {
            unknown(name, first, known);
        }
    }
    taken
}

fn unknown(name: &str, flag: &str, known: &[&str]) -> ! {
    let only = if known.is_empty() {
        format!("{name} takes no options")
    } else {
        format!("only {}", known.join(", "))
    };
    eprintln!("{name}: unknown option {flag} ({only})");
    std::process::exit(2);
}
