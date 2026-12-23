#![feature(restricted_std)]
//! `access`: inspect this process's file-server view. Attenuated launch is
//! resolved by absd-sh; direct `/bin/access run` refuses without spawning.

use absd_fsd::access;
use absd_runtime::fsd;

fn refusal(code: i64) -> &'static str {
    match code {
        -2 => "this process has no file server channel",
        -11 => "no child file-server channel is currently available",
        -13 => "the file server refused the requested narrowing",
        -95 => "this file server does not support the requested binding",
        _ => "the file server request failed",
    }
}

fn mounts() -> Vec<absd_fsd::proto::Mount> {
    match fsd::mounts() {
        Ok(mounts) => mounts,
        Err(code) => {
            eprintln!("access: {} ({code})", refusal(code));
            std::process::exit(1);
        }
    }
}

fn show(path: Option<&str>, mounts: &[absd_fsd::proto::Mount], cwd: &str) {
    let Some(path) = path else {
        print!("{}", access::render_mounts(mounts));
        return;
    };
    let normalized = access::normalize(path, cwd).unwrap_or_else(|error| {
        eprintln!("access: show: {path}: {error}");
        std::process::exit(2);
    });
    let visible = access::visibility(mounts, &normalized) != access::Visibility::Hidden;
    let object_read_only = if visible {
        let metadata = std::fs::metadata(String::from_utf8_lossy(&normalized).as_ref())
            .unwrap_or_else(|error| {
                eprintln!("access: show: {path}: {error}");
                std::process::exit(1);
            });
        Some(metadata.permissions().readonly())
    } else {
        None
    };
    match access::render_path(mounts, path, cwd, object_read_only) {
        Ok(report) => print!("{report}"),
        Err(error) => {
            eprintln!("access: show: {path}: {error}");
            std::process::exit(1);
        }
    }
}

fn run(_run: access::Run, _mounts: &[absd_fsd::proto::Mount], _cwd: &str) {
    eprintln!("access: run: direct launch is unsupported; use the same words from absd-sh");
    std::process::exit(1);
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let cli = access::parse_cli(&refs).unwrap_or_else(|error| {
        eprintln!("access: {error}");
        eprintln!("access: usage: access show [PATH]");
        eprintln!("access: usage: access run ((--ro PATH | --hide PATH)... | --only PATH) -- COMMAND [ARG...]");
        std::process::exit(2);
    });
    let cwd = std::env::current_dir().unwrap_or_else(|error| {
        eprintln!("access: working directory: {error}");
        std::process::exit(1);
    });
    let cwd = cwd.to_str().unwrap_or_else(|| {
        eprintln!("access: working directory is not UTF-8");
        std::process::exit(1);
    });
    let mounts = mounts();
    match cli {
        access::Cli::Show(path) => show(path.as_deref(), &mounts, cwd),
        access::Cli::Run(request) => run(request, &mounts, cwd),
    }
}
