#![feature(restricted_std)]
//! `health`: how this generation came to be running, in one screen: the
//! release the file server serves, this boot and its age, how the previous
//! generation ended and how many generations in a row have failed, the
//! configuration files sshd started from, and the size of each log.
//!
//! FSD publishes the boot's recovery verdict before serving. Both output
//! modes require its boot identity to match the kernel. The reason a failed
//! generation failed remains on the console.
//!
//! `/etc` is read-only to every session and only replaced on a halted
//! machine, and sshd refuses to start on a malformed file, so the files a
//! session sees are the ones the running sshd parsed. A line whose source
//! refuses says so in place, and the exit status is then 1
//! (docs/admin-on-box-20261015/DESIGN.md, section 3.1).

use absd_fsd::{log::Generation, recovery::HEALTH_PROJECTION};
use absd_runtime::fsd;
use std::path::Path;
// The worker's name in this image selection (fsd/src/journal.rs WORKER_NAME):
// the stock image's worker is `sshd`, a no-SSH image's is `served`.
#[cfg(not(feature = "no-ssh"))]
macro_rules! worker {
    () => {
        "sshd"
    };
}
#[cfg(feature = "no-ssh")]
macro_rules! worker {
    () => {
        "served"
    };
}

#[path = "../health_observation.rs"]
mod observation;

fn json_health() -> i32 {
    let start = absd_runtime::ticks();
    let boot = absd_runtime::boot_id();
    let ticks = absd_runtime::ticks();
    let release = if fsd::active() {
        fsd::check_server(0, false)
            .map(|server| server.release)
            .map_err(observation::version_issue)
    } else {
        Err(observation::Issue::unavailable("fsd_absent"))
    };
    let recovery = match (&boot, &release) {
        (Err(_), _) => Err(observation::Issue::unavailable("boot_id_unavailable")),
        (_, Err(issue)) => Err(*issue),
        (Ok(id), Ok(_)) => {
            let boot = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
            read_recovery(&boot)
        }
    };
    let pid = Some(std::process::id());
    let sample = observation::Sample {
        start,
        end: absd_runtime::ticks(),
        ticks,
        pid,
        boot,
        release,
        recovery,
    };
    match observation::render(sample) {
        Ok((text, status)) => {
            use std::io::Write;
            match std::io::stdout().write_all(format!("{text}\n").as_bytes()) {
                Ok(()) => status,
                Err(_) => 2,
            }
        }
        Err(reason) => {
            eprintln!("health: {reason}");
            2
        }
    }
}

fn read_recovery(boot: &str) -> Result<Generation, observation::Issue> {
    observation::read_recovery(boot, Path::new(HEALTH_PROJECTION))
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--json"] {
        std::process::exit(json_health());
    }
    if !args.is_empty() {
        eprintln!("health: usage: health [--json]");
        std::process::exit(2);
    }
    let mut status = 0;

    let release = if !fsd::active() {
        Err("unknown (no file server serves this process)".to_owned())
    } else {
        match fsd::check_server(0, false) {
            Ok(server) => Ok(String::from_utf8_lossy(&server.release).into_owned()),
            Err(refusal) => Err(refusal.line()),
        }
    };
    if release.is_err() {
        status = 1;
    }
    println!(
        "release: {}",
        release.as_ref().unwrap_or_else(|reason| reason)
    );

    let seconds = absd_runtime::boot_millis() / 1000;
    let boot =
        absd_runtime::boot_id().map(|id| id.iter().map(|b| format!("{b:02x}")).collect::<String>());
    match &boot {
        Ok(boot) => println!(
            "boot: {boot}, up {} days {:02}:{:02}:{:02} ({} ticks)",
            seconds / 86_400,
            seconds % 86_400 / 3600,
            seconds % 3600 / 60,
            seconds % 60,
            absd_runtime::ticks()
        ),
        Err(code) => {
            status = 1;
            println!("boot: unknown (the kernel refused: {code})");
        }
    }

    let recovery = match (&boot, &release) {
        (Err(_), _) => Err(observation::Issue::unavailable("boot_id_unavailable")),
        (_, Err(_)) => Err(observation::Issue::unavailable("file server unavailable")),
        (Ok(id), Ok(_)) => read_recovery(id),
    };
    let recovery = match recovery {
        Ok(g) => format!("previous={} streak={} seq={}", g.previous, g.streak, g.seq),
        Err(issue) => {
            status = 1;
            format!("unknown ({})", issue.reason)
        }
    };
    println!("recovery: {recovery}");

    #[cfg(not(feature = "no-ssh"))]
    let configs = [("network", "/etc/network.conf"), ("sshd", "/etc/sshd.conf")];
    // A no-SSH image has no remote-transport file to report.
    #[cfg(feature = "no-ssh")]
    let configs = [("network", "/etc/network.conf")];
    for (name, path) in configs {
        match std::fs::metadata(path) {
            Ok(_) => println!("config: {name} from {path}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("config: {name} built-in defaults (no {path})")
            }
            Err(e) => {
                status = 1;
                println!("config: {name} unknown ({path}: {e})");
            }
        }
    }

    let mut logs = Vec::new();
    for name in ["fsd", "fsd.0", worker!(), concat!(worker!(), ".0")] {
        let path = format!("/var/log/{name}");
        match std::fs::metadata(&path) {
            Ok(meta) => logs.push(format!("{name} {} bytes", meta.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => logs.push(format!("{name} none")),
            Err(e) => {
                status = 1;
                logs.push(format!("{name} unknown ({e})"));
            }
        }
    }
    println!("logs: {}", logs.join(", "));
    std::process::exit(status);
}
