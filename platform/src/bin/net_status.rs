#![feature(restricted_std)]
//! SSH owner's retained network sample. No NIC or peer operation.
use absd_fsd::net_status::{Carrier, Dhcp, Ipv4Source, Listener, Origin};

#[path = "../net_status_read.rs"]
mod read;
#[path = "../net_summary.rs"]
mod view;

fn dotted(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn remaining(ms: u64) -> String {
    let seconds = ms.div_ceil(1000);
    if seconds < 60 {
        format!("{seconds} s")
    } else {
        format!("{} min {} s", seconds / 60, seconds % 60)
    }
}

fn run(verbose: bool, json: bool, report: bool) -> Result<i32, &'static str> {
    let start = absd_runtime::ticks();
    let boot = absd_runtime::boot_id().map_err(|_| "boot_id_unavailable")?;
    let mut id = [0u8; 32];
    for (i, b) in boot.iter().enumerate() {
        id[i * 2] = b"0123456789abcdef"[(b >> 4) as usize];
        id[i * 2 + 1] = b"0123456789abcdef"[(b & 15) as usize];
    }
    if !absd_runtime::fsd::active() {
        return Err("fsd_absent");
    }
    absd_runtime::fsd::check_server(0, false).map_err(|_| "fsd_refused")?;
    let read::Retained { record, age } = read::acquire(
        std::path::Path::new("/var/log"),
        &id,
        start,
        absd_runtime::ticks,
    )?;
    if report {
        println!("{}", view::report(&record, age, absd_runtime::boot_millis()));
    } else if verbose {
        detail(&record, &id, age);
    } else {
        println!("{}", view::summary(&record, age, absd_runtime::boot_millis(), json));
    }
    // Preserve the status of an admitted v1 requested-only observation.
    // Only v2 can explicitly report an unknown engine sample.
    Ok(
        if record.carrier == Carrier::Unknown || record.ipv4_source == Ipv4Source::Unknown {
            1
        } else {
            0
        },
    )
}

fn detail(record: &absd_fsd::net_status::Record, id: &[u8;32], age: u64) {
    println!("network: retained owner sample (record_for_current_boot)");
    println!(
        "lifetime: boot:{}/recovery:{}",
        std::str::from_utf8(id).expect("hex"),
        record.recovery
    );
    println!(
        "sample: ticks {}..{} age={} ticks",
        record.start, record.end, age
    );
    println!(
        "policy: heartbeat={} stale_after={} ticks (retained; not liveness)",
        absd_fsd::net_status::PERIOD_TICKS,
        absd_fsd::net_status::MAX_AGE_TICKS
    );
    if let Origin::Dhcp(phase, expiry) = record.origin {
        if let Dhcp::TooShort(seconds) = phase {
            println!("DHCPv4 at sample: {}: {seconds} s", phase.word());
        } else {
            println!("DHCPv4 at sample: {}", phase.word());
        }
        if expiry != 0 {
            let now = absd_runtime::boot_millis();
            if now >= expiry {
                println!("sampled lease deadline passed");
            } else {
                if let Dhcp::BoundWithRenewal(renew) = phase {
                    if renew > now {
                        println!("renews in {}", remaining(renew - now));
                    } else {
                        println!("renewal due at sampled deadline");
                    }
                }
                println!(
                    "lease expires in {} (unless renewed)",
                    remaining(expiry - now)
                );
            }
        }
    }
    let gateway = record.gateway.map_or_else(|| "none".to_string(), dotted);
    match record.ipv4_source {
        Ipv4Source::Requested => println!(
            "requested: {}/{} gateway={} (installed state unknown)",
            dotted(record.address),
            record.prefix,
            gateway,
        ),
        Ipv4Source::Engine | Ipv4Source::Dhcp => {
            println!(
                "{} at sample: {}/{} gateway={}",
                if record.ipv4_source == Ipv4Source::Dhcp { "DHCP lease" } else { "effective" },
                dotted(record.address),
                record.prefix,
                gateway,
            );
            if let Some(network) = record.connected_network() {
                println!(
                    "IPv4 routes at sample: connected={}/{} default={}",
                    dotted(network),
                    record.prefix,
                    gateway
                );
            }
        }
        Ipv4Source::Unknown => println!("effective at sample: address=unknown routes=unknown"),
    }
    println!(
        "configuration input: {} port={}",
        match record.origin {
            Origin::Defaults => "built-in defaults",
            Origin::File | Origin::Dhcp(..) => "/etc/network.conf",
        },
        record.port,
    );
    println!(
        "device: carrier={} disabled={}",
        match record.carrier {
            Carrier::Unknown => "unknown",
            Carrier::Down => "down",
            Carrier::Up => "up",
        },
        match record.disabled {
            None => "unknown",
            Some(false) => "false",
            Some(true) => "true",
        }
    );
    println!(
        "listener: {} (local sample; reachability not established)",
        match record.listener {
            Listener::Listening => "listening",
            Listener::Fault if matches!(record.origin, Origin::Dhcp(_, 0)) => "waiting for lease",
            #[cfg(feature = "no-ssh")]
            Listener::Fault => "inactive",
            #[cfg(not(feature = "no-ssh"))]
            Listener::Fault => "inactive (see svc status sshd)",
            Listener::Draining => "draining",
            Listener::Absent => "absent (no remote transport)",
        }
    );
    // Version 3 only. `config show net-access` prints the policy itself.
    if let Some(lines) = read::application_lines(record) {
        for line in lines {
            println!("{line}");
        }
    }
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (verbose, json) = match args.as_slice() {
        [] => {
            let terminal = absd_runtime::foreground::provenance()
                .is_ok_and(|p| p.is_some_and(|v| v.stdout_terminal));
            (!terminal, false)
        }
        [arg] if arg == "-v" || arg == "--verbose" => (true, false),
        [arg] if arg == "--report" => (false, false),
        [arg] if arg == "--json" => (false, true),
        _ => {
            eprintln!("usage: net-status [-v | --verbose | --json | --report]");
            std::process::exit(2);
        }
    };
    let status = match run(verbose, json, args == ["--report"]) {
        Ok(status) => status,
        Err(reason) => {
            if json {
                println!(r#"{{"v":1,"unavailable":"{reason}"}}"#);
            } else {
                println!("net-status: unavailable ({reason})");
            }
            1
        }
    };
    std::process::exit(status);
}
