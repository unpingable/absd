#![feature(restricted_std)]
//! A single local ICMPv4 echo. The installed NIC owner keeps the link.
#[cfg(target_os = "absd")]
fn main() {
    use absd_net::{appnet, datagram::channel::KernelPipe};
    absd_runtime::link_anchor();
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [name] = args.as_slice() else {
        eprintln!("usage: net ping LAN_IP");
        std::process::exit(2);
    };
    let Some(ip) = appnet::parse_ipv4(name) else {
        eprintln!("ping: use a numeric LAN IPv4 address");
        std::process::exit(2);
    };
    let Some((requests, replies)) = absd_runtime::netchan::channel(0) else {
        eprintln!("ping: type net ping {name} at the local console");
        std::process::exit(2);
    };
    match appnet::Client::attach(
        KernelPipe { request_reader: replies, reply_writer: requests },
        absd_runtime::sleep_ticks,
        5_000,
    ).and_then(|mut c| c.local_echo(ip)) {
        Ok(Some(ms)) => println!("Reply from {name}: {ms} ms"),
        Ok(None) => {
            eprintln!("No matching reply from {name} within two seconds.");
            std::process::exit(1);
        }
        Err(appnet::Error::Refused(reason, _)) => {
            eprintln!("ping: {}. Check local LAN permission and net-status.", reason.text());
            std::process::exit(2);
        }
        Err(_) => {
            eprintln!("ping: network service unavailable or result unknown");
            std::process::exit(2);
        }
    }
}

#[cfg(not(target_os = "absd"))]
fn main() {
    eprintln!("ping: requires an ABSD network channel");
    std::process::exit(2)
}
