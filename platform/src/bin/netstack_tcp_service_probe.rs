#![feature(restricted_std)]
//! TCP services on the ABSD-written engine (absd-netstack, #156 N2) for a
//! Linux peer on a direct Ethernet path (scripts/native-netstack-tcp-matrix.py).
//! The NIC holder opens `NativeStack` — never `absd_net::Stack` — and serves
//! every connection through `absd_net::serve::Service`, the surface sshd uses.
//! The configuration and service code are `absd_netstack::services`, which
//! the host tests run unchanged (ports 7 echo, 9 discard, 19 source, 13
//! count, 4 stop). Static lab addressing: 198.51.100.2/24, peer .1; dual
//! stack (#156 N3): the same ports over IPv6 at fd00:156::2/64, peer ::1,
//! and a UDP echo over IPv6 on 7007 granted for the peer's port 47007.
use absd_net::NicLink;
use absd_netstack::services::{self, Services, Udp6Echo};

const DEADLINE_MS: u64 = 280_000;

fn run() -> Result<(), String> {
    absd_runtime::link_anchor();
    let link = NicLink::from_startup().map_err(|e| format!("NIC {e:?}"))?;
    // RFC 6528 keys from RDRAND; no entropy source refuses the run.
    let secret = absd_netstack::Secret::platform().map_err(|e| format!("engine {e:?}"))?;
    let mut stack = services::open(link, secret)?;
    let mut serving = Services::listen(&mut stack)?;
    let mut udp6 = Udp6Echo::grant(&mut stack)?;
    println!("NETSTACK TCP READY engine=absd-netstack address=198.51.100.2/24 address6=fd00:156::2/64 ports=7,9,19,13,4 udp6=7007");
    let start = absd_runtime::boot_millis();
    while !serving.stopped {
        if absd_runtime::boot_millis().saturating_sub(start) > DEADLINE_MS {
            return Err("deadline".into());
        }
        stack.poll();
        serving.step(&mut stack, &mut |line| println!("{line}"));
        udp6.step(&mut stack);
        stack.poll();
        stack.wait(1);
    }
    // Let closes finish, bounded.
    let linger = absd_runtime::boot_millis();
    while Services::closing(&stack) > 0
        && absd_runtime::boot_millis().saturating_sub(linger) < 10_000
    {
        stack.poll();
        stack.wait(10);
    }
    let (ends, ends6) = (serving.ends, serving.ends6);
    println!("NETSTACK TCP COUNTERS {:?}", stack.tcp_counters());
    println!("NETSTACK COUNTERS final {}", stack.fields());
    println!(
        "NETSTACK TCP SERVICE DONE finished={} reset={} timeout={} other={} open={} closing={}",
        ends.finished,
        ends.reset,
        ends.timeout,
        ends.other,
        serving.open_count(),
        Services::closing(&stack)
    );
    println!(
        "NETSTACK TCP6 SERVICE DONE finished={} reset={} timeout={} other={}",
        ends6.finished, ends6.reset, ends6.timeout, ends6.other
    );
    println!(
        "NETSTACK UDP6 SERVICE DONE received={} echoed={} bytes={} errors={}",
        udp6.received, udp6.echoed, udp6.bytes, udp6.errors
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("NETSTACK TCP SERVICE ERROR {e}");
            std::process::ExitCode::from(1)
        }
    }
}
