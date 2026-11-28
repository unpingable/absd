#![feature(restricted_std)]
//! The unchanged native DNS client (dns_client) on the ABSD-written engine
//! (absd-netstack, #156 N0+N1) against a Linux peer on a direct Ethernet
//! path. The NIC holder opens `NativeStack` — never `absd_net::Stack` — on
//! its one NIC handle, grants each child one exact-peer datagram channel and
//! serves it with the existing `Channel`. Raw spawn_image only constructs
//! the dedicated pipe grants; no new startup role or syscall.
//!
//! Static lab addressing (scripts/native-netstack-dns-matrix.py): this
//! guest 198.51.100.2/24, the Linux peer 198.51.100.1, no gateway.
use absd_net::NicLink;
use absd_net::datagram::{
    self as d,
    channel::{Channel, KernelPipe},
};
use absd_netstack::adapter::{Config, NativeStack};
use absd_runtime::{
    RIGHT_READ, RIGHT_WRITE,
    process::{SPAWN_NO_SPAWN, spawn_image_raw},
};

const GUEST: [u8; 4] = [198, 51, 100, 2];
const PEER: [u8; 4] = [198, 51, 100, 1];
const DEADLINE_MS: u64 = 90_000;

/// One child: its arguments, bootstrap mode, peer port and expected exit.
struct Case {
    name: &'static str,
    arg: &'static [u8],
    mode: u8,
    port: u16,
    /// (kind, status) the child must end with; kind 1 is a normal exit.
    expect: (u64, u64),
}

const fn case(
    name: &'static str,
    arg: &'static [u8],
    mode: u8,
    port: u16,
    expect: (u64, u64),
) -> Case {
    Case {
        name,
        arg,
        mode,
        port,
        expect,
    }
}

const CASES: [Case; 6] = [
    // The existing suite: answers, refusals, retry, match, timeout fence.
    case("suite", b"--suite", 0, 42010, (1, 0)),
    // A closed Linux port: Linux's ICMP port unreachable reaches the grant.
    case("icmp", b"--icmp", 0, 42019, (1, 0)),
    // A reply Linux must fragment: fragments are refused, the lookup times out.
    case("oversize", b"big.example", 0, 42011, (1, 1)),
    // Hostile copies of the answer precede it on the wire; the answer wins.
    case("hostile", b"hostile.example", 0, 42011, (1, 0)),
    // A consumer that sends a partial frame and stalls: its grant is revoked.
    case("partial", b"partial.example", 1, 42011, (1, 0)),
    // Healthy control after every disturbance, on a fresh grant.
    case("after", b"a.example", 0, 42011, (1, 0)),
];

fn sys(n: u64, a: u64, b: u64, c: u64) -> i64 {
    let out: i64;
    unsafe {
        core::arch::asm!("int 0x80",inlateout("rax") n=>out,in("rdi")a,in("rsi")b,in("rdx")c,options(nostack,preserves_flags));
    }
    out
}

fn ok(n: i64) -> Result<u64, String> {
    if n < 0 {
        Err(format!("kernel {n}"))
    } else {
        Ok(n as u64)
    }
}

fn pipe() -> Result<(u64, u64), String> {
    let both = ok(sys(16, 0, 0, 0))?;
    let reader = match absd_runtime::duplicate(both, RIGHT_READ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = absd_runtime::close(both);
            return Err(format!("reader {error}"));
        }
    };
    let writer = match absd_runtime::duplicate(both, RIGHT_WRITE) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = absd_runtime::close(reader);
            let _ = absd_runtime::close(both);
            return Err(format!("writer {error}"));
        }
    };
    let _ = absd_runtime::close(both);
    Ok((reader, writer))
}

struct Client {
    process: u64,
    channel: Channel,
    pipe: KernelPipe,
    result_reader: u64,
    result: Vec<u8>,
}

fn spawn(stack: &mut NativeStack<NicLink>, index: u16, case: &Case) -> Result<Client, String> {
    let image = include_bytes!(env!("ABSD_DNS_CLIENT_ELF"));
    let grant = d::Grant {
        local_port: 7002 + index,
        peer: d::Address {
            ip: PEER,
            port: case.port,
        },
    };
    let mut channel = Channel::grant(stack, grant).map_err(|e| format!("grant {e:?}"))?;
    let (child_in, parent_out) = pipe()?;
    let (parent_in, child_out) = pipe()?;
    let (result_reader, result_writer) = pipe()?;
    let (startup_reader, startup_writer) = pipe()?;
    let copies = [
        [startup_reader, RIGHT_READ, 0],
        [child_in, RIGHT_READ, 0],
        [child_out, RIGHT_WRITE, 0],
        [result_writer, RIGHT_WRITE, 0],
        [child_out, RIGHT_WRITE, 1],
    ];
    let mut record = [0; absd_broker::MAX_STARTUP];
    let length = absd_broker::encode_startup(
        &[
            (absd_broker::role::STDIN, 1),
            (absd_broker::role::STDOUT, 2),
            (absd_broker::role::STDERR, 3),
        ],
        [case.arg],
        [],
        b"/",
        b"dns-client",
        copies.len(),
        &mut record,
    )
    .map_err(|e| format!("startup {e:?}"))?;
    let req = [
        image.as_ptr() as u64,
        image.len() as u64,
        copies.as_ptr() as u64,
        copies.len() as u64,
    ];
    let result = spawn_image_raw(req.as_ptr() as u64, SPAWN_NO_SPAWN, 0);
    for h in [startup_reader, child_in, child_out, result_writer] {
        let _ = absd_runtime::close(h);
    }
    if result < 0 {
        channel.revoke(stack);
        for h in [parent_in, parent_out, result_reader, startup_writer] {
            let _ = absd_runtime::close(h);
        }
        return Err(format!("spawn {result}"));
    }
    absd_runtime::write_within(startup_writer, &record[..length], 1000)
        .map_err(|e| format!("startup write {e}"))?;
    let _ = absd_runtime::close(startup_writer);
    let port = case.port.to_be_bytes();
    let bootstrap = [
        case.mode, PEER[0], PEER[1], PEER[2], PEER[3], port[0], port[1],
    ];
    absd_runtime::write_within(parent_out, &bootstrap, 1000)
        .map_err(|e| format!("bootstrap {e}"))?;
    Ok(Client {
        process: result as u64,
        result_reader,
        result: Vec::new(),
        channel,
        pipe: KernelPipe {
            request_reader: parent_in,
            reply_writer: parent_out,
        },
    })
}

fn drain(client: &mut Client) -> Result<(), String> {
    let mut text = [0; 256];
    loop {
        match absd_runtime::read_within(client.result_reader, &mut text, 1) {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => {
                if client.result.len() + n > 8192 {
                    return Err("client output bound".into());
                }
                client.result.extend_from_slice(&text[..n]);
            }
        }
    }
}

/// Serves one child to its exit; the engine keeps answering ARP and ICMP
/// echo for the Linux controls the whole time.
fn run_case(
    stack: &mut NativeStack<NicLink>,
    index: u16,
    case: &Case,
    start: u64,
) -> Result<(), String> {
    let mut client = spawn(stack, index, case)?;
    println!(
        "NETSTACK CLIENT START case={} local={} peer_port={}",
        case.name,
        7002 + index,
        case.port
    );
    let mut was_live = true;
    loop {
        stack.poll();
        if client.channel.live() {
            client.channel.poll(stack, &mut client.pipe);
            was_live = client.channel.live();
        }
        let mut text = [0; 256];
        if let Ok(n) = absd_runtime::read_within(client.result_reader, &mut text, 1) {
            if client.result.len() + n > 8192 {
                return Err("client output bound".into());
            }
            client.result.extend_from_slice(&text[..n]);
        }
        let mut record = [0u64; 4];
        let waited = sys(6, client.process, record.as_mut_ptr() as u64, 1);
        if waited >= 0 {
            client.channel.revoke(stack);
            drain(&mut client)?;
            println!(
                "NETSTACK CLIENT DONE case={} kind={} status={} channel_live_at_exit={}",
                case.name,
                record[0],
                record[1],
                u8::from(was_live)
            );
            print!(
                "DNS CONSUMER case={} {}",
                case.name,
                String::from_utf8_lossy(&client.result)
            );
            let _ = absd_runtime::close(client.result_reader);
            let _ = absd_runtime::close(client.process);
            if (record[0], record[1]) != case.expect {
                return Err(format!(
                    "case {} ended {:?}",
                    case.name,
                    (record[0], record[1])
                ));
            }
            if case.mode == 1 && was_live {
                return Err("partial frame survived".into());
            }
            return Ok(());
        } else if waited != -110 {
            return Err(format!("wait {waited}"));
        }
        if absd_runtime::boot_millis().saturating_sub(start) > DEADLINE_MS {
            return Err(format!("deadline in case {}", case.name));
        }
        stack.wait(1);
    }
}

fn run() -> Result<(), String> {
    absd_runtime::link_anchor();
    let link = NicLink::from_startup().map_err(|e| format!("NIC {e:?}"))?;
    let mut stack = NativeStack::open(
        link,
        Config {
            address: GUEST,
            prefix_len: 24,
            gateway: None,
        },
    )
    .map_err(|e| format!("engine {e:?}"))?;
    println!(
        "NETSTACK DNS READY engine=absd-netstack address=198.51.100.2/24 peer=198.51.100.1 cases={}",
        CASES.len()
    );
    let start = absd_runtime::boot_millis();
    for (index, case) in CASES.iter().enumerate() {
        run_case(&mut stack, index as u16, case, start)?;
        println!("NETSTACK COUNTERS after={} {}", case.name, stack.fields());
    }
    // Linger so the Linux side can finish its controls (ping, closed port,
    // ARP conflict) against a live engine; then retire every grant.
    println!("NETSTACK LINGER ms=4000");
    let linger = absd_runtime::boot_millis();
    while absd_runtime::boot_millis().saturating_sub(linger) < 4000 {
        stack.poll();
        stack.wait(10);
    }
    stack.datagram_fence();
    println!("NETSTACK COUNTERS final {}", stack.fields());
    println!(
        "NETSTACK DNS SERVICE DONE cases={} endpoints={}",
        CASES.len(),
        stack.endpoint_count()
    );
    if stack.endpoint_count() != 0 {
        return Err("endpoints retained".into());
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("NETSTACK DNS SERVICE ERROR {e}");
            std::process::ExitCode::from(1)
        }
    }
}
