#![feature(restricted_std)]
//! appnet-probe: a #225 wire-test probe, NOT an installed command. It is
//! started with `net` like any client and then breaks the request-channel
//! framing on purpose, to show the issuer confines the damage to this one
//! command's scope:
//!
//! * `length`: after its scope's HELLO, a frame header announcing 65535
//!   bytes (beyond the 1048-byte bound), then a well-formed OPEN;
//! * `stall`: the first 5 bytes of a frame, a pause longer than the
//!   issuer's 1 s partial-frame bound, then the rest and a well-formed OPEN.
//!
//! In both cases the issuer must poison the scope: the OPEN gets no reply.
//! Prints `PROBE POISONED mode=…` and exits 0 when nothing came back within
//! 3 s; exits 1 if any reply arrived, 2 on usage or channel failure.
//!
//! * `resist NAME PORT TAG`: a client that resists draining. It takes two
//!   grants to `NAME:PORT` and asks each for `/drip?tag=TAG`, sends a short
//!   burst of OPENs the policy refuses, then floods READ requests on both
//!   grants and never reads another reply. Its reply pipe fills, and it
//!   holds its scope and grants for [`RESIST_MS`] whatever the issuer does,
//!   then exits 0 without letting go of anything first. It prints
//!   `PROBE RESISTING` once both grants are held.
//! * `openflood NAME PORT TAG`: the same two grants, then OPENs to
//!   `NAME:PORT` every 100 ms for [`RESIST_MS`] (each refused: the scope
//!   already holds its connections), reading every reply so they keep
//!   reaching the issuer during a drain. Once a drain shows (an
//!   `unavailable` refusal) it parks a partial frame on the channel at the
//!   next refusal of any kind, and holds on until the time is up. It stops
//!   OPENing about 5 s before [`RESIST_MS`] is up.
//! * `exhaust NAME PORT`: one grant to `NAME:PORT` asking for `/big`, read
//!   until the command's byte budget refuses, then one READ a second on the
//!   same, still open grant until it is refused for another reason. Prints
//!   `PROBE EXHAUST bytes=N inert_reads=K moved_after=M ended=REFUSAL
//!   after_ms=T` (T from the grant's OPEN) and exits 0; 2 on failure.
use absd_net::appnet::{self, Client, Connection, Error, Header, OPEN, Refusal, STREAM};
use absd_net::datagram::{Address, channel::KernelPipe};
use absd_net::stream;

/// How long `resist` holds on: past the wire policy's 30 s grant lifetime.
const RESIST_MS: u64 = 32_000;

fn frame(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut payload = port.to_be_bytes().to_vec();
    payload.extend_from_slice(&ip);
    payload.push(0);
    let body = appnet::encode(Header { op: OPEN, status: 0, slot: 0, generation: 0 }, &payload);
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// A raw STREAM READ request for `c`, framed for the request channel.
fn read_frame(c: &Connection) -> Vec<u8> {
    let mut inner = vec![0u8; 12];
    inner[0] = stream::VERSION;
    inner[1] = stream::READ;
    inner[4..8].copy_from_slice(&c.peer.ip);
    inner[8..10].copy_from_slice(&c.peer.port.to_be_bytes());
    inner[10..12].copy_from_slice(&256u16.to_be_bytes());
    let body = appnet::encode(Header { op: STREAM, status: 0, slot: c.slot, generation: c.generation }, &inner);
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn resist(name: &str, port: &str, tag: &str, flood_opens: bool) -> Result<i32, String> {
    absd_runtime::link_anchor();
    let port: u16 = port.parse().map_err(|_| "resist: bad port")?;
    let (requests, replies) = absd_runtime::netchan::channel(0).ok_or("no network request channel: start it with net")?;
    let mut client = Client::attach(KernelPipe { request_reader: replies, reply_writer: requests }, |_| absd_runtime::sleep_ticks(1), 5_000)
        .map_err(|e| format!("attach: {e:?}"))?;
    let until = absd_runtime::boot_millis() + RESIST_MS;
    let ip = *client.resolve(name).map_err(|e| format!("resolve: {e:?}"))?.first().ok_or("resolve: no address")?;
    let request = format!("GET /drip?tag={tag} HTTP/1.1\r\nHost: {name}:{port}\r\nConnection: close\r\n\r\n");
    let mut held = Vec::new();
    for _ in 0..2 {
        let c = client.open(Some(name), Address { ip, port }).map_err(|e| format!("open: {e:?}"))?;
        client.connect(&c, client.now_ms() + 10_000).map_err(|e| format!("connect: {e:?}"))?;
        let mut sent = 0;
        while sent < request.len() {
            match client.write(&c, &request.as_bytes()[sent..]) {
                Ok(n) => sent += n,
                Err(Error::Stream(stream::Error::Again)) if absd_runtime::boot_millis() < until => absd_runtime::sleep_ticks(1),
                Err(e) => return Err(format!("write: {e:?}")),
            }
        }
        held.push(c);
    }
    eprintln!("PROBE RESISTING tag={tag}");
    if flood_opens {
        let mut draining = false;
        let stop = until.saturating_sub(5_000);
        while absd_runtime::boot_millis() < stop {
            let park = match client.open(Some(name), Address { ip, port }) {
                Err(Error::Refused(appnet::Refusal::Unavailable, _)) if !draining => {
                    draining = true;
                    false
                }
                Err(Error::Channel(_)) => break,
                Err(_) => draining,
                Ok(_) => false,
            };
            if park {
                let partial = frame(ip, port);
                let _ = absd_runtime::write_within(requests, &partial[..5], 100);
                break;
            }
            let pause = absd_runtime::boot_millis() + 100;
            while absd_runtime::boot_millis() < pause {
                absd_runtime::sleep_ticks(1);
            }
        }
        while absd_runtime::boot_millis() < until {
            absd_runtime::sleep_ticks(10);
        }
        std::mem::forget(client);
        return Ok(0);
    }
    // From here on no reply is ever read. A short burst the policy refuses
    // (a literal address it does not name), then READs until the time is up.
    let refused = frame(ip, port);
    let reads: Vec<Vec<u8>> = held.iter().map(read_frame).collect();
    for _ in 0..8 {
        let _ = absd_runtime::write_within(requests, &refused, 100);
    }
    let mut at = 0;
    while absd_runtime::boot_millis() < until {
        match absd_runtime::write_within(requests, &reads[at % reads.len()], 100) {
            Ok(_) | Err(-110) | Err(-11) => at += 1,
            // The issuer let go of the channel: keep the process (and its
            // scope's descriptors) alive until the time is up regardless.
            Err(_) => absd_runtime::sleep_ticks(10),
        }
    }
    std::mem::forget(client);
    Ok(0)
}

fn exhaust(name: &str, port: &str) -> Result<i32, String> {
    absd_runtime::link_anchor();
    let port: u16 = port.parse().map_err(|_| "exhaust: bad port")?;
    let (requests, replies) = absd_runtime::netchan::channel(0).ok_or("no network request channel: start it with net")?;
    let mut client = Client::attach(KernelPipe { request_reader: replies, reply_writer: requests }, |_| absd_runtime::sleep_ticks(1), 5_000)
        .map_err(|e| format!("attach: {e:?}"))?;
    let ip = *client.resolve(name).map_err(|e| format!("resolve: {e:?}"))?.first().ok_or("resolve: no address")?;
    let minted = absd_runtime::boot_millis();
    let c = client.open(Some(name), Address { ip, port }).map_err(|e| format!("open: {e:?}"))?;
    client.connect(&c, client.now_ms() + 10_000).map_err(|e| format!("connect: {e:?}"))?;
    let request = format!("GET /big HTTP/1.1\r\nHost: {name}:{port}\r\nConnection: close\r\n\r\n");
    let mut sent = 0;
    while sent < request.len() {
        match client.write(&c, &request.as_bytes()[sent..]) {
            Ok(n) => sent += n,
            Err(Error::Stream(stream::Error::Again)) => absd_runtime::sleep_ticks(1),
            Err(e) => return Err(format!("write: {e:?}")),
        }
    }
    let mut chunk = [0u8; stream::MAX_IO];
    let mut bytes = 0usize;
    loop {
        match client.read(&c, &mut chunk) {
            Ok(n) => bytes += n,
            Err(Error::Stream(stream::Error::Again)) => absd_runtime::sleep_ticks(1),
            Err(Error::Refused(Refusal::Bytes, _)) => break,
            Err(e) => return Err(format!("read before the budget: {e:?} after {bytes} bytes")),
        }
    }
    // Exhausted, still open: every further READ must move nothing.
    let (mut inert, mut moved) = (0u32, 0usize);
    let ended = loop {
        let pause = absd_runtime::boot_millis() + 1_000;
        while absd_runtime::boot_millis() < pause {
            absd_runtime::sleep_ticks(10);
        }
        match client.read(&c, &mut chunk) {
            Err(Error::Refused(Refusal::Bytes, _)) => inert += 1,
            Ok(n) => moved += n,
            Err(Error::Refused(refusal, _)) => break refusal.text(),
            Err(e) => return Err(format!("read after the budget: {e:?}")),
        }
        if absd_runtime::boot_millis() > minted + 120_000 {
            break "none within 120 s";
        }
    };
    let after = absd_runtime::boot_millis() - minted;
    eprintln!("PROBE EXHAUST bytes={bytes} inert_reads={inert} moved_after={moved} ended={ended:?} after_ms={after}");
    Ok(0)
}

fn write_all(handle: u64, mut bytes: &[u8]) -> Result<(), i64> {
    while !bytes.is_empty() {
        let n = absd_runtime::write_within(handle, &bytes[..bytes.len().min(256)], 1000)?;
        bytes = &bytes[n..];
    }
    Ok(())
}

fn run(mode: &str) -> Result<i32, String> {
    absd_runtime::link_anchor();
    let (requests, replies) = absd_runtime::netchan::channel(0).ok_or("no network request channel: start it with net")?;
    // Wait for this scope's HELLO (the issuer has seen us attach).
    let client = Client::attach(KernelPipe { request_reader: replies, reply_writer: requests }, |_| absd_runtime::sleep_ticks(1), 5_000)
        .map_err(|e| format!("attach: {e:?}"))?;
    let open = frame([10, 0, 2, 2], 1);
    match mode {
        "length" => {
            write_all(requests, &[0xff, 0xff, 0x41, 0x02, 0x00, 0x00]).map_err(|e| format!("write {e}"))?;
            write_all(requests, &open).map_err(|e| format!("write {e}"))?;
        }
        "stall" => {
            write_all(requests, &open[..5]).map_err(|e| format!("write {e}"))?;
            let until = absd_runtime::boot_millis() + 2_500;
            while absd_runtime::boot_millis() < until {
                absd_runtime::sleep_ticks(10);
            }
            write_all(requests, &open[5..]).map_err(|e| format!("write {e}"))?;
            write_all(requests, &open).map_err(|e| format!("write {e}"))?;
        }
        _ => return Err("usage: net appnet-probe length|stall | resist|openflood NAME PORT TAG | exhaust NAME PORT".into()),
    }
    let until = absd_runtime::boot_millis() + 3_000;
    let mut byte = [0u8; 16];
    while absd_runtime::boot_millis() < until {
        match absd_runtime::read_within(replies, &mut byte, 10) {
            Ok(n) if n > 0 => {
                eprintln!("PROBE REPLIED mode={mode} bytes={n}");
                return Ok(1);
            }
            Ok(_) => return Err("reply channel closed".into()),
            Err(-110) => {}
            Err(e) => return Err(format!("read {e}")),
        }
    }
    drop(client);
    eprintln!("PROBE POISONED mode={mode}");
    Ok(0)
}

/// `across NAME PORT SECONDS`: one command that stays attached while the
/// operator changes the policy. It resolves NAME and takes a grant, prints
/// `PROBE HOLDING`, waits, then asks for the same lookup and connection
/// again and prints what each got. Used to show that a policy change
/// reaches a command that was already running (scripts/net-default-grant.py).
fn across(name: &str, port: &str, seconds: &str) -> Result<i32, String> {
    use std::io::Write;
    absd_runtime::link_anchor();
    let port: u16 = port.parse().map_err(|_| "across: bad port")?;
    let seconds: u64 = seconds.parse().map_err(|_| "across: bad seconds")?;
    let (requests, replies) = absd_runtime::netchan::channel(0).ok_or("no network request channel: start it with net")?;
    let mut client = Client::attach(KernelPipe { request_reader: replies, reply_writer: requests }, |_| absd_runtime::sleep_ticks(1), 5_000)
        .map_err(|e| format!("attach: {e:?}"))?;
    let ip = *client.resolve(name).map_err(|e| format!("resolve: {e:?}"))?.first().ok_or("resolve: no address")?;
    let _held = client.open(Some(name), Address { ip, port }).map_err(|e| format!("open: {e:?}"))?;
    println!("PROBE HOLDING");
    let _ = std::io::stdout().flush();
    let until = absd_runtime::boot_millis() + seconds * 1000;
    while absd_runtime::boot_millis() < until {
        absd_runtime::sleep_ticks(50);
    }
    let said = |e: Error| match e {
        Error::Refused(refusal, _) => refusal.text().to_string(),
        other => format!("{other:?}"),
    };
    let resolve = client.resolve(name).map(|_| "granted".to_string()).unwrap_or_else(said);
    let open = client.open(Some(name), Address { ip, port }).map(|_| "granted".to_string()).unwrap_or_else(said);
    println!("PROBE ACROSS resolve=[{resolve}] open=[{open}]");
    Ok(0)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).cloned().unwrap_or_default();
    let result = match (mode.as_str(), &args[2.min(args.len())..]) {
        ("resist", [name, port, tag]) => resist(name, port, tag, false),
        ("openflood", [name, port, tag]) => resist(name, port, tag, true),
        ("exhaust", [name, port]) => exhaust(name, port),
        ("across", [name, port, seconds]) => across(name, port, seconds),
        _ => run(&mode),
    };
    std::process::exit(match result {
        Ok(status) => status,
        Err(message) => {
            eprintln!("appnet-probe: {message}");
            2
        }
    });
}
