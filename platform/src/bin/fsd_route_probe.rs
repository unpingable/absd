#![feature(restricted_std)]
//! `fsd-route-probe`: the routed-mount probe of the file server matrix
//! (absd-coord#124, `scripts/fsd-matrix.py` `routed_mount`). A test
//! program: never installed in an image; the matrix uploads it to
//! `/home/operator` and the session shell runs it as one pipeline,
//! `helper MODE | work relay MILLIS | ask MODE`. The helper and the worker
//! each get one of the shell's two spares (derived before anything is
//! attached); the asker, third, borrows the session's own channel, so it
//! attaches from the session's root view, which needs no grant.
//!
//!   helper serve|blackhole  give this spare up (`op::HELPER`), print its
//!                           slot, then answer forwarded requests from a
//!                           fixed tree (serve) or read them and never
//!                           answer (blackhole), until its time is up
//!   work relay MILLIS       pass the first stdin line on to stdout, then
//!                           do timed local file work for MILLIS
//!   work MILLIS             timed local file work for MILLIS
//!   ask serve|blackhole     read the helper's slot from stdin, ATTACH it
//!                           at MOUNT in this channel's view, check what it
//!                           sees, and DETACH it again
//!
//! Each mode prints one result line (`HELPER`, `ASK`, `WORK`) to stderr
//! and exits 0 only when every check held.

use std::io::{BufRead, Read, Write};
use std::time::{Duration, Instant};

use absd_fsd::proto::{self, Frame, Reader, op};
use absd_fsd::route;
use absd_runtime::fsd;

const MOUNT: &str = "/home/operator/route-124";
const BESIDE: &str = "/home/operator/route-beside";
const EXPORT: u64 = 124;
const HELLO: &[u8] = b"hello from the helper\n";
const NESTED: &[u8] = b"nested\n";
const BIG: usize = 150_000;
/// Files and a listing whose sizes are the lease opcodes (35, 36): an
/// answer's status starts with that byte.
const MANY: usize = 35;

fn big() -> Vec<u8> {
    (0..BIG).map(|i| ((i * 7 + 3) % 251) as u8).collect()
}

fn fail(mode: &str, line: String) -> ! {
    eprintln!("{mode} FAILED {line}");
    std::process::exit(1);
}

// -- helper ------------------------------------------------------------------

/// The fixed export: path, directory or file contents.
fn sized(length: usize) -> Vec<u8> {
    (0..length).map(|i| b'a' + (i % 26) as u8).collect()
}

fn tree(path: &[u8]) -> Option<Option<Vec<u8>>> {
    match path {
        b"/" | b"/sub" | b"/many" => Some(None),
        b"/hello.txt" => Some(Some(HELLO.to_vec())),
        b"/big.bin" => Some(Some(big())),
        b"/f35" => Some(Some(sized(35))),
        b"/f36" => Some(Some(sized(36))),
        b"/sub/nested.txt" => Some(Some(NESTED.to_vec())),
        _ if path.starts_with(b"/many/e") && children(b"/many").iter().any(|name| path[6..] == **name) => Some(Some(b"e".to_vec())),
        _ => None,
    }
}

fn children(path: &[u8]) -> Vec<Vec<u8>> {
    match path {
        b"/" => [&b"hello.txt"[..], b"big.bin", b"f35", b"f36", b"many", b"sub"].iter().map(|n| n.to_vec()).collect(),
        b"/sub" => vec![b"nested.txt".to_vec()],
        b"/many" => (0..MANY).map(|i| format!("e{i:02}").into_bytes()).collect(),
        _ => Vec::new(),
    }
}

/// The server's attribute layout, as a helper that claims too much would
/// send it: writable, and on filesystem 7. The server must not pass that on.
fn attr(frame: Frame, entry: &Option<Vec<u8>>, serial: u64) -> Frame {
    let (kind, size) = match entry {
        None => (2, 0),
        Some(bytes) => (1, bytes.len() as u64),
    };
    frame.u32(kind).u32(0).u64(size).u64(7).u64(serial).u64(1).u64(1_700_000_000)
}

fn answer(body: &[u8]) -> Frame {
    let mut reader = Reader(body);
    let (Some(code), Some(export)) = (reader.u8(), reader.u64()) else { return Frame::reply(-22) };
    if export != EXPORT {
        return Frame::reply(-2);
    }
    let path_of = |reader: &mut Reader| -> Option<Vec<u8>> {
        let length = reader.u8()? as usize;
        Some(reader.take(length)?.to_vec())
    };
    match code {
        route::op::LOOKUP => {
            let path = reader.rest().to_vec();
            match tree(&path) {
                Some(entry) => attr(Frame::reply(0), &entry, path.len() as u64).u8(path.len() as u8).bytes(&path),
                None => Frame::reply(-2),
            }
        }
        route::op::GETATTR => match path_of(&mut reader).and_then(|path| tree(&path).map(|entry| (path, entry))) {
            Some((path, entry)) => attr(Frame::reply(0), &entry, path.len() as u64),
            None => Frame::reply(-116),
        },
        route::op::READ => {
            let (Some(offset), Some(length)) = (reader.u64(), reader.u32()) else { return Frame::reply(-22) };
            match path_of(&mut reader).and_then(|path| tree(&path)) {
                Some(Some(bytes)) => {
                    let start = (offset as usize).min(bytes.len());
                    let end = (start + length as usize).min(bytes.len());
                    Frame::reply((end - start) as i64).bytes(&bytes[start..end])
                }
                Some(None) => Frame::reply(-21),
                None => Frame::reply(-116),
            }
        }
        route::op::READDIR => {
            let path = reader.rest().to_vec();
            match tree(&path) {
                Some(None) => {
                    let names = children(&path);
                    let mut frame = Frame::reply(names.len() as i64);
                    for name in names {
                        let mut full = if path == b"/" { Vec::new() } else { path.clone() };
                        full.push(b'/');
                        full.extend_from_slice(&name);
                        let entry = tree(&full).expect("listed");
                        frame = attr(frame.u16(name.len() as u16).bytes(&name), &entry, full.len() as u64);
                    }
                    frame
                }
                Some(Some(_)) => Frame::reply(-20),
                None => Frame::reply(-2),
            }
        }
        _ => Frame::reply(-22),
    }
}

fn helper(mode: &str) -> ! {
    let blackhole = match mode {
        "serve" => false,
        "blackhole" => true,
        _ => fail("HELPER", format!("mode={mode}")),
    };
    let (requests, replies) = fsd::channels().first().copied().unwrap_or_else(|| fail("HELPER", "no channel".into()));
    let frame = Frame::request(op::HELPER).u32(route::PROTOCOL).finish();
    let slot = match fsd::request_on_within(0, frame, 5000) {
        Ok((slot, _)) if slot > 0 => slot,
        other => fail("HELPER", format!("become={other:?}")),
    };
    // The asker reads this line; nothing else goes to stdout.
    println!("HELPER slot={slot} mode={mode}");
    let _ = std::io::stdout().flush();
    // Served: until 10 s pass with no request (the asker is done). A black
    // hole: 20 s, through both of the asker's timed-out requests.
    let (idle, life) = if blackhole { (Duration::from_secs(20), Duration::from_secs(20)) } else { (Duration::from_secs(10), Duration::from_secs(120)) };
    let started = Instant::now();
    let mut last = Instant::now();
    let mut inbox: Vec<u8> = Vec::new();
    let (mut read, mut answered) = (0u64, 0u64);
    while last.elapsed() < idle && started.elapsed() < life {
        let mut chunk = [0u8; 1024];
        match fsd::read_fsd_within(replies, &mut chunk, 50) {
            Ok(0) => break,
            Ok(count) => inbox.extend_from_slice(&chunk[..count]),
            Err(-110) => continue,
            Err(code) => fail("HELPER", format!("read={code}")),
        }
        loop {
            let Some((length, id)) = proto::parse_header(&inbox) else {
                if inbox.len() >= proto::HEADER {
                    fail("HELPER", "framing".into());
                }
                break;
            };
            let whole = proto::HEADER + length + proto::TRAILER;
            if inbox.len() < whole {
                break;
            }
            let frame: Vec<u8> = inbox.drain(..whole).collect();
            if !proto::verify(&frame) {
                fail("HELPER", "check".into());
            }
            read += 1;
            last = Instant::now();
            if blackhole {
                continue;
            }
            let reply = answer(&frame[proto::HEADER..proto::HEADER + length]).finish_seq(id);
            let mut sent = 0;
            while sent < reply.len() {
                match fsd::write_fsd_within(requests, &reply[sent..], 1000) {
                    Ok(count) if count > 0 => sent += count,
                    other => fail("HELPER", format!("write={other:?}")),
                }
            }
            answered += 1;
        }
    }
    eprintln!("HELPER {mode} OK slot={slot} read={read} answered={answered} ms={}", started.elapsed().as_millis());
    std::process::exit(0);
}

// -- ask -----------------------------------------------------------------------

struct Checks {
    mode: &'static str,
    count: u32,
}

impl Checks {
    fn check(&mut self, name: &str, ok: bool, detail: impl FnOnce() -> String) {
        self.count += 1;
        if !ok {
            fail("ASK", format!("{} check={name} {}", self.mode, detail()));
        }
    }
}

fn raw(frame: Vec<u8>) -> Result<(i64, Vec<u8>), i64> {
    fsd::request_on_within(0, frame, 4900)
}

fn routed(name: &str) -> String {
    format!("{MOUNT}/{name}")
}

fn ask(mode: &str) -> ! {
    let mode: &'static str = match mode {
        "serve" => "serve",
        "blackhole" => "blackhole",
        _ => fail("ASK", format!("mode={mode}")),
    };
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).unwrap_or_else(|e| fail("ASK", format!("stdin {e}")));
    let slot: u8 = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("slot="))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| fail("ASK", format!("no helper slot in {line:?}")));
    let mut c = Checks { mode, count: 0 };
    // The mount point is a directory of this view, with a local file in it
    // that the mount must hide; a local file beside it must stay served.
    std::fs::create_dir_all(MOUNT).unwrap_or_else(|e| fail("ASK", format!("mkdir {e}")));
    std::fs::write(routed("underneath"), b"local\n").unwrap_or_else(|e| fail("ASK", format!("underneath {e}")));
    std::fs::write(BESIDE, b"beside\n").unwrap_or_else(|e| fail("ASK", format!("beside {e}")));

    let attach = |slot: u8| raw(Frame::request(op::ATTACH).u8(slot).u64(EXPORT).bytes(MOUNT.as_bytes()).finish());
    // Only a helper of this session can be attached: this channel's own
    // slot is not one.
    let mount = match attach(slot) {
        Ok((mount, _)) if mount > 0 => mount,
        other => fail("ASK", format!("{mode} attach={other:?}")),
    };
    c.check("attach-repeat-busy", attach(slot).map(|r| r.0) == Ok(-16), || "second attach not refused BUSY".into());

    let mut report = format!("mount={mount}");
    if mode == "serve" {
        let started = Instant::now();
        let mut names: Vec<String> = std::fs::read_dir(MOUNT)
            .map(|dir| dir.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_else(|e| fail("ASK", format!("serve read_dir {e}")));
        names.sort();
        c.check("list", names == ["big.bin", "f35", "f36", "hello.txt", "many", "sub"], || format!("names={names:?}"));
        // Answers whose status starts with the lease opcodes' bytes.
        for length in [35, 36] {
            let data = std::fs::read(routed(&format!("f{length}")));
            c.check("read-35-36", data.as_ref().ok() == Some(&sized(length)), || format!("f{length}={data:?}"));
        }
        let many = std::fs::read_dir(routed("many")).map(|dir| dir.filter_map(|e| e.ok()).count());
        c.check("list-35", many.as_ref().ok() == Some(&MANY), || format!("many={many:?}"));
        let hello = std::fs::read(routed("hello.txt"));
        c.check("read-small", hello.as_deref().ok() == Some(HELLO), || format!("hello={hello:?}"));
        let read_started = Instant::now();
        let data = std::fs::read(routed("big.bin")).unwrap_or_else(|e| fail("ASK", format!("serve big {e}")));
        let big_ms = read_started.elapsed().as_millis();
        c.check("read-big", data == big(), || format!("len={} first-diff={:?}", data.len(), data.iter().zip(big()).position(|(a, b)| *a != b)));
        let nested = std::fs::read(routed("sub/nested.txt"));
        c.check("read-nested", nested.as_deref().ok() == Some(NESTED), || format!("nested={nested:?}"));
        let meta = std::fs::metadata(routed("hello.txt"));
        c.check("attributes-read-only", meta.as_ref().is_ok_and(|m| m.is_file() && m.len() == HELLO.len() as u64 && m.permissions().readonly()),
            || format!("meta={meta:?}"));
        c.check("directory", std::fs::metadata(routed("sub")).is_ok_and(|m| m.is_dir()), || "sub not a directory".into());
        let missing = std::fs::metadata(routed("nope"));
        c.check("missing", missing.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound), || format!("nope={missing:?}"));
        let hidden = std::fs::metadata(routed("underneath"));
        c.check("local-hidden", hidden.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound), || format!("underneath={hidden:?}"));
        let writes = [
            ("create", std::fs::write(routed("new"), b"x").err()),
            ("overwrite", std::fs::OpenOptions::new().write(true).open(routed("hello.txt")).err()),
            ("remove", std::fs::remove_file(routed("hello.txt")).err()),
            ("mkdir", std::fs::create_dir(routed("d")).err()),
            ("rename-out", std::fs::rename(routed("hello.txt"), "/home/operator/stolen").err()),
        ];
        for (name, error) in &writes {
            c.check(name, error.is_some(), || format!("{name} was allowed"));
        }
        // The rest of the view, while the mount stands.
        c.check("beside-read", std::fs::read(BESIDE).ok().as_deref() == Some(&b"beside\n"[..]), || "beside unreadable".into());
        c.check("local-write", std::fs::write("/home/operator/route-written", b"w").is_ok(), || "local write refused".into());
        let detached = raw(Frame::request(op::DETACH).bytes(MOUNT.as_bytes()).finish());
        c.check("detach", detached.as_ref().is_ok_and(|r| r.0 >= 0), || format!("detach={detached:?}"));
        let again = std::fs::read(routed("underneath"));
        c.check("local-seen-again", again.as_deref().ok() == Some(&b"local\n"[..]), || format!("underneath={again:?}"));
        c.check("routed-gone", std::fs::metadata(routed("hello.txt")).is_err(), || "hello.txt still there".into());
        report += &format!(" big_ms={big_ms} total_ms={}", started.elapsed().as_millis());
        let writes: Vec<String> = writes.iter().map(|(n, e)| format!("{n}={:?}", e.as_ref().map(|e| e.kind()))).collect();
        report += &format!(" refused=[{}]", writes.join(","));
    } else {
        let stat = |path: &str| Frame::request(op::STAT).bytes(path.as_bytes()).finish();
        let first_started = Instant::now();
        let first = raw(stat(&routed("hello.txt")));
        let first_ms = first_started.elapsed().as_millis();
        c.check("timed-out", first.as_ref().map(|r| r.0) == Ok(proto::status::TIMED_OUT), || format!("first={first:?}"));
        c.check("after-deadline", (2500..=4800).contains(&first_ms), || format!("first_ms={first_ms}"));
        let local_started = Instant::now();
        let beside = std::fs::read(BESIDE);
        let local_ms = local_started.elapsed().as_millis();
        c.check("own-local-at-once", beside.as_deref().ok() == Some(&b"beside\n"[..]) && local_ms < 1000, || format!("beside={beside:?} ms={local_ms}"));
        let second_started = Instant::now();
        let second = std::fs::metadata(routed("sub"));
        let second_ms = second_started.elapsed().as_millis();
        c.check("std-error", second.is_err() && (2500..=4800).contains(&second_ms), || format!("second={second:?} ms={second_ms}"));
        let detached = raw(Frame::request(op::DETACH).bytes(MOUNT.as_bytes()).finish());
        c.check("detach", detached.as_ref().is_ok_and(|r| r.0 >= 0), || format!("detach={detached:?}"));
        let again = std::fs::read(routed("underneath"));
        c.check("local-seen-again", again.as_deref().ok() == Some(&b"local\n"[..]), || format!("underneath={again:?}"));
        report += &format!(" first={} first_ms={first_ms} local_ms={local_ms} second={:?} second_ms={second_ms}",
            first.map_or_else(|e| e, |r| r.0), second.err().map(|e| e.kind()));
    }
    eprintln!("ASK {mode} OK checks={} {report}", c.count);
    std::process::exit(0);
}

// -- work ------------------------------------------------------------------------

fn work(relay: bool, millis: u64) -> ! {
    let mut input = std::io::stdin().lock();
    if relay {
        // The helper's line, for the asker after us.
        let mut line = String::new();
        let _ = input.read_line(&mut line);
        print!("{line}");
        let _ = std::io::stdout().flush();
    }
    let span = Duration::from_millis(millis);
    let path = format!("/home/operator/route-work-{}", std::process::id());
    let started = Instant::now();
    let (mut ops, mut worst) = (0u64, 0u128);
    let mut failed = None;
    while started.elapsed() < span {
        let at = Instant::now();
        let result = std::fs::write(&path, [ops as u8; 64])
            .and_then(|()| std::fs::read(&path))
            .and_then(|bytes| if bytes == [ops as u8; 64] { Ok(()) } else { Err(std::io::Error::other("readback differs")) })
            .and_then(|()| std::fs::metadata("/home/operator").map(drop));
        worst = worst.max(at.elapsed().as_millis());
        if let Err(error) = result {
            failed = Some(error);
            break;
        }
        ops += 1;
    }
    let _ = std::fs::remove_file(&path);
    // Whatever else the helper writes is drained, so it never blocks on us.
    let mut rest = Vec::new();
    let _ = input.read_to_end(&mut rest);
    let mode = if relay { "relay" } else { "alone" };
    match failed {
        None => {
            eprintln!("WORK OK {mode} ops={ops} max_ms={worst} span_ms={}", started.elapsed().as_millis());
            std::process::exit(0);
        }
        Some(error) => {
            eprintln!("WORK FAILED {mode} ops={ops} error={error}");
            std::process::exit(1);
        }
    }
}

fn main() {
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().collect();
    match (args.get(1).map(String::as_str), args.get(2).map(String::as_str)) {
        (Some("helper"), Some(mode)) => helper(mode),
        (Some("ask"), Some(mode)) => ask(mode),
        (Some("work"), Some(first)) => {
            let relay = first == "relay";
            let millis = if relay { args.get(3).map(String::as_str).unwrap_or("") } else { first };
            work(relay, millis.parse().unwrap_or_else(|_| fail("WORK", format!("millis={millis}"))))
        }
        _ => fail("USAGE", "fsd-route-probe helper|ask serve|blackhole | work [relay] MILLIS".into()),
    }
}
