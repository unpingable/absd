#![feature(restricted_std)]
//! fetch: an HTTP/1.1 client over #225 application network admission.
//!
//! `net fetch URL [FILE]`: `net` hands it one of the session's network
//! request channels (startup roles 26/27); it holds no NIC, socket or spawn
//! right. The body goes to FILE in bounded batches, or directly to standard
//! output, so `net fetch URL | sha256sum` and `net fetch URL > f` work.
//! A batch is written when it fills (8 KiB), and when a read finds nothing
//! and the oldest unwritten byte is a quarter of a second old, so a slow
//! body shows in FILE while it arrives; how soon also depends on read,
//! scheduling and write latency. If that write fails the exit status is 6.
//! A complete response is flushed and synced. After a network, idle or
//! malformed-response error the batch is written on the way out, without a
//! sync, and a failure of that write is not reported. A fetch stopped from
//! outside loses its open batch unless a pause has already flushed it, and
//! one stopped while a full batch is being written can also lose the bytes
//! of the read in flight. Diagnostics are `fetch:` lines on standard error.
//!
//! HTTP ONLY. There is no TLS (#33): nothing fetched this way is
//! authenticated, and it is not a trustworthy way to fetch software unless
//! the artefact is verified independently (a published digest). The result
//! line ends with the word `unauthenticated`.
//!
//! Installed as /bin/fetch. The interactive default policy allows ports 80
//! and 443 of any public name to an operator's sessions, so a plain
//! `http://` URL works on a new machine; any other port needs the operator's
//! own `net-access` rule (config(8), fetch(1)).
//!
//! Every connection, including each redirect target (at most 5), is a
//! fresh RESOLVE and OPEN the issuer authorizes on its own. URL, redirect
//! and response parsing is `absd_net::appnet::http` (host-tested): request
//! lines are built only from validated parts, and malformed framing is
//! refused. Exit status: 0 a 2xx answer; 1 another HTTP status; 2 usage;
//! 3 refused by the issuer; 4 network or DNS failure; 5 malformed
//! response; 6 the output failed.
use absd_net::appnet::http::{self, Failure, Response, Url};
use absd_net::appnet::{self, Client, Connection, Error, Refusal};
use absd_net::datagram::{Address, channel::KernelPipe};
use absd_net::stream;
use std::io::{BufWriter, Write};

const MAX_REDIRECTS: usize = 5;
const CONNECT_MS: u64 = 10_000;
const IDLE_MS: u64 = 20_000;

struct Fail(i32, String);

fn net(error: Error, what: &str) -> Fail {
    match error {
        Error::Refused(Refusal::Resolve, code) => Fail(4, format!("{what}: {}", appnet::dns_text(code))),
        Error::Refused(Refusal::Engine, code) => Fail(4, format!("{what}: network engine refused (stream error {code})")),
        Error::Refused(refusal, _) => Fail(3, format!("{what}: refused: {}", refusal.text())),
        Error::Stream(e) => Fail(4, format!("{what}: {e:?}")),
        Error::Channel(code) => Fail(4, format!("{what}: request channel failed ({code})")),
    }
}

fn pause(_: u64) {
    absd_runtime::sleep_ticks(1);
}

fn open(client: &mut Client<KernelPipe>, url: &Url) -> Result<Connection, Fail> {
    let candidates: Vec<([u8; 4], Option<&str>)> = match appnet::parse_ipv4(&url.host) {
        Some(ip) => vec![(ip, None)],
        None => {
            let addresses = client.resolve(&url.host).map_err(|e| net(e, &format!("resolve {}", url.host)))?;
            let shown: Vec<String> = addresses.iter().map(|a| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])).collect();
            eprintln!("fetch: {} is {}", url.host, shown.join(" "));
            addresses.into_iter().map(|ip| (ip, Some(url.host.as_str()))).collect()
        }
    };
    let mut last = Fail(4, "no address".into());
    for (ip, name) in candidates {
        let connection = client.open(name, Address { ip, port: url.port }).map_err(|e| net(e, "open"))?;
        let deadline = client.now_ms() + CONNECT_MS;
        match client.connect(&connection, deadline) {
            Ok(()) => return Ok(connection),
            Err(e) => {
                last = net(e, &format!("connect {}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], url.port));
                let _ = client.close(&connection);
                if matches!(e, Error::Refused(..) | Error::Channel(_)) {
                    return Err(last);
                }
            }
        }
    }
    Err(last)
}

/// One response's stream and output, for the host-tested body loop.
struct Body<'a> {
    client: &'a mut Client<KernelPipe>,
    connection: &'a Connection,
    out: &'a mut Output,
}

impl http::Exchange for Body<'_> {
    type OutputError = std::io::Error;
    fn read(&mut self, chunk: &mut [u8]) -> Result<usize, Error> {
        self.client.read(self.connection, chunk)
    }
    fn now_ms(&self) -> u64 {
        self.client.now_ms()
    }
    fn pause(&mut self) {
        pause(5);
    }
    fn write(&mut self, body: &[u8]) -> std::io::Result<()> {
        self.out.write_all(body)
    }
    /// FILE only: standard output keeps its own buffering.
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.file.as_mut().map_or(Ok(()), |file| file.flush())
    }
}

/// One request and its response; body bytes go to `out` as they arrive.
fn exchange(client: &mut Client<KernelPipe>, url: &Url, out: &mut Output) -> Result<Response, Fail> {
    let connection = open(client, url)?;
    let request = url.request();
    let mut sent = 0;
    let deadline = client.now_ms() + IDLE_MS;
    while sent < request.len() {
        match client.write(&connection, &request.as_bytes()[sent..]) {
            Ok(n) => sent += n,
            Err(Error::Stream(stream::Error::Again)) if client.now_ms() < deadline => pause(5),
            Err(e) => return Err(net(e, "write")),
        }
    }
    let response = http::receive(&mut Body { client, connection: &connection, out }, IDLE_MS).map_err(|e| match e {
        Failure::Read(e) => net(e, "read"),
        Failure::Idle => Fail(4, "read: no data within the idle bound".into()),
        Failure::Malformed(e) => Fail(5, e),
        Failure::Output(e) => Fail(6, format!("output: {e}")),
    })?;
    let _ = client.close(&connection);
    Ok(response)
}

/// Standard output, or FILE created lazily.
struct Output {
    path: Option<String>,
    file: Option<BufWriter<std::fs::File>>,
}

impl Output {
    fn target(&mut self) -> std::io::Result<Option<&mut BufWriter<std::fs::File>>> {
        if let (None, Some(path)) = (&self.file, &self.path) {
            self.file = Some(BufWriter::with_capacity(http::FILE_BATCH_BYTES, std::fs::File::create(path)?));
        }
        Ok(self.file.as_mut())
    }
    fn finish(mut self) -> std::io::Result<()> {
        match self.target()? {
            Some(file) => {
                file.flush()?;
                file.get_ref().sync_all()
            }
            None => std::io::stdout().flush(),
        }
    }
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        match self.target()? {
            Some(file) => file.write(bytes),
            None => std::io::stdout().write(bytes),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.file {
            Some(file) => file.flush(),
            None => std::io::stdout().flush(),
        }
    }
}

fn run(args: &[String]) -> Result<i32, Fail> {
    absd_runtime::link_anchor();
    if absd_runtime::nic::handle() != 0 {
        return Err(Fail(3, "refusing to run with raw NIC authority".into()));
    }
    let (url, file) = match args {
        [url] => (url, None),
        [url, file] => (url, Some(file)),
        _ => return Err(Fail(2, "usage: net fetch URL [FILE]".into())),
    };
    let mut url = Url::parse(url).map_err(|e| Fail(2, e))?;
    let (requests, replies) = absd_runtime::netchan::channel(0)
        .ok_or_else(|| Fail(2, "no network request channel: start it as `net fetch ...`".into()))?;
    // Our scope starts at the issuer's HELLO (defence in depth: the shell has
    // already drained whatever an earlier command left in the channel).
    let mut client = Client::attach(KernelPipe { request_reader: replies, reply_writer: requests }, pause, 5_000)
        .map_err(|e| net(e, "attach"))?;
    // FILE is created at the first body byte (or at the end), so a fetch
    // refused or failed before any body leaves an existing file untouched.
    // A failure mid-body leaves a partial FILE; a non-2xx body is written
    // too (exit status 1).
    let mut out = Output { path: file.cloned(), file: None };
    let mut finished = None;
    for _ in 0..=MAX_REDIRECTS {
        let response = exchange(&mut client, &url, &mut out)?;
        if response.redirect() {
            let location = response.location.as_deref().unwrap_or("");
            let next = url.follow(location).map_err(|e| Fail(5, e))?;
            eprintln!("fetch: {} {} -> {}", response.status, url.text(), next.text());
            url = next;
            continue;
        }
        finished = Some((response.status, response.body));
        break;
    }
    let (status, bytes) = finished.ok_or_else(|| Fail(5, format!("more than {MAX_REDIRECTS} redirects")))?;
    out.finish().map_err(|e| Fail(6, format!("output: {e}")))?;
    // Every result line says what this client cannot establish.
    eprintln!("fetch: {} {status} bytes={bytes}{} unauthenticated", url.text(), file.map(|f| format!(" -> {f}")).unwrap_or_default());
    Ok(if (200..300).contains(&status) { 0 } else { 1 })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let status = match run(&args) {
        Ok(status) => status,
        Err(Fail(status, message)) => {
            eprintln!("fetch: {message}");
            status
        }
    };
    std::process::exit(status);
}
