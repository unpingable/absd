//! The HTTP/1.1 parsing behind `net fetch` (#225), kept here so the host
//! can test it: URLs, redirect targets, an incremental response parser
//! with strict framing, and the loop that moves one response body from the
//! stream to its output. HTTP only: no TLS, so nothing fetched this way is
//! authenticated (#33); a software-fetch path needs HTTPS or artefact
//! verification on top.
use super::{Error, STREAM_READ_SINGLE_TRANSFER_BYTES};
use crate::stream;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_BODY: u64 = 64 << 20;
pub const MAX_PATH: usize = 2048;
/// FILE output is written in batches of at most this many bytes.
pub const FILE_BATCH_BYTES: usize = 8 * 1024;
/// The age of the oldest unflushed body byte at which an empty read flushes
/// the batch. It is checked only when a read finds nothing, so when the
/// byte shows also depends on read, scheduling and write latency.
pub const BODY_FLUSH_MS: u64 = 250;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub host: String,
    pub port: u16,
    pub path: String,
}

fn path_ok(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("//") && path.len() <= MAX_PATH && path.bytes().all(|b| b.is_ascii_graphic())
}

impl Url {
    pub fn parse(text: &str) -> Result<Self, String> {
        let usage = || format!("{text}: not an http:// URL with a host");
        if text.starts_with("https://") {
            return Err("https is not supported (no TLS in this client)".into());
        }
        let rest = text.strip_prefix("http://").ok_or_else(usage)?;
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) if rest.as_bytes()[at] == b'/' => (&rest[..at], rest[at..].to_string()),
            Some(at) => (&rest[..at], format!("/{}", &rest[at..])),
            None => (rest, "/".to_string()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.len() > 5 {
                    return Err(usage());
                }
                (host, port.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(usage)?)
            }
            None => (authority, 80),
        };
        let host = super::parse_ipv4(host)
            .map(|_| host.to_string())
            .or_else(|| super::normalize_name(host))
            .ok_or_else(usage)?;
        if !path_ok(&path) {
            return Err(usage());
        }
        Ok(Url { host, port, path })
    }

    /// A redirect target: an absolute `http://` URL or an absolute path on
    /// the same host, validated as strictly as a URL given on the command
    /// line (no spaces, control bytes or CR/LF can reach a request line).
    pub fn follow(&self, location: &str) -> Result<Self, String> {
        if location.starts_with('/') && !location.starts_with("//") {
            if !path_ok(location) {
                return Err("redirect Location is not a valid path".into());
            }
            return Ok(Url { path: location.into(), ..self.clone() });
        }
        Url::parse(location)
    }

    pub fn text(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.path)
    }

    pub fn request(&self) -> String {
        let host = if self.port == 80 { self.host.clone() } else { format!("{}:{}", self.host, self.port) };
        format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: absd-fetch/0\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
            self.path
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Head,
    Length(u64),
    Close,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

/// One response, fed in arbitrary pieces.
pub struct Response {
    state: State,
    buffer: Vec<u8>,
    pub status: u16,
    pub location: Option<String>,
    pub body: u64,
    trailer: u32,
}

impl Default for Response {
    fn default() -> Self {
        Self::new()
    }
}

fn digits(text: &str, radix: u32, max: usize) -> Option<u64> {
    (!text.is_empty() && text.len() <= max && text.chars().all(|c| c.is_digit(radix)))
        .then(|| u64::from_str_radix(text, radix).ok())
        .flatten()
}

impl Response {
    pub fn new() -> Self {
        Self { state: State::Head, buffer: Vec::new(), status: 0, location: None, body: 0, trailer: 0 }
    }

    /// The head has been read and nothing more will be (a redirect, or a
    /// status without a body), or the body is complete.
    pub fn done(&self) -> bool {
        self.state == State::Done
    }

    pub fn redirect(&self) -> bool {
        self.done() && self.location.is_some() && (300..400).contains(&self.status) && self.status != 304
    }

    fn line(&mut self, limit: usize) -> Result<Option<String>, String> {
        if let Some(end) = self.buffer.windows(2).position(|w| w == b"\r\n") {
            let raw: Vec<u8> = self.buffer.drain(..end + 2).take(end).collect();
            if raw.iter().any(|&b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err("control byte in a response line".into());
            }
            return String::from_utf8(raw).map(Some).map_err(|_| "response line is not UTF-8".into());
        }
        if self.buffer.len() > limit {
            return Err("response line too long".into());
        }
        Ok(None)
    }

    fn head(&mut self) -> Result<bool, String> {
        let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
            if self.buffer.len() > MAX_HEAD {
                return Err("response head exceeds 16 KiB".into());
            }
            return Ok(false);
        };
        if end + 4 > MAX_HEAD {
            return Err("response head exceeds 16 KiB".into());
        }
        let status_line = self.line(MAX_HEAD)?.unwrap_or_default();
        let mut words = status_line.splitn(3, ' ');
        let (version, code) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
            return Err(format!("not an HTTP/1.x status line: {status_line:?}"));
        }
        self.status = digits(code, 10, 3).filter(|c| (200..=599).contains(c)).ok_or("bad or informational status code")? as u16;
        let (mut length, mut chunked, mut encoded) = (None, false, false);
        let mut location = None;
        loop {
            let line = self.line(MAX_HEAD)?.unwrap_or_default();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').ok_or("malformed header")?;
            if name.is_empty() || name.bytes().any(|b| !b.is_ascii_graphic()) {
                return Err("malformed header name".into());
            }
            let value = value.trim_matches([' ', '\t']);
            match name.to_ascii_lowercase().as_str() {
                "content-length" => {
                    let n = digits(value, 10, 19).ok_or("bad Content-Length")?;
                    if length.is_some_and(|l| l != n) {
                        return Err("conflicting Content-Length".into());
                    }
                    length = Some(n);
                }
                "transfer-encoding" => {
                    if encoded {
                        return Err("repeated Transfer-Encoding".into());
                    }
                    encoded = true;
                    if value.eq_ignore_ascii_case("chunked") {
                        chunked = true;
                    } else if !value.eq_ignore_ascii_case("identity") {
                        return Err(format!("unsupported Transfer-Encoding {value:?}"));
                    }
                }
                "location" if location.replace(value.to_string()).is_some() => {
                    return Err("repeated Location".into());
                }
                _ => {}
            }
        }
        self.location = location;
        if encoded && length.is_some() {
            return Err("both Transfer-Encoding and Content-Length".into());
        }
        self.state = if self.redirect_status() || matches!(self.status, 204 | 304) {
            State::Done
        } else if chunked {
            State::ChunkSize
        } else if let Some(n) = length {
            if n > MAX_BODY {
                return Err("body exceeds 64 MiB".into());
            }
            if n == 0 { State::Done } else { State::Length(n) }
        } else {
            State::Close
        };
        Ok(true)
    }

    fn redirect_status(&self) -> bool {
        self.location.is_some() && (300..400).contains(&self.status) && self.status != 304
    }

    fn take(&mut self, n: u64, out: &mut Vec<u8>) -> Result<u64, String> {
        let n = (self.buffer.len() as u64).min(n);
        if self.body + n > MAX_BODY {
            return Err("body exceeds 64 MiB".into());
        }
        out.extend(self.buffer.drain(..n as usize));
        self.body += n;
        Ok(n)
    }

    /// Consumes `bytes`; body bytes are appended to `out`.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), String> {
        self.buffer.extend_from_slice(bytes);
        loop {
            match self.state {
                State::Head => {
                    if !self.head()? {
                        return Ok(());
                    }
                }
                State::Length(left) => {
                    let n = self.take(left, out)?;
                    if n == 0 {
                        return Ok(());
                    }
                    self.state = if n == left { State::Done } else { State::Length(left - n) };
                }
                State::Close => {
                    self.take(u64::MAX, out)?;
                    return Ok(());
                }
                State::ChunkSize => {
                    let Some(line) = self.line(1024)? else { return Ok(()) };
                    let size = line.split(';').next().unwrap_or("").trim_matches([' ', '\t']);
                    let size = digits(size, 16, 15).ok_or("bad chunk size")?;
                    self.state = if size == 0 { State::Trailers } else { State::ChunkData(size) };
                }
                State::ChunkData(left) => {
                    let n = self.take(left, out)?;
                    if n == 0 {
                        return Ok(());
                    }
                    self.state = if n == left { State::ChunkEnd } else { State::ChunkData(left - n) };
                }
                State::ChunkEnd => {
                    let Some(line) = self.line(2)? else { return Ok(()) };
                    if !line.is_empty() {
                        return Err("chunk not followed by CRLF".into());
                    }
                    self.state = State::ChunkSize;
                }
                State::Trailers => {
                    // Trailers share the head's bound.
                    self.trailer += 1;
                    if self.trailer > 64 {
                        return Err("too many trailer lines".into());
                    }
                    let Some(line) = self.line(MAX_HEAD)? else {
                        self.trailer -= 1;
                        return Ok(());
                    };
                    if line.is_empty() {
                        self.state = State::Done;
                    }
                }
                State::Done => {
                    if !self.buffer.is_empty() && !self.redirect_status() {
                        return Err("bytes after the end of the body".into());
                    }
                    self.buffer.clear();
                    return Ok(());
                }
            }
        }
    }

    /// The connection ended: only a close-delimited body may end this way.
    pub fn finish(&mut self) -> Result<(), String> {
        match self.state {
            State::Close | State::Done => {
                self.state = State::Done;
                Ok(())
            }
            State::Head => Err("connection closed before the response head".into()),
            _ => Err("connection closed inside the body".into()),
        }
    }
}

/// The stream and the output of one response, as [`receive`] drives them.
pub trait Exchange {
    type OutputError;
    /// `Err(Stream(Again))`: nothing yet; `Err(Stream(Eof))`: the peer is done.
    fn read(&mut self, chunk: &mut [u8]) -> Result<usize, Error>;
    fn now_ms(&self) -> u64;
    /// Waits a moment before the next read of a stream with nothing ready.
    fn pause(&mut self);
    /// Takes body bytes in order; the output may batch them.
    fn write(&mut self, body: &[u8]) -> Result<(), Self::OutputError>;
    /// Moves every batched byte to the output.
    fn flush(&mut self) -> Result<(), Self::OutputError>;
}

/// Why [`receive`] stopped before the end of the response.
#[derive(Debug)]
pub enum Failure<E> {
    Read(Error),
    /// Nothing arrived for `idle_ms`.
    Idle,
    Malformed(String),
    Output(E),
}

/// Reads one response to its end; body bytes go to the output as they arrive.
///
/// While the stream keeps reads supplied the output batches freely. An
/// empty read flushes the output if the oldest unflushed byte is then
/// [`BODY_FLUSH_MS`] old, so a slow body becomes visible while it arrives;
/// how soon also depends on read, scheduling and write latency. A failed
/// flush is [`Failure::Output`]. There is at most one such flush per
/// [`BODY_FLUSH_MS`]: a reader that merely outruns a busy stream, and sees
/// a pause after most reads, keeps its batches.
///
/// A client stopped with no chance to tidy up loses what the output still
/// batches: during a pause, the open batch until that flush has happened;
/// while the output is writing a full batch, also the bytes of the read in
/// flight.
pub fn receive<X: Exchange>(exchange: &mut X, idle_ms: u64) -> Result<Response, Failure<X::OutputError>> {
    let mut response = Response::new();
    let mut chunk = [0u8; STREAM_READ_SINGLE_TRANSFER_BYTES];
    let mut body = Vec::new();
    let mut idle = exchange.now_ms() + idle_ms;
    let mut unflushed_since = None;
    while !response.done() {
        match exchange.read(&mut chunk) {
            Ok(n) => {
                let now = exchange.now_ms();
                idle = now + idle_ms;
                response.feed(&chunk[..n], &mut body).map_err(Failure::Malformed)?;
                if !body.is_empty() {
                    exchange.write(&body).map_err(Failure::Output)?;
                    unflushed_since.get_or_insert(now);
                    body.clear();
                }
            }
            Err(Error::Stream(stream::Error::Again)) => {
                let now = exchange.now_ms();
                if now >= idle {
                    return Err(Failure::Idle);
                }
                if unflushed_since.is_some_and(|since| now >= since + BODY_FLUSH_MS) {
                    exchange.flush().map_err(Failure::Output)?;
                    unflushed_since = None;
                }
                exchange.pause();
            }
            Err(Error::Stream(stream::Error::Eof)) => response.finish().map_err(Failure::Malformed)?,
            Err(e) => return Err(Failure::Read(e)),
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn whole(response: &[u8], piece: usize) -> Result<(Response, Vec<u8>), String> {
        let mut r = Response::new();
        let mut out = Vec::new();
        for chunk in response.chunks(piece.max(1)) {
            r.feed(chunk, &mut out)?;
        }
        Ok((r, out))
    }

    #[test]
    fn urls_and_redirect_targets_are_strict() {
        let u = Url::parse("http://Fixture.Example:8080/a/b?c=d").unwrap();
        assert_eq!(u, Url { host: "fixture.example".into(), port: 8080, path: "/a/b?c=d".into() });
        assert_eq!(Url::parse("http://h.example").unwrap().path, "/");
        assert_eq!(Url::parse("http://10.0.2.2/").unwrap().host, "10.0.2.2");
        for bad in ["https://h.example/", "ftp://h/", "http://", "http://h.example:0/", "http://h.example:+80/",
            "http://h.example:99999/", "http://1.2.3.04/", "http://h.example/a b", "http://-h.example/"] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(u.follow("/next").unwrap().text(), "http://fixture.example:8080/next");
        assert_eq!(u.follow("http://other.example/x").unwrap().host, "other.example");
        // CR/LF, spaces and control bytes never reach a request line.
        for bad in ["/a HTTP/1.1\nX: 1", "/a\r\nX: 1", "/a b", "//evil.example/", "/\u{7f}", "relative"] {
            assert!(u.follow(bad).is_err(), "{bad:?}");
        }
        assert!(u.follow(&format!("/{}", "a".repeat(MAX_PATH))).is_err());
        assert!(u.request().starts_with("GET /a/b?c=d HTTP/1.1\r\nHost: fixture.example:8080\r\n"));
    }

    #[test]
    fn length_chunked_and_close_bodies_in_any_pieces() {
        for piece in [1, 3, 7, 1000] {
            let (r, out) = whole(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", piece).unwrap();
            assert!(r.done() && out == b"hello" && r.status == 200);
            let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n1\r\n!\r\n0\r\nX-T: 1\r\n\r\n";
            let (r, out) = whole(chunked, piece).unwrap();
            assert!(r.done() && out == b"hello!");
            let (mut r, out) = whole(b"HTTP/1.0 200 OK\r\n\r\nuntil close", piece).unwrap();
            assert!(!r.done());
            r.finish().unwrap();
            assert!(r.done() && out == b"until close");
        }
    }

    #[test]
    fn redirects_and_bodiless_statuses() {
        let (r, out) = whole(b"HTTP/1.1 302 Found\r\nLocation: /doc.bin\r\nContent-Length: 3\r\n\r\nabc", 4).unwrap();
        assert!(r.redirect() && out.is_empty());
        assert_eq!(r.location.as_deref(), Some("/doc.bin"));
        let (r, _) = whole(b"HTTP/1.1 204 No Content\r\n\r\n", 2).unwrap();
        assert!(r.done() && !r.redirect());
        // A 3xx without Location is an ordinary response.
        let (r, out) = whole(b"HTTP/1.1 300 Choices\r\nContent-Length: 1\r\n\r\nx", 2).unwrap();
        assert!(!r.redirect() && out == b"x");
    }

    #[test]
    fn framing_errors_fail_closed() {
        for bad in [
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nBad\nHeader: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nxy",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n",
        ] {
            assert!(whole(bad, 5).is_err(), "{:?}", core::str::from_utf8(bad));
        }
        let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
        head.extend(vec![b'x'; MAX_HEAD + 1]);
        assert!(whole(&head, 4096).is_err());
        let mut trailers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        for _ in 0..65 {
            trailers.extend_from_slice(b"X: 1\r\n");
        }
        assert!(whole(&trailers, 7).is_err());
        let (mut r, _) = whole(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 2).unwrap();
        assert!(r.finish().is_err());
    }

    use std::collections::VecDeque;
    use std::fs::{self, File};
    use std::io::{BufWriter, Write};
    use std::path::PathBuf;

    /// The file, counting the writes that reach it.
    struct Counted {
        file: File,
        writes: Vec<usize>,
    }

    impl Write for Counted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes.push(bytes.len());
            self.file.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A scripted stream on a virtual clock, with fetch's FILE output: a
    /// real file behind a `FILE_BATCH_BYTES` batch, created at the first
    /// body byte.
    struct Fetch {
        /// Stream bytes and the millisecond each piece becomes readable.
        arrivals: VecDeque<(u64, Vec<u8>)>,
        now: u64,
        read_ms: u64,
        /// The client is stopped here, with no chance to tidy up.
        stop_at: u64,
        path: PathBuf,
        out: Option<BufWriter<Counted>>,
        agains: usize,
        /// The file's size at every pause.
        sizes: Vec<(u64, u64)>,
        at_stop: Option<Vec<u8>>,
    }

    impl Fetch {
        fn new(name: &str, head: &str, body: Vec<(u64, Vec<u8>)>) -> Self {
            let path = std::env::temp_dir().join(format!("absd-fetch-body-{}-{name}", std::process::id()));
            let _ = fs::remove_file(&path);
            let mut arrivals = VecDeque::from(body);
            arrivals.push_front((0, head.as_bytes().to_vec()));
            Self { arrivals, now: 0, read_ms: 0, stop_at: u64::MAX, path, out: None, agains: 0, sizes: Vec::new(), at_stop: None }
        }
        fn on_disk(&self) -> Vec<u8> {
            fs::read(&self.path).unwrap_or_default()
        }
        /// What fetch does after a complete response; the writes that reached the file.
        fn finish(mut self) -> (Vec<u8>, Vec<usize>) {
            let mut out = self.out.take().unwrap();
            out.flush().unwrap();
            let bytes = self.on_disk();
            fs::remove_file(&self.path).unwrap();
            (bytes, out.into_inner().ok().unwrap().writes)
        }
        /// A stopped process runs no destructor: its batch is simply gone.
        fn stopped(mut self) -> Vec<u8> {
            core::mem::forget(self.out.take());
            fs::remove_file(&self.path).unwrap();
            self.at_stop.take().unwrap()
        }
    }

    impl Exchange for Fetch {
        type OutputError = std::io::Error;
        fn read(&mut self, chunk: &mut [u8]) -> Result<usize, Error> {
            if self.now >= self.stop_at {
                self.at_stop = Some(self.on_disk());
                return Err(Error::Channel(-32));
            }
            self.now += self.read_ms;
            let Some((at, bytes)) = self.arrivals.front_mut() else { return Err(Error::Stream(stream::Error::Eof)) };
            if *at > self.now {
                self.agains += 1;
                return Err(Error::Stream(stream::Error::Again));
            }
            let n = bytes.len().min(chunk.len());
            chunk[..n].copy_from_slice(&bytes[..n]);
            bytes.drain(..n);
            if bytes.is_empty() {
                self.arrivals.pop_front();
            }
            Ok(n)
        }
        fn now_ms(&self) -> u64 {
            self.now
        }
        fn pause(&mut self) {
            self.now += 1;
            self.sizes.push((self.now, fs::metadata(&self.path).map_or(0, |m| m.len())));
        }
        fn write(&mut self, body: &[u8]) -> std::io::Result<()> {
            if self.out.is_none() {
                let file = Counted { file: File::create(&self.path)?, writes: Vec::new() };
                self.out = Some(BufWriter::with_capacity(FILE_BATCH_BYTES, file));
            }
            self.out.as_mut().unwrap().write_all(body)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.out.as_mut().map_or(Ok(()), |out| out.flush())
        }
    }

    const IDLE_MS: u64 = 20_000;

    fn head(length: usize) -> String {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
    }

    #[test]
    fn a_slow_body_reaches_the_file_within_the_flush_bound() {
        // The wire test's drip (10 bytes a second), and a trickle that never
        // goes quiet for as long as the bound.
        for (name, piece, every_ms, pieces) in [("drip", 10, 1000, 8), ("trickle", 1, 100, 80)] {
            let body: Vec<(u64, Vec<u8>)> = (0..pieces).map(|i| (i * every_ms, vec![b'x'; piece])).collect();
            let mut fetch = Fetch::new(name, &head(piece * pieces as usize), body);
            let response = receive(&mut fetch, IDLE_MS).unwrap();
            assert_eq!(response.body, (piece * pieces as usize) as u64);
            let arrived = |by: u64| (by / every_ms + 1).min(pieces) * piece as u64;
            for &(now, size) in &fetch.sizes {
                // One more pause covers the read that follows the flush.
                let Some(by) = now.checked_sub(BODY_FLUSH_MS + 2) else { continue };
                assert!(size >= arrived(by), "{name}: {size} bytes in the file at {now} ms, {} arrived by {by} ms", arrived(by));
            }
            // What appnet-wire measures: growth across five seconds mid-body.
            let size_at = |ms: u64| fetch.sizes.iter().find(|&&(now, _)| now >= ms).unwrap().1;
            assert!(size_at(7000) - size_at(2000) >= 30, "{name}: {} -> {}", size_at(2000), size_at(7000));
            let (bytes, _) = fetch.finish();
            assert_eq!(bytes, vec![b'x'; piece * pieces as usize]);
        }
    }

    #[test]
    fn a_busy_stream_is_written_in_full_batches() {
        const BODY: usize = 200 * 1024;
        // A batch is written when the next read's bytes would overflow it.
        let full = BODY.div_ceil(FILE_BATCH_BYTES - STREAM_READ_SINGLE_TRANSFER_BYTES + 1);

        // Every read finds data: the reader is the limit.
        let mut fetch = Fetch::new("ready", &head(BODY), vec![(0, vec![0x69; BODY])]);
        receive(&mut fetch, IDLE_MS).unwrap();
        assert_eq!(fetch.agains, 0);
        let (bytes, writes) = fetch.finish();
        assert_eq!(bytes, vec![0x69; BODY]);
        assert!(writes.len() <= full, "{} writes", writes.len());
        assert!(writes.iter().all(|&n| n <= FILE_BATCH_BYTES));

        // The reader outruns the stream: a pause alone must not cost a
        // write. (#263 with the issuer's reply fix measured 763-byte reads
        // and an empty read after every third; here after nearly every one.)
        let pieces: Vec<(u64, Vec<u8>)> = (0..BODY.div_ceil(763)).map(|i| (i as u64 * 10, vec![0x69; 763.min(BODY - i * 763)])).collect();
        let mut fetch = Fetch::new("outrun", &head(BODY), pieces);
        fetch.read_ms = 5;
        receive(&mut fetch, IDLE_MS).unwrap();
        let (elapsed, agains) = (fetch.now, fetch.agains);
        assert!(agains > 150, "{agains} empty reads");
        let (bytes, writes) = fetch.finish();
        assert_eq!(bytes, vec![0x69; BODY]);
        let timed = (elapsed / BODY_FLUSH_MS) as usize;
        assert!(writes.len() <= full + timed + 1, "{} writes, {agains} empty reads in {elapsed} ms", writes.len());
        assert!(writes.len() < agains / 4);
    }

    #[test]
    fn a_stopped_fetch_leaves_what_it_received_in_the_file() {
        // The stream stalls after 5000 body bytes; the client is stopped
        // later with no chance to flush.
        let mut fetch = Fetch::new("stalled", &head(100_000), vec![(0, vec![b'r'; 5000]), (IDLE_MS, vec![b'r'; 95_000])]);
        fetch.stop_at = BODY_FLUSH_MS + 50;
        assert!(matches!(receive(&mut fetch, IDLE_MS), Err(Failure::Read(Error::Channel(-32)))));
        assert_eq!(fetch.stopped(), vec![b'r'; 5000]);

        // Stopped while the stream is still delivering: all but the open batch.
        let mut fetch = Fetch::new("flowing", &head(100_000), vec![(0, vec![b'r'; 100_000])]);
        fetch.read_ms = 7;
        fetch.stop_at = 300;
        assert!(receive(&mut fetch, IDLE_MS).is_err());
        let received = 100_000 - fetch.arrivals[0].1.len();
        let kept = fetch.stopped().len();
        assert!(kept <= received && received - kept < FILE_BATCH_BYTES + head(100_000).len(), "{kept} of {received}");
    }
}
