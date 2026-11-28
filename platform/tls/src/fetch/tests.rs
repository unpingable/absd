use super::*;
use crate::{Outcome, Phase};
use absd_net::{
    appnet::{Broker, Context, Engine, Outcome as Admission, Policy, ScopeKey},
    datagram, stream,
};
use std::{
    collections::VecDeque,
    fs,
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

const IP: [u8; 4] = [198, 51, 100, 9];
static EPOCH: OnceLock<Instant> = OnceLock::new();
static BODY: AtomicBool = AtomicBool::new(false);
static MODE: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicBool = AtomicBool::new(false);

fn now() -> u64 {
    let elapsed = EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1;
    // Advance all test clocks once at the body phase without a wall wait.
    // The long success case also crosses the legacy certificate window.
    if !BODY.load(Ordering::Relaxed) {
        return elapsed;
    }
    match MODE.load(Ordering::Relaxed) {
        5 => elapsed + 21_000,
        6 | 7 => elapsed + 11_000,
        _ => elapsed,
    }
}
fn sample() -> Option<Sample> {
    let pit_ms = now();
    Some(Sample {
        boot: [42; 16],
        pit_ms,
        rtc_s: 100 + pit_ms / 1000,
    })
}
fn hooks() -> Hooks {
    Hooks {
        now_ms: now,
        pause_ms: |ms| std::thread::sleep(Duration::from_millis(ms)),
        cancelled: || MODE.load(Ordering::Relaxed) == 1 && BODY.load(Ordering::Relaxed),
        io_event: |_| {},
        phase_event: |phase| {
            if phase == Phase::Body {
                BODY.store(true, Ordering::Relaxed);
            }
        },
    }
}

struct Tcp {
    port: u16,
    mode: usize,
}

impl Engine for Tcp {
    type Endpoint = Option<TcpStream>;

    fn grant(&mut self, peer: Address, _: u64) -> Result<Self::Endpoint, stream::Error> {
        assert_eq!(
            peer,
            Address {
                ip: IP,
                port: self.port
            }
        );
        Ok(None)
    }

    fn request(
        &mut self,
        socket: &mut Self::Endpoint,
        inner: &[u8],
        reply: &mut [u8; datagram::MAX_MESSAGE],
    ) -> usize {
        reply[..12].copy_from_slice(&inner[..12]);
        reply[10..12].fill(0);
        let result: io::Result<usize> = (|| match inner[1] {
            stream::CONNECT => {
                let connected = TcpStream::connect_timeout(
                    &([127, 0, 0, 1], self.port).into(),
                    Duration::from_secs(1),
                )?;
                connected.set_nonblocking(true)?;
                *socket = Some(connected);
                reply[10..12].copy_from_slice(&1u16.to_be_bytes());
                reply[12] = 1;
                Ok(13)
            }
            stream::STATUS => {
                reply[10..12].copy_from_slice(&1u16.to_be_bytes());
                reply[12] = 1;
                Ok(13)
            }
            stream::WRITE => {
                let wrote = socket.as_mut().unwrap().write(&inner[12..])?;
                reply[10..12].copy_from_slice(&(wrote as u16).to_be_bytes());
                Ok(12)
            }
            stream::READ => {
                let count = u16::from_be_bytes([inner[10], inner[11]]) as usize;
                if self.mode == 3 && BODY.load(Ordering::Relaxed) {
                    reply[2] = stream::Error::LinkDown.code();
                    return Ok(12);
                }
                let got = socket
                    .as_mut()
                    .unwrap()
                    .read(&mut reply[12..12 + count.min(311)])?;
                if got == 0 {
                    reply[2] = stream::Error::Eof.code();
                }
                reply[10..12].copy_from_slice(&(got as u16).to_be_bytes());
                Ok(12 + got)
            }
            _ => panic!("out-of-contract stream operation"),
        })();
        result.unwrap_or_else(|e| {
            reply[2] = if e.kind() == io::ErrorKind::WouldBlock {
                stream::Error::Again
            } else {
                stream::Error::DeviceFailed
            }
            .code();
            12
        })
    }

    fn revoke(&mut self, socket: &mut Self::Endpoint) {
        if let Some(stream) = socket.take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

struct Loopback {
    broker: Broker<Option<TcpStream>>,
    scope: ScopeKey,
    engine: Tcp,
    input: Vec<u8>,
    output: VecDeque<u8>,
    observed_name: String,
}

impl Loopback {
    fn new(name: &str, port: u16, mode: usize) -> Self {
        let (lifetime, scope_ms) = if matches!(mode, 5 | 6) {
            (50_000, 55_000)
        } else {
            (5_000, 10_000)
        };
        let policy = Policy::parse(format!(
            "absd-net-access/1\nresolver 192.0.2.53\nallow {name} {port} in 198.51.100.0/24\nconnections 1\nopens 1\nlookups 1\nbytes 8388608\nlifetime-ms {lifetime}\nscope-ms {scope_ms}\n"
        ).as_bytes()).unwrap();
        let mut broker = Broker::default();
        let principal = broker.open_principal(Context::Remote);
        let scope = broker.begin(principal, policy, now()).unwrap();
        let hello = appnet::encode(
            appnet::Header {
                op: appnet::HELLO,
                status: 0,
                slot: 0,
                generation: 0,
            },
            &[],
        );
        let mut bridge = Self {
            broker,
            scope,
            engine: Tcp { port, mode },
            input: Vec::new(),
            output: VecDeque::new(),
            observed_name: name.into(),
        };
        bridge.respond(&hello);
        bridge
    }

    fn respond(&mut self, data: &[u8]) {
        self.output.extend((data.len() as u16).to_be_bytes());
        self.output.extend(data);
    }

    fn exchange(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut at = now();
        if self.engine.mode == 2 && BODY.load(Ordering::Relaxed) {
            at += 6000;
        }
        match self
            .broker
            .request(self.scope, bytes, at, true, &mut self.engine)
        {
            Admission::Reply(bytes) => bytes,
            Admission::Resolve { scope, name, .. } => {
                assert_eq!(name, self.observed_name);
                let ip = if self.engine.mode == 4 {
                    [127, 0, 0, 1]
                } else {
                    IP
                };
                self.broker
                    .resolved(scope, &name, Ok((&[ip], 1000)), at, None)
            }
        }
    }
}

impl Pipe for Loopback {
    fn now_ms(&self) -> u64 {
        now()
    }
    fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        let n = out.len().min(self.output.len()).min(101);
        for o in &mut out[..n] {
            *o = self.output.pop_front().unwrap();
        }
        Ok((n != 0).then_some(n))
    }
    fn write(&mut self, data: &[u8]) -> Result<Option<usize>, i64> {
        let n = data.len().min(103);
        self.input.extend(&data[..n]);
        if self.input.len() >= 2 {
            let frame = u16::from_be_bytes([self.input[0], self.input[1]]) as usize;
            if self.input.len() == frame + 2 {
                let all = std::mem::take(&mut self.input);
                let reply = self.exchange(&all[2..]);
                self.respond(&reply);
            }
        }
        Ok(Some(n))
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.broker.end(self.scope, &mut self.engine);
        assert_eq!(self.broker.total(), 0);
        DONE.store(true, Ordering::Relaxed);
    }
}

#[test]
fn fetch_budget_forwards_timed_reply_reads_and_rechecks_before_accepting() {
    static CANCELLED: AtomicBool = AtomicBool::new(false);

    struct ClockedPipe {
        now: u64,
        finish_at: u64,
        cancel_during_wait: bool,
        waits: Vec<u64>,
        legacy_calls: Vec<&'static str>,
    }

    impl Pipe for ClockedPipe {
        fn now_ms(&self) -> u64 {
            self.now
        }

        fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>, i64> {
            self.legacy_calls.push("read");
            Ok(None)
        }

        fn write(&mut self, input: &[u8]) -> Result<Option<usize>, i64> {
            self.legacy_calls.push("write");
            Ok(Some(input.len()))
        }

        fn read_reply(&mut self, out: &mut [u8], wait_ms: u64) -> Result<Option<usize>, i64> {
            self.waits.push(wait_ms);
            self.now = self.finish_at;
            CANCELLED.store(self.cancel_during_wait, Ordering::Relaxed);
            out[0] = 0x41;
            Ok(Some(1))
        }
    }

    let budget = || {
        CANCELLED.store(false, Ordering::Relaxed);
        Budget {
            pipe: ClockedPipe {
                now: 30,
                finish_at: 31,
                cancel_during_wait: false,
                waits: Vec::new(),
                legacy_calls: Vec::new(),
            },
            last: 30,
            deadline: 100,
            cancelled: || CANCELLED.load(Ordering::Relaxed),
        }
    };

    let mut out = [0];
    let mut guarded = budget();
    assert_eq!(guarded.read_reply(&mut out, 20), Ok(Some(1)));
    assert_eq!(out, [0x41]);
    guarded.pipe.finish_at = 32;
    assert_eq!(guarded.read_reply(&mut out, 5000), Ok(Some(1)));
    assert_eq!(guarded.pipe.waits, [20, 69]);
    assert_eq!(guarded.read(&mut out), Ok(None));
    assert_eq!(guarded.write(b"x"), Ok(Some(1)));
    assert_eq!(guarded.pipe.legacy_calls, ["read", "write"]);

    for (finish, cancel, frame, wait, error) in [
        (100, false, 5000, 70, -110),
        (50, false, 20, 20, -110),
        (29, false, 20, 20, -5),
        (31, true, 20, 20, -4),
    ] {
        let mut guarded = budget();
        guarded.pipe.finish_at = finish;
        guarded.pipe.cancel_during_wait = cancel;
        assert_eq!(guarded.read_reply(&mut out, frame), Err(error));
        assert_eq!(guarded.pipe.waits, [wait]);
    }

    let mut guarded = budget();
    assert_eq!(guarded.read_reply(&mut out, 0), Err(-110));
    CANCELLED.store(true, Ordering::Relaxed);
    assert_eq!(guarded.read_reply(&mut out, 20), Err(-4));
    CANCELLED.store(false, Ordering::Relaxed);
    guarded.pipe.now = 29;
    assert_eq!(guarded.read_reply(&mut out, 20), Err(-5));
    guarded.pipe.now = 100;
    assert_eq!(guarded.read_reply(&mut out, 20), Err(-110));
    assert!(guarded.pipe.waits.is_empty());
    assert!(guarded.pipe.legacy_calls.is_empty());
}

#[test]
fn provisioned_url_and_anchor_are_bounded() {
    let target = url("https://FETCH.example/a?b").unwrap();
    assert_eq!(
        (&target.host[..], target.port, &target.path[..]),
        ("fetch.example", 443, "/a?b")
    );
    for invalid in [
        "http://fetch.example",
        "https://127.0.0.1",
        "https://user@fetch.example/",
        "https://fetch.example/a#x",
    ] {
        assert!(url(invalid).is_err());
    }
    assert!(anchor("boot=short\n").is_err());
}

#[derive(Default)]
struct CountedOutput {
    bytes: Vec<u8>,
    writes: usize,
    refuse_flush: bool,
}

impl Write for CountedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        self.bytes.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.refuse_flush {
            return Err(io::Error::other("test sink failed to flush"));
        }
        Ok(())
    }
}

#[test]
#[ignore = "requires the independent Linux TLS peer and isolated roots"]
fn streaming_https_uses_the_real_broker_scope() {
    let name = std::env::var("ABSD_FETCH_NAME").unwrap();
    let port = std::env::var("ABSD_FETCH_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let mode = std::env::var("ABSD_FETCH_MODE").unwrap();
    let issuer_path = std::env::var_os("ABSD_FETCH_ROOT_DER").unwrap();
    let issuer = fs::read(issuer_path).unwrap();
    let cert = rustls::pki_types::CertificateDer::from(issuer.as_slice());
    let parsed = rustls::server::ParsedCertificate::try_from(&cert).unwrap();
    let pin = ring::digest::digest(
        &ring::digest::SHA256,
        parsed.subject_public_key_info().as_ref(),
    );
    let profile = Profile::parse(&format!(
        "issuer-spki={}\nserver={name}:{port}\n",
        hex(pin.as_ref())
    ))
    .unwrap();
    let target = url(&format!("https://{name}:{port}/archives/real.tar?rev=one")).unwrap();
    let mode_id = match mode.as_str() {
        "cancel" => 1,
        "expired-grant" => 2,
        "link" => 3,
        "rebind" => 4,
        "long" => 5,
        "long-default" => 6,
        "long-grant-expiry" => 7,
        _ => 0,
    };
    MODE.store(mode_id, Ordering::Relaxed);
    let start = now();
    let actual = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let utc_ms = if mode == "future" {
        actual + 14 * 86_400_000
    } else {
        actual + 60_000
    };
    let time = Arc::new(
        AppTime::new(
            Anchor {
                boot: [42; 16],
                pit_ms: start,
                rtc_s: sample().unwrap().rtc_s,
                utc_ms,
                uncertainty_ms: 10,
            },
            sample,
        )
        .unwrap(),
    );
    let mut output = CountedOutput {
        refuse_flush: mode == "flush-failure",
        ..Default::default()
    };
    let report = Fetch {
        target: &target,
        profile: &profile,
        issuer: &issuer,
        time,
    }
    .receive_with_timeout(
        Loopback::new(&name, port, mode_id),
        start,
        if matches!(mode_id, 5 | 7) {
            45_000
        } else {
            TIMEOUT_MS
        },
        hooks(),
        &mut output,
    );
    assert!(DONE.load(Ordering::Relaxed));
    if mode == "rebind" {
        assert!(matches!(report, Err(Error::Admission("resolve", _))));
        assert!(output.bytes.is_empty());
        return;
    }
    let report = report.unwrap();
    let outcome = match mode.as_str() {
        "good" | "long" => Outcome::Success,
        "wrong-name" | "wrong-root" | "future" => Outcome::Certificate,
        "redirect" | "oversize" => Outcome::Http,
        "abrupt" => Outcome::CloseIncomplete,
        "short" => Outcome::Truncated,
        "flush-failure" => Outcome::Output,
        "cancel" => Outcome::Cancelled,
        "expired-grant" | "long-default" | "long-grant-expiry" => Outcome::Timeout,
        "link" => Outcome::Native,
        _ => panic!("unknown mode {mode}"),
    };
    assert_eq!(report.outcome, outcome, "{report:?}");
    assert_eq!(report.preauth_http_emitted, 0);
    assert!(report.metrics.pipe_fenced);
    if matches!(mode.as_str(), "good" | "long") {
        assert!(report.document.is_none());
        assert!(report.authenticated && report.peer_closed && report.native_close_accepted);
        let output_path = std::env::var_os("ABSD_FETCH_OBSERVED").unwrap();
        // The largest plaintext slice is 1 KiB, so completed nonfinal
        // batches occupy at least 7 KiB of an 8 KiB buffer.
        let max_writes = output.bytes.len().div_ceil(7 * 1024);
        assert!(
            output.writes <= max_writes,
            "{} writes for {} body bytes",
            output.writes,
            output.bytes.len()
        );
        println!("file sink writes={} bytes={}", output.writes, output.bytes.len());
        fs::write(Path::new(&output_path), &output.bytes).unwrap();
    }
    if mode == "flush-failure" {
        assert!(report.authenticated && report.peer_closed && report.native_close_accepted);
        assert!(report.leaf_der.is_none());
    }
    if matches!(
        mode.as_str(),
        "redirect" | "oversize" | "wrong-name" | "wrong-root" | "future" | "short"
    ) {
        assert!(output.bytes.is_empty());
    }
}
