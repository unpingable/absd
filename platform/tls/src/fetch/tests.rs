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
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

const IP: [u8; 4] = [198, 51, 100, 9];
static EPOCH: OnceLock<Instant> = OnceLock::new();
static BODY: AtomicBool = AtomicBool::new(false);
static MODE: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicBool = AtomicBool::new(false);
static RTC_BASE: AtomicU64 = AtomicU64::new(100);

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
        rtc_s: RTC_BASE.load(Ordering::Relaxed) + pit_ms / 1000,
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

    fn now_ms(&self) -> u64 {
        now()
    }
}

struct Loopback {
    broker: Broker<Option<TcpStream>>,
    scope: ScopeKey,
    engine: Tcp,
    input: Vec<u8>,
    output: VecDeque<u8>,
    observed_name: String,
    /// What this issuer states for TRUST; `None` is an issuer that does
    /// not know the operation (the broker refuses it as malformed).
    stated: Option<appnet::Trust>,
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
            stated: None,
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
        if let (Some((header, payload)), Some(stated)) = (appnet::decode(bytes), self.stated) {
            if header.op == appnet::TRUST {
                return appnet::trust_reply(payload, Some(stated));
            }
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
fn provisioned_url_is_bounded() {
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
}

const RTC_S: u64 = 1_800_000_000;
const DAY_NS: u64 = 86_400_000_000_000;
fn rtc_2027() -> Option<Sample> {
    Some(Sample {
        boot: [7; 16],
        pit_ms: 5000,
        rtc_s: RTC_S,
    })
}
fn rtc_before_floor() -> Option<Sample> {
    Some(Sample {
        boot: [7; 16],
        pit_ms: 5000,
        rtc_s: MIN_RTC_UNIX_SECONDS - 1,
    })
}
fn civil(source: u32, unix_ns: u64) -> Civil {
    Civil {
        source,
        unix_ns: Some(unix_ns),
    }
}
/// The whole seconds the reading admits: within the clock uncertainty of `unix_s`.
fn reads(time: AppTime, unix_s: u64) -> bool {
    let (lower, upper) = time.bounds().unwrap();
    lower <= unix_s * 1000 && unix_s * 1000 <= upper && upper - lower <= 3000
}

#[test]
fn validity_time_is_the_system_clock_and_never_an_sntp_estimate() {
    let ns = RTC_S * 1_000_000_000;
    // The civil clock is used as read when the RTC or the operator set it,
    // including an operator assertion that disagrees with the RTC.
    assert!(reads(
        system_time(civil(CLOCK_RTC, ns + 123_000_000), rtc_2027).unwrap(),
        RTC_S
    ));
    for sample in [rtc_2027, rtc_before_floor] {
        let asserted = system_time(civil(CLOCK_MANUAL, ns + 14 * DAY_NS), sample).unwrap();
        assert!(reads(asserted, RTC_S + 14 * 86_400));
        let early = system_time(civil(CLOCK_MANUAL, 1_600_000_000_000_000_000), sample).unwrap();
        assert!(reads(early, 1_600_000_000));
    }
    // An unauthenticated network estimate never becomes TLS time: the RTC stands in.
    for estimate in [ns + 14 * DAY_NS, ns - 14 * DAY_NS] {
        let time = system_time(civil(CLOCK_SNTP_UNAUTHENTICATED, estimate), rtc_2027).unwrap();
        assert!(reads(time, RTC_S));
    }
    let stale = Civil {
        source: CLOCK_SNTP_UNAUTHENTICATED,
        unix_ns: None,
    };
    assert!(reads(system_time(stale, rtc_2027).unwrap(), RTC_S));
}

#[test]
fn an_unset_or_unusable_system_clock_refuses_and_names_clock_set() {
    let ns = RTC_S * 1_000_000_000;
    let unset = |source| Civil {
        source,
        unix_ns: None,
    };
    for (reading, sample) in [
        (unset(0), rtc_2027 as fn() -> Option<Sample>),
        (unset(CLOCK_RTC), rtc_2027),
        (unset(CLOCK_MANUAL), rtc_2027),
        (civil(0, ns), rtc_2027),
        (civil(4, ns), rtc_2027),
        (civil(CLOCK_SNTP_UNAUTHENTICATED, ns), rtc_before_floor),
    ] {
        let refusal = system_time(reading, sample).unwrap_err();
        assert!(refusal.contains("clock set"), "{reading:?}: {refusal}");
    }
    assert_eq!(
        system_time(civil(CLOCK_RTC, ns), || None).unwrap_err(),
        "hardware clock unavailable"
    );
    assert_eq!(MIN_RTC_UNIX_SECONDS, 1_767_225_600);
    assert_eq!(
        (CLOCK_RTC, CLOCK_MANUAL, CLOCK_SNTP_UNAUTHENTICATED),
        (1, 2, 3)
    );
}

#[test]
fn trust_comes_from_what_etc_holds_and_a_half_provisioned_profile_selects_nothing() {
    assert_eq!(mode(false, false), Ok(Mode::RootStore));
    assert_eq!(mode(true, true), Ok(Mode::Pinned));
    // The profile without its issuer stays pinned: the client then fails on
    // the missing issuer and never falls back to the root store.
    assert_eq!(mode(true, false), Ok(Mode::Pinned));
    assert!(mode(false, true).is_err());
}

#[test]
fn the_issuer_states_the_trust_mode_and_a_different_local_view_refuses() {
    use appnet::Trust as Stated;
    let roots = Trust::Roots(Arc::new(RootCertStore::empty()));
    let profile = Profile::parse(&format!("issuer-spki={}\nserver=a.example:443\n", "11".repeat(32))).unwrap();
    let pinned = Trust::Pinned {
        profile: &profile,
        profile_file: b"the profile file",
        issuer: b"the issuer file",
    };
    assert_eq!(roots.claim(), Stated::RootStore);
    let Stated::Pinned { profile: p, issuer: i } = pinned.claim() else {
        panic!("a pinned claim")
    };
    let sha = |bytes: &[u8]| ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().to_vec();
    assert_eq!((p.to_vec(), i.to_vec()), (sha(b"the profile file"), sha(b"the issuer file")));
    assert_eq!(roots.agrees(Stated::RootStore), Ok(()));
    assert_eq!(pinned.agrees(pinned.claim()), Ok(()));
    // The machine pins an issuer and this command sees no profile. That is
    // every hidden view at once: no filesystem, mounts that omit /etc, and
    // a mount strictly below /etc, under which /etc is a listable, empty
    // directory and each file in it reads as not found. The command cannot
    // tell these from a machine with no profile; the issuer can.
    assert_eq!(roots.agrees(pinned.claim()), Err(TRUST_HIDDEN));
    // The reverse, and a profile or issuer that is not the machine's.
    assert_eq!(pinned.agrees(Stated::RootStore), Err(TRUST_UNKNOWN_PROFILE));
    assert_eq!(pinned.agrees(Stated::Pinned { profile: p, issuer: [0; 32] }), Err(TRUST_OTHER_PROFILE));
    assert_eq!(pinned.agrees(Stated::Pinned { profile: [0; 32], issuer: i }), Err(TRUST_OTHER_PROFILE));
    assert_eq!(pinned.agrees(Stated::Pinned { profile: i, issuer: p }), Err(TRUST_OTHER_PROFILE));
}

/// An issuer that answers TRUST with `reply` and nothing else.
struct Stating(VecDeque<u8>);
impl Stating {
    fn client(reply: Vec<u8>) -> Client<Self> {
        let mut bytes: VecDeque<u8> = (reply.len() as u16).to_be_bytes().into_iter().collect();
        bytes.extend(reply);
        Client::new(Self(bytes), |_| {})
    }
}
impl Pipe for Stating {
    fn now_ms(&self) -> u64 {
        1
    }
    fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        let n = out.len().min(self.0.len());
        for o in &mut out[..n] {
            *o = self.0.pop_front().unwrap();
        }
        Ok((n != 0).then_some(n))
    }
    fn write(&mut self, data: &[u8]) -> Result<Option<usize>, i64> {
        Ok(Some(data.len()))
    }
}

#[test]
fn no_statement_from_the_issuer_is_never_taken_as_the_root_store() {
    let roots = Trust::Roots(Arc::new(RootCertStore::empty()));
    let said = |reply: Vec<u8>| confirm(&mut Stating::client(reply), &roots).map_err(|e| e.to_string());
    let refused = |refusal: appnet::Refusal| {
        appnet::encode(
            appnet::Header {
                op: appnet::TRUST,
                status: refusal as u8,
                slot: 0,
                generation: 0,
            },
            &[],
        )
    };
    let one = [appnet::TRUST_STATEMENT];
    assert_eq!(said(appnet::trust_reply(&one, Some(appnet::Trust::RootStore))), Ok(()));
    assert_eq!(
        said(appnet::trust_reply(&one, Some(appnet::Trust::Pinned { profile: [1; 32], issuer: [2; 32] }))),
        Err(TRUST_HIDDEN.to_string())
    );
    // An issuer older than the question refuses it as malformed; one that
    // cannot establish what is provisioned says unavailable.
    assert_eq!(said(refused(appnet::Refusal::Malformed)), Err(TRUST_NOT_STATED.to_string()));
    assert_eq!(said(appnet::trust_reply(&one, None)), Err(TRUST_NOT_STATED.to_string()));
    // Any other refusal, and a reply that is not a statement, stop as well.
    assert!(said(refused(appnet::Refusal::Quota)).unwrap_err().starts_with("trust: "));
    let empty = appnet::encode(
        appnet::Header {
            op: appnet::TRUST,
            status: 0,
            slot: 0,
            generation: 0,
        },
        &[],
    );
    assert!(said(empty).unwrap_err().starts_with("trust: "));
    // A statement followed by anything is not a statement.
    let trailing = |body: &[u8]| {
        appnet::encode(
            appnet::Header {
                op: appnet::TRUST,
                status: 0,
                slot: 0,
                generation: 0,
            },
            body,
        )
    };
    let mut long = appnet::Trust::RootStore.encode();
    long.push(0);
    assert!(said(trailing(&long)).unwrap_err().starts_with("trust: "));
}

/// The whole fetch path, not only the comparison: an issuer that states a
/// pinned machine stops a root-store fetch before its lookup.
#[test]
fn a_fetch_asks_the_issuer_before_its_first_lookup() {
    use rustls::pki_types::{Der, TrustAnchor};
    let time = Arc::new(system_time(civil(CLOCK_RTC, 1_800_000_000_000_000_000), rtc_2027).unwrap());
    let target = url("https://public.example:4443/file").unwrap();
    // A store that is not empty; no certificate is ever checked against it.
    let roots = Arc::new(RootCertStore {
        roots: vec![TrustAnchor {
            subject: Der::from_slice(b"subject"),
            subject_public_key_info: Der::from_slice(b"key"),
            name_constraints: None,
        }],
    });
    let mut issuer = Loopback::new("public.example", 4443, 0);
    issuer.stated = Some(appnet::Trust::Pinned {
        profile: [1; 32],
        issuer: [2; 32],
    });
    let mut output = CountedOutput::default();
    let result = Fetch {
        target: &target,
        trust: Trust::Roots(roots),
        time,
    }
    .receive_with_timeout(issuer, now(), TIMEOUT_MS, hooks(), &mut output);
    assert!(
        matches!(result, Err(Error::Profile(reason)) if reason == TRUST_HIDDEN),
        "the fetch went on without the issuer's agreement"
    );
    assert!(output.bytes.is_empty() && output.writes == 0);
}

#[test]
fn an_empty_root_store_refuses_before_any_request() {
    let time = system_time(civil(CLOCK_RTC, 1_800_000_000_000_000_000), rtc_2027).unwrap();
    let target = url("https://public.example/file").unwrap();
    let trust = Trust::Roots(Arc::new(RootCertStore::empty()));
    assert_eq!(trust.check(&target, &time), Err("empty root store"));
    assert!(
        trust
            .verify(b"leaf", &[], "public.example", (1_800_000_000_000, 1_800_000_001_000))
            .is_err()
    );
}

fn der(directory: &Path, name: &str) -> Vec<u8> {
    fs::read(directory.join(name)).unwrap()
}

/// Chain validation against a root store, on the PKI that
/// scripts/test-https-fetch-peer.py generates: root, an intermediate issued
/// twice over adjoining validity periods, a leaf, and the refusal cases.
#[test]
#[ignore = "requires the generated chain PKI"]
fn a_root_store_accepts_one_whole_chain_valid_over_the_whole_interval() {
    use crate::app_policy::verify_chain;
    use rustls::{
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    let directory = std::path::PathBuf::from(std::env::var_os("ABSD_FETCH_CHAIN_PKI").unwrap());
    let seconds = |name: &str| std::env::var(name).unwrap().parse::<u64>().unwrap();
    let (now, handover, leaf_end) = (
        seconds("ABSD_FETCH_CHAIN_NOW") * 1000,
        seconds("ABSD_FETCH_CHAIN_HANDOVER") * 1000,
        seconds("ABSD_FETCH_CHAIN_LEAF_END") * 1000,
    );
    let store = |name: &str| {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der(&directory, name))).unwrap();
        roots
    };
    let (roots, other) = (store("root.der"), store("other.der"));
    let leaf = der(&directory, "leaf.der");
    let first = CertificateDer::from(der(&directory, "int-first.der"));
    let second = CertificateDer::from(der(&directory, "int-second.der"));
    let name = "fetch.example";
    let soon = (now, now + 75_000);
    let check = |roots: &RootCertStore, leaf: &[u8], chain: &[CertificateDer<'_>], name, bounds| {
        verify_chain(roots, leaf, chain, name, bounds)
    };

    // The ordinary case, in either presentation order and with an unused extra.
    assert_eq!(check(&roots, &leaf, &[first.clone()], name, soon), Ok(()));
    assert_eq!(
        check(&roots, &leaf, &[second.clone(), first.clone()], name, soon),
        Ok(())
    );
    // Nothing is taken on the peer's word: no intermediate, another root, an
    // empty store, another name, the intermediate offered as the leaf.
    assert_eq!(
        check(&roots, &leaf, &[], name, soon),
        Err("no chain to a trusted root")
    );
    assert_eq!(
        check(&other, &leaf, &[first.clone()], name, soon),
        Err("no chain to a trusted root")
    );
    assert_eq!(
        check(&RootCertStore::empty(), &leaf, &[first.clone()], name, soon),
        Err("empty root store")
    );
    assert_eq!(
        check(&roots, &leaf, &[first.clone()], "other.example", soon),
        Err("certificate is not valid for this name")
    );
    assert_eq!(
        check(&roots, &leaf, &[first.clone()], "sub.fetch.example", soon),
        Err("certificate is not valid for this name")
    );
    assert!(check(&roots, first.as_ref(), &[], name, soon).is_err());
    // A leaf issued by a certificate that is not a CA, and a self-signed leaf.
    let not_ca = [CertificateDer::from(der(&directory, "mid.der"))];
    assert!(check(&roots, &der(&directory, "leaf-mid.der"), &not_ca, name, soon).is_err());
    assert!(check(&roots, &der(&directory, "self.der"), &[], name, soon).is_err());
    // A corrupted signature or body.
    let mut bent = leaf.clone();
    let last = bent.len() - 1;
    bent[last] ^= 1;
    assert!(check(&roots, &bent, &[first.clone()], name, soon).is_err());
    let mut bent = first.as_ref().to_vec();
    let middle = bent.len() / 2;
    bent[middle] ^= 1;
    assert!(check(&roots, &leaf, &[CertificateDer::from(bent)], name, soon).is_err());
    // Bounds on what is examined at all.
    assert!(check(&roots, &leaf, &vec![first.clone(); 9], name, soon).is_err());
    assert!(check(&roots, &vec![0x30; 16 * 1024 + 1], &[first.clone()], name, soon).is_err());
    assert!(check(&roots, &leaf, &[first.clone()], name, (0, 1000)).is_err());
    assert!(check(&roots, &leaf, &[first.clone()], name, (now + 1, now)).is_err());
    assert!(check(&roots, &leaf, &[first.clone()], name, (now, now + 15 * 60 * 1000 + 1)).is_err());

    // Time. Before anything was issued; and the leaf's own end, which must
    // lie after the whole interval, the rounded upper second included.
    let early = now - 10 * 86_400_000;
    assert_eq!(
        check(&roots, &leaf, &[first.clone(), second.clone()], name, (early, early + 1000)),
        Err("certificate chain not yet valid")
    );
    let both = [first.clone(), second.clone()];
    assert_eq!(
        check(&roots, &leaf, &both, name, (leaf_end - 2000, leaf_end - 1000)),
        Ok(())
    );
    assert!(check(&roots, &leaf, &both, name, (leaf_end - 1000, leaf_end + 1)).is_err());
    assert_eq!(
        check(&roots, &leaf, &both, name, (leaf_end + 1000, leaf_end + 2000)),
        Err("certificate chain expired")
    );
    // The intermediate's end counts as the leaf's does: the first one alone
    // does not cover an interval that crosses its end.
    let across = (handover - 5000, handover + 5000);
    assert!(check(&roots, &leaf, &[first.clone()], name, across).is_err());
    assert!(check(&roots, &leaf, &[second.clone()], name, across).is_err());
    // One path, not one per end. With both issues presented, the standard
    // verifier finds a valid chain at each end of that interval (through the
    // first, then through the second), yet no single chain is valid over it.
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(store("root.der")),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    for end in [across.0, across.1] {
        verifier
            .verify_server_cert(
                &CertificateDer::from(leaf.as_slice()),
                &both,
                &ServerName::try_from(name).unwrap(),
                &[],
                UnixTime::since_unix_epoch(Duration::from_millis(end)),
            )
            .unwrap();
    }
    assert!(check(&roots, &leaf, &both, name, across).is_err());
    // Either side of the handover one of them does cover it.
    assert_eq!(
        check(&roots, &leaf, &both, name, (handover - 9000, handover - 1000)),
        Ok(())
    );
    assert_eq!(
        check(&roots, &leaf, &both, name, (handover + 1000, handover + 9000)),
        Ok(())
    );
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
    // ABSD_FETCH_TRUST=roots: the same client core with a root store holding
    // that certificate as its only anchor, instead of the pinned profile.
    let store = (std::env::var("ABSD_FETCH_TRUST").as_deref() == Ok("roots")).then(|| {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        Arc::new(roots)
    });
    let trust = match &store {
        Some(roots) => Trust::Roots(roots.clone()),
        None => Trust::Pinned {
            profile: &profile,
            profile_file: b"fixture profile",
            issuer: &issuer,
        },
    };
    // What the fixture issuer states: the same as the client found, unless
    // ABSD_FETCH_STATED makes it the other mode, another profile, or an
    // issuer that does not know the question.
    let stated = match (std::env::var("ABSD_FETCH_STATED").as_deref(), trust.claim()) {
        (Err(_), claim) => Some(claim),
        (Ok("other-mode"), appnet::Trust::RootStore) => Some(appnet::Trust::Pinned {
            profile: [1; 32],
            issuer: [2; 32],
        }),
        (Ok("other-mode"), appnet::Trust::Pinned { .. }) => Some(appnet::Trust::RootStore),
        (Ok("other-profile"), appnet::Trust::Pinned { profile, .. }) => Some(appnet::Trust::Pinned {
            profile,
            issuer: [2; 32],
        }),
        (Ok("old-issuer"), _) => None,
        (Ok(other), _) => panic!("unknown ABSD_FETCH_STATED {other}"),
    };
    let disagreement = std::env::var("ABSD_FETCH_STATED").ok();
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
    // The fixture's system clock: the RTC reads the host's time, and the
    // civil clock is that or a value two weeks ahead, by source.
    RTC_BASE.store((actual + 60_000) / 1000, Ordering::Relaxed);
    let ahead = (actual + 14 * 86_400_000) * 1_000_000;
    let (source, unix_ns) = match mode.as_str() {
        "future" => (CLOCK_MANUAL, ahead),
        "future-rtc" => (CLOCK_RTC, ahead),
        "sntp-ahead" => (CLOCK_SNTP_UNAUTHENTICATED, ahead),
        "manual" => (CLOCK_MANUAL, (actual + 60_000) * 1_000_000),
        _ => (CLOCK_RTC, (actual + 60_000) * 1_000_000),
    };
    let time = Arc::new(
        system_time(
            Civil {
                source,
                unix_ns: Some(unix_ns),
            },
            sample,
        )
        .unwrap(),
    );
    let mut output = CountedOutput {
        refuse_flush: mode == "flush-failure",
        ..Default::default()
    };
    let fetch = Fetch {
        target: &target,
        trust: trust.clone(),
        time: time.clone(),
    };
    let mut issuer = Loopback::new(&name, port, mode_id);
    issuer.stated = stated;
    let report = if mode.starts_with("location") {
        fetch.receive_location(issuer, start, TIMEOUT_MS, hooks())
    } else {
        fetch.receive_with_timeout(
            issuer,
            start,
            if matches!(mode_id, 5 | 7) {
                45_000
            } else {
                TIMEOUT_MS
            },
            hooks(),
            &mut output,
        )
    };
    assert!(DONE.load(Ordering::Relaxed));
    if let Some(case) = disagreement {
        // Refused on the issuer's statement, before any lookup or connection.
        let Err(Error::Profile(reason)) = report else {
            panic!("{case}: expected a trust refusal")
        };
        let expected = match (case.as_str(), store.is_some()) {
            ("old-issuer", _) => TRUST_NOT_STATED,
            ("other-mode", true) => TRUST_HIDDEN,
            ("other-mode", false) => TRUST_UNKNOWN_PROFILE,
            _ => TRUST_OTHER_PROFILE,
        };
        assert_eq!(reason, expected);
        assert!(output.bytes.is_empty());
        return;
    }
    if mode == "rebind" {
        assert!(matches!(report, Err(Error::Admission("resolve", _))));
        assert!(output.bytes.is_empty());
        return;
    }
    let report = report.unwrap();
    let outcome = match mode.as_str() {
        "good" | "long" | "manual" | "sntp-ahead" | "location" => Outcome::Success,
        "wrong-name" | "wrong-root" | "future" | "future-rtc" | "no-intermediate" | "not-a-ca"
        | "self-signed" => Outcome::Certificate,
        "redirect" | "oversize" => Outcome::Http,
        "abrupt" | "location-abrupt" => Outcome::CloseIncomplete,
        "short" => Outcome::Truncated,
        "flush-failure" => Outcome::Output,
        "cancel" => Outcome::Cancelled,
        "expired-grant" | "long-default" | "long-grant-expiry" => Outcome::Timeout,
        "link" => Outcome::Native,
        _ => panic!("unknown mode {mode}"),
    };
    assert_eq!(report.outcome, outcome, "{report:?}");
    if let Ok(code) = std::env::var("ABSD_FETCH_TLS_CODE") {
        assert_eq!(report.tls_error_code, Some(code.as_str()), "{report:?}");
    }
    if mode.starts_with("location") {
        assert!(output.bytes.is_empty());
        if mode == "location" {
            assert!(report.authenticated && report.peer_closed && report.native_close_accepted);
            assert_eq!(report.document.unwrap(), b"https://elsewhere.example/");
        } else {
            assert!(report.document.is_none());
        }
        assert!(report.metrics.pipe_fenced);
        assert_eq!(report.preauth_http_emitted, 0);
        return;
    }
    assert_eq!(report.preauth_http_emitted, 0);
    assert!(report.metrics.pipe_fenced);
    if matches!(mode.as_str(), "good" | "long" | "manual" | "sntp-ahead") {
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
        // What the client does before publication: the retained chain
        // verifies again, and not for another name or an empty chain.
        let leaf = report.leaf_der.as_deref().unwrap();
        let bounds = time.bounds().unwrap();
        trust
            .verify(leaf, &report.intermediates_der, &name, bounds)
            .unwrap();
        assert!(
            trust
                .verify(leaf, &report.intermediates_der, "elsewhere.example", bounds)
                .is_err()
        );
        if store.is_some() {
            assert_eq!(report.intermediates_der.len(), 1);
            assert!(trust.verify(leaf, &[], &name, bounds).is_err());
        }
        fs::write(Path::new(&output_path), &output.bytes).unwrap();
    }
    if mode == "flush-failure" {
        assert!(report.authenticated && report.peer_closed && report.native_close_accepted);
        assert!(report.leaf_der.is_none());
    }
    if matches!(
        mode.as_str(),
        "redirect"
            | "oversize"
            | "wrong-name"
            | "wrong-root"
            | "future"
            | "future-rtc"
            | "short"
            | "no-intermediate"
            | "not-a-ca"
            | "self-signed"
    ) {
        assert!(output.bytes.is_empty());
    }
}
