//! HTTPS fetch over one ordinary application network grant, trusting the
//! built-in root store or, where one is provisioned, a pinned direct issuer.
use crate::{
    DocumentSettings, Hooks, Report, Settings,
    app_policy::{Anchor, AppTime, Sample, pinned_roots},
    engine::{document_request, run_application},
};
use absd_net::{
    appnet::{self, Client, http::Url},
    datagram::{Address, channel::Pipe},
};
use rustls::RootCertStore;
use std::{fmt, io::Write, sync::Arc};

pub const MAX_BODY: usize = 4 * 1024 * 1024;
pub const TIMEOUT_MS: u64 = 10_000;
pub const MAX_TIMEOUT_MS: u64 = appnet::MAX_LIFETIME_MS;

pub fn deadline(start: u64, timeout_ms: u64) -> Result<u64, &'static str> {
    let supported = (1000..=MAX_TIMEOUT_MS).contains(&timeout_ms);
    if !supported {
        return Err("fetch timeout exceeds the supported range");
    }
    start.checked_add(timeout_ms).ok_or("time bound overflow")
}

pub fn url(text: &str) -> Result<Url, &'static str> {
    let rest = text
        .strip_prefix("https://")
        .ok_or("an https:// URL is required")?;
    if text.len() > 1300 || rest.contains(['#', '\\']) {
        return Err("unsupported URL target");
    }
    let mut parsed = Url::parse(&format!("http://{rest}")).map_err(|_| "invalid HTTPS URL")?;
    let authority = rest.split(['/', '?']).next().ok_or("missing host")?;
    if !authority.contains(':') {
        parsed.port = 443;
    }
    if appnet::parse_ipv4(&parsed.host).is_some()
        || rustls::pki_types::DnsName::try_from(parsed.host.as_str()).is_err()
        || parsed.path.len() > 1024
    {
        return Err("a bounded DNS name and path are required");
    }
    Ok(parsed)
}

pub struct Profile {
    issuer_spki: [u8; 32],
    authorities: Vec<(String, u16)>,
}

impl Profile {
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > 4096 {
            return Err("trust profile exceeds its size limit");
        }
        let mut rows = text.lines();
        let issuer_spki = unhex(value(rows.next(), "issuer-spki=")?)?;
        let mut authorities = Vec::new();
        for row in rows {
            let item = value(Some(row), "server=")?;
            if item.contains(['/', '?', '#', '\\']) || authorities.len() == 8 {
                return Err("invalid or too many provisioned servers");
            }
            let endpoint = url(&format!("https://{item}"))?;
            if item != format!("{}:{}", endpoint.host, endpoint.port)
                || authorities
                    .iter()
                    .any(|entry| entry == &(endpoint.host.clone(), endpoint.port))
            {
                return Err("invalid or repeated provisioned host and port");
            }
            authorities.push((endpoint.host, endpoint.port));
        }
        if authorities.is_empty() {
            return Err("no provisioned server");
        }
        Ok(Self {
            issuer_spki,
            authorities,
        })
    }

    pub fn check(&self, target: &Url, issuer: &[u8], time: &AppTime) -> Result<(), &'static str> {
        if !self
            .authorities
            .iter()
            .any(|(name, port)| name == &target.host && *port == target.port)
        {
            return Err("server and port are outside the provisioned TLS profile");
        }
        pinned_roots(issuer, &self.issuer_spki)?;
        time.bounds().ok_or("application time unavailable")?;
        Ok(())
    }

    pub fn issuer_spki(&self) -> [u8; 32] {
        self.issuer_spki
    }
}

pub const TRUST_HIDDEN: &str = "TRUST_MISMATCH: this machine pins an issuer for https-fetch, \
     but its profile is not visible to this command";
pub const TRUST_UNKNOWN_PROFILE: &str =
    "TRUST_MISMATCH: this command sees a pinned profile that the machine does not have";
pub const TRUST_OTHER_PROFILE: &str =
    "TRUST_MISMATCH: the pinned profile this command sees is not the machine's";
pub const TRUST_NOT_STATED: &str = "TRUST_NOT_STATED: the network issuer does not state which trust \
     this machine uses, so none is assumed";

/// Asks the issuer on this command's request channel and compares.
pub fn confirm<P: Pipe>(client: &mut Client<P>, trust: &Trust<'_>) -> Result<(), Error> {
    let stated = client.trust().map_err(|error| match error {
        // An issuer older than the question, or one that cannot decide.
        appnet::Error::Refused(appnet::Refusal::Malformed | appnet::Refusal::Unavailable, _) => {
            Error::Profile(TRUST_NOT_STATED)
        }
        error => Error::Admission("trust", error),
    })?;
    trust.agrees(stated).map_err(Error::Profile)
}

/// What decides whether a server's certificate is accepted.
#[derive(Clone)]
pub enum Trust<'a> {
    /// The optional restriction: listed servers, each with a certificate
    /// issued directly by one pinned issuer.
    Pinned {
        profile: &'a Profile,
        /// The profile file's bytes, as read.
        profile_file: &'a [u8],
        issuer: &'a [u8],
    },
    /// The default: any name, with a chain to an anchor of this store.
    Roots(Arc<RootCertStore>),
}

impl Trust<'_> {
    pub fn check(&self, target: &Url, time: &AppTime) -> Result<(), &'static str> {
        match self {
            Self::Pinned { profile, issuer, .. } => profile.check(target, issuer, time),
            Self::Roots(roots) => {
                if roots.is_empty() {
                    return Err("empty root store");
                }
                time.bounds().ok_or("application time unavailable")?;
                Ok(())
            }
        }
    }

    /// What this command would trust, in the issuer's terms: the root store,
    /// or the SHA-256 of the profile and issuer files it read.
    pub fn claim(&self) -> appnet::Trust {
        let sha256 = |bytes: &[u8]| -> [u8; 32] {
            let mut out = [0; 32];
            out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
            out
        };
        match self {
            Self::Roots(_) => appnet::Trust::RootStore,
            Self::Pinned {
                profile_file,
                issuer,
                ..
            } => appnet::Trust::Pinned {
                profile: sha256(profile_file),
                issuer: sha256(issuer),
            },
        }
    }

    /// The trust mode is the issuer's to state, not this command's to infer.
    /// The issuer reads the machine's own `/etc`. This command's view of
    /// `/etc` may be narrower, and a profile hidden from it reads exactly
    /// like no profile; so what it found is only a claim, and it proceeds
    /// only when the issuer's statement is the same.
    pub fn agrees(&self, stated: appnet::Trust) -> Result<(), &'static str> {
        match (self.claim(), stated) {
            (claim, stated) if claim == stated => Ok(()),
            (appnet::Trust::RootStore, appnet::Trust::Pinned { .. }) => Err(TRUST_HIDDEN),
            (appnet::Trust::Pinned { .. }, appnet::Trust::RootStore) => Err(TRUST_UNKNOWN_PROFILE),
            _ => Err(TRUST_OTHER_PROFILE),
        }
    }

    /// The post-handshake check, again, over `bounds`.
    pub fn verify(
        &self,
        leaf: &[u8],
        intermediates: &[Vec<u8>],
        name: &str,
        bounds: (u64, u64),
    ) -> Result<(), &'static str> {
        match self {
            Self::Pinned { profile, issuer, .. } => crate::app_policy::verify_direct(
                issuer,
                &profile.issuer_spki,
                leaf,
                name,
                bounds,
            ),
            Self::Roots(roots) => {
                let intermediates: Vec<_> = intermediates
                    .iter()
                    .map(|der| rustls::pki_types::CertificateDer::from(der.as_slice()))
                    .collect();
                crate::app_policy::verify_chain(roots, leaf, &intermediates, name, bounds)
            }
        }
    }
}

/// What this command finds in its own view of `/etc`: a profile means the
/// pinned issuer, nothing means the root store, and an issuer without a
/// profile is a broken provisioning and means neither. This is the command's
/// claim only; [`Trust::agrees`] holds it against the issuer's statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Pinned,
    RootStore,
}

pub fn mode(profile_present: bool, issuer_present: bool) -> Result<Mode, &'static str> {
    match (profile_present, issuer_present) {
        (true, _) => Ok(Mode::Pinned),
        (false, false) => Ok(Mode::RootStore),
        (false, true) => Err(
            "/etc/https-issuer.der is present without /etc/https-fetch.conf; \
             provision both for a pinned issuer or neither for the root store",
        ),
    }
}

/// Kernel civil-clock source codes and the RTC bootstrap floor, as in
/// `runtime/src/civil_clock.rs`. The native client asserts the equality when
/// it is compiled.
pub const CLOCK_RTC: u32 = 1;
pub const CLOCK_MANUAL: u32 = 2;
pub const CLOCK_SNTP_UNAUTHENTICATED: u32 = 3;
pub const MIN_RTC_UNIX_SECONDS: u64 = 1_767_225_600;
/// The RTC counts whole seconds and nothing attests either clock more finely.
const CLOCK_UNCERTAINTY_MS: u64 = 1000;

/// One reading of the kernel civil clock: its source and its value, if any.
#[derive(Clone, Copy, Debug)]
pub struct Civil {
    pub source: u32,
    pub unix_ns: Option<u64>,
}

/// Certificate validity time comes from the system clock, read once here.
/// Only the operator's `clock set` and the machine's RTC move it; no file or
/// argument does. An unauthenticated SNTP estimate is not used: while it is
/// the civil source, the hardware RTC stands in. The sample then only paces
/// the reading through the transaction.
pub fn system_time(civil: Civil, sample: fn() -> Option<Sample>) -> Result<AppTime, &'static str> {
    let now = sample().ok_or("hardware clock unavailable")?;
    let utc_ms = match (civil.source, civil.unix_ns) {
        (CLOCK_RTC | CLOCK_MANUAL, Some(ns)) => ns / 1_000_000,
        (CLOCK_SNTP_UNAUTHENTICATED, _) if now.rtc_s >= MIN_RTC_UNIX_SECONDS => now
            .rtc_s
            .checked_mul(1000)
            .ok_or("hardware clock overflow")?,
        (CLOCK_SNTP_UNAUTHENTICATED, _) => {
            return Err(
                "network time is unauthenticated and the hardware clock is before 2026; \
                 disable the time provider and set the time with clock set",
            );
        }
        _ => return Err("the system clock is not set; set the time with clock set"),
    };
    AppTime::new(
        Anchor {
            boot: now.boot,
            pit_ms: now.pit_ms,
            rtc_s: now.rtc_s,
            utc_ms,
            uncertainty_ms: CLOCK_UNCERTAINTY_MS,
        },
        sample,
    )
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn value<'a>(row: Option<&'a str>, prefix: &str) -> Result<&'a str, &'static str> {
    row.and_then(|text| text.strip_prefix(prefix))
        .ok_or("invalid provisioned field order or name")
}

fn unhex<const N: usize>(text: &str) -> Result<[u8; N], &'static str> {
    if text.len() != 2 * N
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid lowercase hex field");
    }
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let digit = |x| if x <= b'9' { x - b'0' } else { x - b'a' + 10 };
        *byte = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Ok(result)
}

#[derive(Debug)]
pub enum Error {
    Profile(&'static str),
    Admission(&'static str, appnet::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(what) => f.write_str(what),
            Self::Admission(what, appnet::Error::Refused(refusal, detail)) => {
                write!(f, "{what}: {} ({detail})", refusal.text())
            }
            Self::Admission(what, error) => write!(f, "{what}: {error:?}"),
        }
    }
}

/// Clamp each IPC step to the absolute fetch budget. The issuer additionally
/// enforces its own lease. An incomplete transaction spends this pipe.
struct Budget<P> {
    pipe: P,
    last: u64,
    deadline: u64,
    cancelled: fn() -> bool,
}

impl<P: Pipe> Budget<P> {
    fn check(&mut self) -> Result<u64, i64> {
        let now = self.pipe.now_ms();
        if (self.cancelled)() {
            return Err(-4);
        }
        if now < self.last {
            return Err(-5);
        }
        self.last = now;
        if now >= self.deadline {
            return Err(-110);
        }
        Ok(now)
    }
}

impl<P: Pipe> Pipe for Budget<P> {
    fn now_ms(&self) -> u64 {
        self.pipe.now_ms()
    }
    fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        self.check()?;
        self.pipe.read(out)
    }
    fn write(&mut self, input: &[u8]) -> Result<Option<usize>, i64> {
        self.check()?;
        self.pipe.write(input)
    }
    fn read_reply(&mut self, out: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
        let now = self.check()?;
        let wait = remaining_ms.min(self.deadline - now);
        if wait == 0 {
            return Err(-110);
        }
        let result = self.pipe.read_reply(out, wait);
        // The pipe owns the kernel wake-tick allowance. Recheck after
        // returning, before reporting progress to the AppNet decoder.
        if self.check()? - now >= wait {
            return Err(-110);
        }
        result
    }
}

pub struct Fetch<'a> {
    pub target: &'a Url,
    pub trust: Trust<'a>,
    pub time: Arc<AppTime>,
}

impl Fetch<'_> {
    pub fn receive<P: Pipe>(
        &self,
        pipe: P,
        start: u64,
        hooks: Hooks,
        sink: &mut dyn Write,
    ) -> Result<Report, Error> {
        self.receive_with_timeout(pipe, start, TIMEOUT_MS, hooks, sink)
    }

    pub fn receive_with_timeout<P: Pipe>(
        &self,
        pipe: P,
        start: u64,
        timeout_ms: u64,
        hooks: Hooks,
        sink: &mut dyn Write,
    ) -> Result<Report, Error> {
        self.receive_response(pipe, start, timeout_ms, hooks, sink, false)
    }

    /// Only an authenticated, empty 302 is accepted. Its Location is
    /// returned in report.document after all transport and time checks.
    /// This operation never resolves or connects to the supplied Location.
    pub fn receive_location<P: Pipe>(
        &self,
        pipe: P,
        start: u64,
        timeout_ms: u64,
        hooks: Hooks,
    ) -> Result<Report, Error> {
        self.receive_response(pipe, start, timeout_ms, hooks, &mut std::io::sink(), true)
    }

    fn receive_response<P: Pipe>(
        &self,
        pipe: P,
        start: u64,
        timeout_ms: u64,
        hooks: Hooks,
        sink: &mut dyn Write,
        location: bool,
    ) -> Result<Report, Error> {
        self.trust
            .check(self.target, &self.time)
            .map_err(Error::Profile)?;
        let deadline = deadline(start, timeout_ms).map_err(Error::Profile)?;
        let now = pipe.now_ms();
        let available = deadline
            .checked_sub(now)
            .filter(|&n| n > 0 && now >= start)
            .ok_or(Error::Profile(
                "fetch startup budget expired or clock regressed",
            ))?;
        let guarded = Budget {
            pipe,
            last: now,
            deadline,
            cancelled: hooks.cancelled,
        };
        let mut client = Client::attach(guarded, hooks.pause_ms, available.min(5000))
            .map_err(|e| Error::Admission("network scope", e))?;
        confirm(&mut client, &self.trust)?;
        let addresses = client
            .resolve(&self.target.host)
            .map_err(|e| Error::Admission("resolve", e))?;
        // One name-bound answer and one OPEN. No literal-address or redirect fallback.
        let peer = Address {
            ip: addresses[0],
            port: self.target.port,
        };
        let (issuer, issuer_spki, roots): (&[u8], _, _) = match &self.trust {
            Trust::Pinned {
                profile, issuer, ..
            } => (issuer, profile.issuer_spki, None),
            Trust::Roots(roots) => (&[], [0; 32], Some(roots.clone())),
        };
        let document = DocumentSettings {
            peer,
            name: &self.target.host,
            path: &self.target.path,
            issuer_spki,
            roots,
            time: self.time.clone(),
        };
        document_request(&document)
            .map_err(|_| Error::Profile("invalid resolved peer or request"))?;
        let connection = client
            .open(Some(&self.target.host), peer)
            .map_err(|e| Error::Admission("open", e))?;
        Ok(run_application(
            client,
            connection,
            issuer,
            Settings {
                unix_seconds: None,
                child_start_ms: start,
                grant_expiry_ms: deadline,
                expected_body_len: 0,
            },
            hooks,
            &document,
            if location { 0 } else { MAX_BODY },
            location,
            sink,
        ))
    }
}

#[cfg(test)]
mod tests;
