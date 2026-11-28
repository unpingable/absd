//! Provisioned HTTPS fetch over one ordinary application network grant.
use crate::{
    DocumentSettings, Hooks, Report, Settings,
    app_policy::{Anchor, AppTime, Sample, pinned_roots},
    engine::{document_request, run_application},
};
use absd_net::{
    appnet::{self, Client, http::Url},
    datagram::{Address, channel::Pipe},
};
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

pub fn anchor(text: &str) -> Result<Anchor, &'static str> {
    if text.len() > 512 {
        return Err("time anchor exceeds its size limit");
    }
    let mut rows = text.lines();
    let anchor = Anchor {
        boot: unhex(value(rows.next(), "boot=")?)?,
        pit_ms: decimal(value(rows.next(), "pit-ms=")?)?,
        rtc_s: decimal(value(rows.next(), "rtc=")?)?,
        utc_ms: decimal(value(rows.next(), "utc-ms=")?)?,
        uncertainty_ms: decimal(value(rows.next(), "uncertainty-ms=")?)?,
    };
    if rows.next().is_some() {
        return Err("extra time anchor field");
    }
    Ok(anchor)
}

pub fn sample_text(sample: Sample) -> String {
    format!(
        "boot={}\npit-ms={}\nrtc={}\n",
        hex(&sample.boot),
        sample.pit_ms,
        sample.rtc_s
    )
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn value<'a>(row: Option<&'a str>, prefix: &str) -> Result<&'a str, &'static str> {
    row.and_then(|text| text.strip_prefix(prefix))
        .ok_or("invalid provisioned field order or name")
}

fn decimal(text: &str) -> Result<u64, &'static str> {
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err("invalid decimal field");
    }
    text.parse().map_err(|_| "decimal field overflow")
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
    pub profile: &'a Profile,
    pub issuer: &'a [u8],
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
        self.profile
            .check(self.target, self.issuer, &self.time)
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
        let addresses = client
            .resolve(&self.target.host)
            .map_err(|e| Error::Admission("resolve", e))?;
        // One name-bound answer and one OPEN. No literal-address or redirect fallback.
        let peer = Address {
            ip: addresses[0],
            port: self.target.port,
        };
        let document = DocumentSettings {
            peer,
            name: &self.target.host,
            path: &self.target.path,
            issuer_spki: self.profile.issuer_spki,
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
            self.issuer,
            Settings {
                unix_seconds: None,
                child_start_ms: start,
                grant_expiry_ms: deadline,
                expected_body_len: 0,
            },
            hooks,
            &document,
            MAX_BODY,
            sink,
        ))
    }
}

#[cfg(test)]
mod tests;
