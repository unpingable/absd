//! Fixed owner-written network sample. Bytes and common vectors are
//! specified in docs/net-status/RECORD.md. This is not a kernel or config ABI.

pub const PATH: &str = "/var/log/network-status";
pub const BYTES: usize = 512;
// Approximately hourly on the pinned x86 PIT; transitions publish sooner.
pub const PERIOD_TICKS: u64 = 3_600_000;
pub const MAX_AGE_TICKS: u64 = PERIOD_TICKS + 15_000;
const CHECK: usize = 504;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Carrier {
    Unknown,
    Down,
    Up,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Defaults,
    File,
    /// DHCP state and lease deadline in boot milliseconds, zero if unbound.
    Dhcp(Dhcp, u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dhcp {
    Acquiring,
    /// Version 4 samples have only the expiry deadline.
    Bound,
    BoundWithRenewal(u64),
    Renewing,
    Rebinding,
    Expired,
    LinkDown,
    Conflict,
    Nak,
    TooShort(u32),
}

impl Dhcp {
    pub fn word(self) -> &'static str {
        match self {
            Self::Acquiring => "acquiring",
            Self::Bound | Self::BoundWithRenewal(_) => "bound",
            Self::Renewing => "renewing",
            Self::Rebinding => "rebinding",
            Self::Expired => "expired, retrying",
            Self::LinkDown => "waiting for link",
            Self::Conflict => "address conflict, retrying",
            Self::Nak => "lease refused, retrying",
            Self::TooShort(_) => "lease too short to use",
        }
    }

    fn wire(self) -> (u8, u64) {
        match self {
            Self::Acquiring => (1, 0),
            Self::Bound => (2, 0),
            Self::BoundWithRenewal(renew) => (2, renew),
            Self::Renewing => (3, 0),
            Self::Rebinding => (4, 0),
            Self::Expired => (5, 0),
            Self::LinkDown => (6, 0),
            Self::Conflict => (7, 0),
            Self::Nak => (8, 0),
            Self::TooShort(seconds) => (9, u64::from(seconds)),
        }
    }

    fn from_wire(code: u8, detail: u64) -> Option<Self> {
        Some(match (code, detail) {
            (1, 0) => Self::Acquiring,
            (2, 0) => Self::Bound,
            (2, renew) => Self::BoundWithRenewal(renew),
            (3, 0) => Self::Renewing,
            (4, 0) => Self::Rebinding,
            (5, 0) => Self::Expired,
            (6, 0) => Self::LinkDown,
            (7, 0) => Self::Conflict,
            (8, 0) => Self::Nak,
            (9, seconds) => Self::TooShort(seconds.try_into().ok()?),
            _ => return None,
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Listener {
    Listening,
    Fault,
    Draining,
    /// This worker has no remote transport listener.
    Absent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ipv4Source {
    /// The v1 publisher copied parsed configuration rather than reading the engine.
    Requested,
    /// Installed static address and default route read by the NIC owner.
    Engine,
    /// Installed address, default route and resolver learned through DHCP.
    Dhcp,
    /// The owner could not establish an unambiguous IPv4 binding.
    Unknown,
}

/// Where the application network policy in force came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppPolicy {
    /// The built-in interactive default, unchanged.
    Default,
    /// Any other valid `net-access.conf`.
    File,
    /// No policy: every request refused.
    None,
    /// A stored policy that does not parse: every request refused.
    Invalid,
}

/// The issuer's standing at the sample (version 3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Appnet {
    pub policy: AppPolicy,
    /// The configuration generation the policy was read from; 0 when the
    /// machine's configuration is not generation-managed.
    pub generation: u64,
    /// Application grants live at the sample, every session.
    pub live: u16,
    /// The most the issuer admits at once. Never zero.
    pub capacity: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub boot: [u8; 32],
    pub recovery: u64,
    pub start: u64,
    pub end: u64,
    pub ipv4_source: Ipv4Source,
    pub address: [u8; 4],
    pub prefix: u8,
    pub gateway: Option<[u8; 4]>,
    pub carrier: Carrier,
    pub disabled: Option<bool>,
    pub origin: Origin,
    pub listener: Listener,
    pub port: u16,
    /// Present in a version 3, 4 or 5 record, which is always an engine or
    /// unknown IPv4 sample.
    pub appnet: Option<Appnet>,
}

fn check(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    }
    hash
}

impl Record {
    // Older records identify the lease by source. Phase-aware records
    // identify it by origin and report the engine's installed address.
    fn leased(&self) -> bool {
        self.ipv4_source == Ipv4Source::Dhcp || matches!(self.origin, Origin::Dhcp(..))
    }

    fn valid_prefix(&self) -> bool {
        (1..=if self.leased() { 32 } else { 30 }).contains(&self.prefix)
    }

    fn valid(&self) -> bool {
        if self.recovery == 0
            || self.start > self.end
            || (self.listener == Listener::Absent) != (self.port == 0)
            || !self
                .boot
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
            || (self.carrier == Carrier::Unknown) != self.disabled.is_none()
            || self.appnet.is_some_and(|a| a.capacity == 0 || self.ipv4_source == Ipv4Source::Requested)
        {
            return false;
        }
        if let Origin::Dhcp(phase, deadline) = self.origin {
            let bound = matches!(
                phase,
                Dhcp::Bound | Dhcp::BoundWithRenewal(_) | Dhcp::Renewing | Dhcp::Rebinding
            );
            if self.ipv4_source == Ipv4Source::Requested
                || bound != (self.ipv4_source == Ipv4Source::Engine)
                || bound != (deadline != 0)
                || (!bound && self.listener == Listener::Listening)
                || matches!(phase, Dhcp::BoundWithRenewal(renew) if renew == 0 || renew >= deadline)
                || matches!(phase, Dhcp::TooShort(0 | u32::MAX))
            {
                return false;
            }
        }
        if self.ipv4_source == Ipv4Source::Unknown {
            return self.address == [0; 4] && self.prefix == 0 && self.gateway.is_none();
        }
        if !self.valid_prefix() {
            return false;
        }
        // DHCP can install a host route to an off-link next hop. Only
        // exclude network and broadcast addresses of the *local* subnet
        // when that subnet has them. Static gateways must remain on-link.
        let mask = u32::MAX << (32 - self.prefix);
        let address = u32::from_be_bytes(self.address);
        let network = address & mask;
        let usable = |ip: [u8; 4]| {
            let value = u32::from_be_bytes(ip);
            !matches!(ip[0], 0 | 127 | 224..=255)
                && (self.prefix >= 31 || (value != network && value != (network | !mask)))
        };
        usable(self.address) && self.gateway.is_none_or(|g| {
            g != self.address && usable(g) && (self.leased() || u32::from_be_bytes(g) & mask == network)
        })
    }

    /// The connected subnet implied by an observed address and prefix.
    /// A retained requested profile cannot establish an installed route.
    pub fn connected_network(&self) -> Option<[u8; 4]> {
        if !matches!(self.ipv4_source, Ipv4Source::Engine | Ipv4Source::Dhcp)
            || !self.valid_prefix()
        {
            return None;
        }
        let mask = u32::MAX << (32 - self.prefix);
        Some((u32::from_be_bytes(self.address) & mask).to_be_bytes())
    }

    pub fn encode(&self) -> Option<[u8; BYTES]> {
        if !self.valid() {
            return None;
        }
        let mut out = [0u8; BYTES];
        match self.ipv4_source {
            Ipv4Source::Requested => out[..8].copy_from_slice(b"ABSDNET1"),
            Ipv4Source::Engine | Ipv4Source::Dhcp | Ipv4Source::Unknown => {
                out[..8].copy_from_slice(if self.appnet.is_some() { b"ABSDNET3" } else { b"ABSDNET2" });
                out[80] = match self.ipv4_source {
                    Ipv4Source::Engine => 1,
                    Ipv4Source::Unknown => 2,
                    Ipv4Source::Dhcp => 3,
                    Ipv4Source::Requested => unreachable!(),
                };
            }
        }
        if let Some(appnet) = self.appnet {
            out[81] = match appnet.policy {
                AppPolicy::Default => 1,
                AppPolicy::File => 2,
                AppPolicy::None => 3,
                AppPolicy::Invalid => 4,
            };
            out[82..84].copy_from_slice(&appnet.live.to_le_bytes());
            out[84..86].copy_from_slice(&appnet.capacity.to_le_bytes());
            out[88..96].copy_from_slice(&appnet.generation.to_le_bytes());
        }
        out[8..40].copy_from_slice(&self.boot);
        for (offset, value) in [(40, self.recovery), (48, self.start), (56, self.end)] {
            out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        out[64..68].copy_from_slice(&self.address);
        out[68] = self.prefix;
        if let Some(gateway) = self.gateway {
            out[69] = 1;
            out[70..74].copy_from_slice(&gateway);
        }
        out[74] = match self.carrier {
            Carrier::Unknown => 0,
            Carrier::Down => 1,
            Carrier::Up => 2,
        };
        out[75] = match self.disabled {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        out[76] = match self.origin {
            Origin::Defaults => 0,
            Origin::File => 1,
            Origin::Dhcp(phase, deadline) => {
                let (code, detail) = phase.wire();
                out[..8].copy_from_slice(if detail == 0 { b"ABSDNET4" } else { b"ABSDNET5" });
                out[96] = code;
                out[97..105].copy_from_slice(&deadline.to_le_bytes());
                out[105..113].copy_from_slice(&detail.to_le_bytes());
                2
            }
        };
        out[77] = match self.listener {
            Listener::Listening => 0,
            Listener::Fault => 1,
            Listener::Draining => 2,
            Listener::Absent => 3,
        };
        out[78..80].copy_from_slice(&self.port.to_le_bytes());
        let sum = check(&out[..CHECK]);
        out[CHECK..].copy_from_slice(&sum.to_le_bytes());
        Some(out)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; BYTES] = bytes.try_into().ok()?;
        let ipv4_source = match (&bytes[..8], bytes[80]) {
            (b"ABSDNET1", 0) => Ipv4Source::Requested,
            (b"ABSDNET2" | b"ABSDNET3", 3) => Ipv4Source::Dhcp,
            (b"ABSDNET2" | b"ABSDNET3" | b"ABSDNET4" | b"ABSDNET5", 1) => Ipv4Source::Engine,
            (b"ABSDNET2" | b"ABSDNET3" | b"ABSDNET4" | b"ABSDNET5", 2) => Ipv4Source::Unknown,
            _ => return None,
        };
        let version3 = &bytes[..8] == b"ABSDNET3";
        let dhcp = matches!(&bytes[..8], b"ABSDNET4" | b"ABSDNET5");
        let version5 = &bytes[..8] == b"ABSDNET5";
        let reserved = if version5 {
            113
        } else if dhcp {
            105
        } else if version3 {
            96
        } else {
            81
        };
        if bytes[reserved..CHECK].iter().any(|&b| b != 0)
            || ((version3 || dhcp) && bytes[86..88] != [0; 2])
            || dhcp != (bytes[76] == 2)
            || (dhcp && bytes[81] == 0 && bytes[82..96].iter().any(|&b| b != 0))
            || (version5 && bytes[105..113] == [0; 8])
            || check(&bytes[..CHECK]).to_le_bytes() != bytes[CHECK..]
        {
            return None;
        }
        let u64_at =
            |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("fixed interval"));
        let appnet = if version3 || (dhcp && bytes[81] != 0) {
            Some(Appnet {
                policy: match bytes[81] {
                    1 => AppPolicy::Default,
                    2 => AppPolicy::File,
                    3 => AppPolicy::None,
                    4 => AppPolicy::Invalid,
                    _ => return None,
                },
                generation: u64_at(88),
                live: u16::from_le_bytes([bytes[82], bytes[83]]),
                capacity: u16::from_le_bytes([bytes[84], bytes[85]]),
            })
        } else {
            None
        };
        let gateway = match bytes[69] {
            0 if bytes[70..74] == [0; 4] => None,
            1 => Some(bytes[70..74].try_into().expect("fixed address")),
            _ => return None,
        };
        let record = Self {
            boot: bytes[8..40].try_into().expect("fixed boot"),
            recovery: u64_at(40),
            start: u64_at(48),
            end: u64_at(56),
            ipv4_source,
            address: bytes[64..68].try_into().expect("fixed address"),
            prefix: bytes[68],
            gateway,
            carrier: match bytes[74] {
                0 => Carrier::Unknown,
                1 => Carrier::Down,
                2 => Carrier::Up,
                _ => return None,
            },
            disabled: match bytes[75] {
                0 => None,
                1 => Some(false),
                2 => Some(true),
                _ => return None,
            },
            origin: match bytes[76] {
                0 => Origin::Defaults,
                1 => Origin::File,
                2 => Origin::Dhcp(Dhcp::from_wire(bytes[96], u64_at(105))?, u64_at(97)),
                _ => return None,
            },
            listener: match bytes[77] {
                0 => Listener::Listening,
                1 => Listener::Fault,
                2 => Listener::Draining,
                3 => Listener::Absent,
                _ => return None,
            },
            port: u16::from_le_bytes(bytes[78..80].try_into().expect("fixed port")),
            appnet,
        };
        record.valid().then_some(record)
    }

    /// A retained log projection supplies recovery, not proof of latest PID.
    pub fn bind(
        &self,
        boot: Option<&[u8; 32]>,
        recovery: Option<u64>,
        start: u64,
        end: u64,
    ) -> View {
        let Some(boot) = boot else {
            return View::BootUnavailable;
        };
        if boot != &self.boot {
            return View::WrongBoot;
        }
        let Some(recovery) = recovery else {
            return View::RecoveryUnavailable;
        };
        if recovery != self.recovery {
            return View::Stale;
        }
        if start > end || self.start > self.end || self.end > end {
            return View::MalformedInterval;
        }
        let age = end - self.end;
        if age > MAX_AGE_TICKS {
            View::Stale
        } else {
            View::Retained { age }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Retained { age: u64 },
    Stale,
    WrongBoot,
    BootUnavailable,
    RecoveryUnavailable,
    MalformedInterval,
}

/// Latest complete retained recovery projection, not a current server PID.
/// A later start without its recovery line invalidates an earlier summary.
/// Health v1's existing first-generation projection is deliberately unchanged.
pub fn recovery_seq(rotated: &[u8], current: &[u8], boot: &[u8; 32]) -> Option<u64> {
    if [rotated, current]
        .iter()
        .any(|b| !b.is_empty() && !b.ends_with(b"\n"))
    {
        return None;
    }
    let boot = core::str::from_utf8(boot).ok()?;
    let expected = alloc::format!("started: boot {boot}, ");
    let mut start = None;
    let mut recovery = None;
    for raw in rotated
        .split(|&b| b == b'\n')
        .chain(current.split(|&b| b == b'\n'))
    {
        if raw.is_empty() {
            continue;
        }
        let line = core::str::from_utf8(raw).ok()?;
        let Some((_, text)) = line.split_once(" fsd: ") else {
            continue;
        };
        if text.starts_with("started: boot ") {
            start = text.starts_with(&expected).then_some(raw);
            recovery = None;
        } else if start.is_some() && text.starts_with("FSD RECOVERY ") {
            if recovery.is_some() {
                return None;
            }
            recovery = Some(raw);
        }
    }
    crate::log::generation(start?, recovery?, boot)
        .ok()
        .map(|g| g.seq)
        .filter(|&seq| seq > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_exact_vectors() {
        for line in include_str!("../../docs/net-status/VECTORS.tsv")
            .lines()
            .filter(|l| !l.starts_with('#'))
        {
            let mut parts = line.split('\t');
            let name = parts.next().unwrap();
            let accept = parts.next().unwrap() == "accept";
            let hex = parts.next().unwrap();
            assert!(parts.next().is_none());
            let bytes: alloc::vec::Vec<u8> = hex
                .as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            let parsed = Record::parse(&bytes);
            assert_eq!(parsed.is_some(), accept, "{name}");
            if let Some(record) = parsed {
                assert_eq!(&record.encode().unwrap()[..], bytes, "{name}");
            }
        }
    }

    #[test]
    fn ipv4_evidence_keeps_legacy_engine_and_unknown_distinct() {
        let mut sample = record();
        assert_eq!(&sample.encode().unwrap()[..8], b"ABSDNET1");
        assert_eq!(Record::parse(&sample.encode().unwrap()), Some(sample));
        assert_eq!(sample.connected_network(), None);
        sample.ipv4_source = Ipv4Source::Engine;
        assert_eq!(&sample.encode().unwrap()[..8], b"ABSDNET2");
        assert_eq!(Record::parse(&sample.encode().unwrap()), Some(sample));
        assert_eq!(sample.connected_network(), Some([10, 0, 2, 0]));
        sample.ipv4_source = Ipv4Source::Dhcp;
        let leased = sample.encode().unwrap();
        assert_eq!(&leased[..8], b"ABSDNET2");
        assert_eq!(leased[80], 3);
        assert_eq!(Record::parse(&leased), Some(sample));
        assert_eq!(sample.connected_network(), Some([10, 0, 2, 0]));
        sample.ipv4_source = Ipv4Source::Unknown;
        assert_eq!(sample.encode(), None);
        sample.address = [0; 4];
        sample.prefix = 0;
        sample.gateway = None;
        assert_eq!(Record::parse(&sample.encode().unwrap()), Some(sample));
        assert_eq!(sample.connected_network(), None);
    }

    #[test]
    fn lease_geometry_is_not_static_configuration() {
        for (source, origin) in [
            (Ipv4Source::Engine, Origin::Dhcp(Dhcp::BoundWithRenewal(60), 120)),
            (Ipv4Source::Dhcp, Origin::File),
        ] {
            for (prefix, last, via, network) in [
                (24, 8, [192, 0, 2, 1], 0),
                (31, 0, [10, 0, 2, 1], 0),
                (31, 1, [10, 0, 2, 0], 0),
                (32, 8, [10, 0, 2, 1], 8),
            ] {
                let mut r = record();
                r.address[3] = last;
                r.prefix = prefix;
                r.gateway = Some(via);
                r.ipv4_source = Ipv4Source::Engine;
                assert!(r.encode().is_none());
                r.ipv4_source = source;
                r.origin = origin;
                assert_eq!(Record::parse(&r.encode().unwrap()), Some(r));
                assert_eq!(r.connected_network(), Some([10, 0, 2, network]));
                for bad in [r.address, [127, 0, 0, 1], [224, 0, 0, 1], [0; 4]] {
                    r.gateway = Some(bad);
                    assert!(r.encode().is_none());
                }
            }
            let mut r = record();
            r.ipv4_source = source;
            r.origin = origin;
            for bad in [0, 255] {
                r.gateway = Some([10, 0, 2, bad]);
                assert!(r.encode().is_none());
                r.gateway = None;
                r.address[3] = bad;
                assert!(r.encode().is_none());
                r.address[3] = 15;
            }
            for bad in [0, 33] {
                r.prefix = bad;
                assert!(r.encode().is_none());
                assert!(r.connected_network().is_none());
            }
        }
    }

    #[test]
    fn dhcp_sample_binds_state_to_installed_address() {
        let mut sample = record();
        sample.origin = Origin::Dhcp(Dhcp::Renewing, 123456);
        assert_eq!(sample.encode(), None);
        sample.ipv4_source = Ipv4Source::Engine;
        let bytes = sample.encode().unwrap();
        assert_eq!(&bytes[..8], b"ABSDNET4");
        assert_eq!(Record::parse(&bytes), Some(sample));
        sample.origin = Origin::Dhcp(Dhcp::Expired, 0);
        assert_eq!(sample.encode(), None);
        sample.ipv4_source = Ipv4Source::Unknown;
        sample.address = [0; 4];
        sample.prefix = 0;
        sample.gateway = None;
        sample.listener = Listener::Fault;
        assert_eq!(Record::parse(&sample.encode().unwrap()), Some(sample));
    }

    fn record() -> Record {
        Record {
            boot: *b"0123456789abcdef0123456789abcdef",
            recovery: 7,
            start: 1000,
            end: 1001,
            ipv4_source: Ipv4Source::Requested,
            address: [10, 0, 2, 15],
            prefix: 24,
            gateway: Some([10, 0, 2, 2]),
            carrier: Carrier::Up,
            disabled: Some(false),
            origin: Origin::Defaults,
            listener: Listener::Listening,
            port: 22,
            appnet: None,
        }
    }

    #[test]
    fn absent_listener_is_the_only_zero_port_record() {
        let mut sample = record();
        sample.listener = Listener::Absent;
        sample.port = 0;
        let bytes = sample.encode().unwrap();
        assert_eq!(bytes[77], 3);
        assert_eq!(Record::parse(&bytes), Some(sample));
        sample.port = 22;
        assert_eq!(sample.encode(), None);
        sample.listener = Listener::Listening;
        sample.port = 0;
        assert_eq!(sample.encode(), None);
    }

    #[test]
    fn version_3_adds_the_application_network_and_leaves_versions_1_and_2_alone() {
        let mut sample = record();
        sample.ipv4_source = Ipv4Source::Engine;
        let version2 = sample.encode().unwrap();
        assert_eq!(&version2[..8], b"ABSDNET2");
        for (policy, code) in [(AppPolicy::Default, 1), (AppPolicy::File, 2), (AppPolicy::None, 3), (AppPolicy::Invalid, 4)] {
            sample.appnet = Some(Appnet { policy, generation: 0x0102_0304_0506_0708, live: 3, capacity: 6 });
            let bytes = sample.encode().unwrap();
            assert_eq!(&bytes[..8], b"ABSDNET3");
            assert_eq!(bytes[81..96], [code, 3, 0, 6, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
            // Everything a version 2 reader shows is where it was.
            assert_eq!(bytes[8..81], version2[8..81]);
            assert_eq!(Record::parse(&bytes), Some(sample));
        }
        let good = sample.encode().unwrap();
        let resealed = |mut bytes: [u8; BYTES]| {
            let sum = check(&bytes[..CHECK]);
            bytes[CHECK..].copy_from_slice(&sum.to_le_bytes());
            bytes
        };
        // Unknown policy code, zero capacity, reserved bytes: refused with a correct check.
        for (at, value) in [(81, 0u8), (81, 5), (84, 0), (86, 1), (87, 1), (96, 1), (503, 1)] {
            let mut bytes = good;
            bytes[at] = value;
            assert_eq!(Record::parse(&resealed(bytes)), None, "offset {at}");
        }
        // The application fields are not version 2: the same bytes under that magic are refused.
        let mut bytes = good;
        bytes[7] = b'2';
        assert_eq!(Record::parse(&resealed(bytes)), None);
        // A requested-only (version 1) sample cannot carry them.
        sample.ipv4_source = Ipv4Source::Requested;
        assert_eq!(sample.encode(), None);
        sample.ipv4_source = Ipv4Source::Engine;
        sample.appnet = Some(Appnet { policy: AppPolicy::Default, generation: 1, live: 0, capacity: 0 });
        assert_eq!(sample.encode(), None);
    }

    #[test]
    fn lifetime_and_exact_age_bound() {
        let r = record();
        assert_eq!(
            r.bind(
                Some(&r.boot),
                Some(7),
                1000 + MAX_AGE_TICKS,
                1001 + MAX_AGE_TICKS
            ),
            View::Retained { age: MAX_AGE_TICKS }
        );
        assert_eq!(
            r.bind(
                Some(&r.boot),
                Some(7),
                1001 + MAX_AGE_TICKS,
                1002 + MAX_AGE_TICKS
            ),
            View::Stale
        );
        assert_eq!(r.bind(Some(&r.boot), Some(8), 1001, 1001), View::Stale);
        assert_eq!(
            r.bind(
                Some(b"1123456789abcdef0123456789abcdef"),
                Some(7),
                1001,
                1001
            ),
            View::WrongBoot
        );
        assert_eq!(r.bind(None, Some(7), 1001, 1001), View::BootUnavailable);
        assert_eq!(
            r.bind(Some(&r.boot), None, 1001, 1001),
            View::RecoveryUnavailable
        );
        assert_eq!(
            r.bind(Some(&r.boot), Some(7), 999, 1000),
            View::MalformedInterval
        );
        assert_eq!(
            r.bind(Some(&r.boot), Some(7), 1002, 1001),
            View::MalformedInterval
        );
    }

    #[test]
    fn same_boot_recovery_projection_tracks_supersession() {
        let r = record();
        let old = alloc::format!(
            "time fsd: started: boot {}, other\ntime fsd: FSD RECOVERY seq=7 streak=0 previous=none\n",
            core::str::from_utf8(&r.boot).unwrap()
        );
        let next = alloc::format!(
            "time fsd: started: boot {}, other\ntime fsd: FSD RECOVERY seq=8 streak=1 previous=failed\n",
            core::str::from_utf8(&r.boot).unwrap()
        );
        assert_eq!(
            recovery_seq(old.as_bytes(), next.as_bytes(), &r.boot),
            Some(8)
        );
        assert_eq!(
            recovery_seq(
                old.as_bytes(),
                next.lines().next().unwrap().as_bytes(),
                &r.boot
            ),
            None
        );
        let start_only = alloc::format!("{}\n", next.lines().next().unwrap());
        assert_eq!(
            recovery_seq(old.as_bytes(), start_only.as_bytes(), &r.boot),
            None
        );
        assert_eq!(r.bind(Some(&r.boot), Some(8), 1001, 1001), View::Stale);
    }
}
