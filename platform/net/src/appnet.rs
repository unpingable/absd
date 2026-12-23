//! Application network admission (#225): how an ordinary program asks for
//! outbound TCP, and how the request is authorized and minted.
//!
//! Three roles, kept apart in the source:
//!
//! * the **requester** is an authorized execution principal ([`Principal`]):
//!   today a program in a remote or local session ([`Context`]), later a
//!   service or boot component. Each admitted command is one [`ScopeKey`]
//!   under it. It reaches the issuer over a dedicated request channel
//!   (startup roles 26/27); the frames never name a NIC, socket, engine
//!   handle, process or principal.
//! * the **policy** ([`Policy`]) is an operator-written allowlist: pure data.
//! * the **issuer** ([`Broker`]) runs inside the current NIC holder. It
//!   applies the policy, keeps per-scope totals, per-principal quotas, a
//!   system capacity and fences, and asks an [`Engine`] to mint the actual
//!   exact-peer stream grant. The engine is the only part that touches the
//!   protocol stack: the ABSD engine (#156).
//!
//! Everything a granted connection does afterwards is an existing stream v1
//! frame (`stream::Session::request`), carried inside a [`STREAM`] request;
//! the broker checks its peer too.
//!
//! Wire: every frame is a 12-byte header and a payload, length-prefixed by
//! the transport (`datagram::channel` framing).
//!
//! ```text
//! [0] VERSION  [1] op  [2] status (0 in requests)  [3] 0
//! [4..6] grant slot (BE)  [6..10] grant generation (BE)  [10..12] payload length (BE)
//! ```
//!
//! What this is not (DESIGN.md in the #225 lane): no inbound/listen
//! admission, no UDP grants for applications, no IPv6, no wildcard or
//! suffix names, no authenticated DNS, one read-only policy file, and a
//! per-grant lifetime of at most 60 s (renewal is REMAINING).
use crate::datagram::{
    self as d, Address,
    channel::{Pipe, transact_with_transfer_limit},
};
use crate::stream;
use alloc::vec;
use alloc::vec::Vec;

pub const VERSION: u8 = 0x41;
pub const RESOLVE: u8 = 1;
pub const OPEN: u8 = 2;
pub const STREAM: u8 = 3;
pub const CLOSE: u8 = 4;
/// Issuer to requester only: the first frame of every scope on a channel.
/// [`Client::attach`] discards anything before it. This is defence in
/// depth: the guarantee that no reply crosses from one command to the next
/// is the launcher draining the reply pipe before it reuses a channel (the
/// shell does, after sshd confirms the end); a command that left its own
/// HELLO unread would otherwise hand it to a successor.
pub const HELLO: u8 = 5;
/// Requester to issuer: which server-certificate trust this machine is
/// provisioned for. The issuer answers from its own view of `/etc`; the
/// requester's filesystem view may be narrower and cannot tell a hidden
/// profile from an absent one. The request payload is one byte, the
/// statement version asked for ([`TRUST_STATEMENT`]); the reply is a
/// [`Trust`]. An issuer older than this operation refuses it as
/// [`Refusal::Malformed`], and a requester must take any refusal or
/// undecodable reply as "no trust stated" and stop.
pub const TRUST: u8 = 6;
/// One IPv4 address to begin, empty payload to observe. Never raw packets.
pub const LOCAL_ECHO: u8 = 7;
/// Version of the [`Trust`] statement. A different layout takes a new number.
pub const TRUST_STATEMENT: u8 = 1;
pub const HEADER: usize = 12;
/// The largest frame either direction carries (a STREAM WRITE or READ reply).
pub const MAX_FRAME: usize = HEADER + stream::MAX_MESSAGE;
pub const MAX_NAME: usize = 253;
/// One appnet pipe transfer fits the ABSD timed transfer and pipe capacity.
pub const CHANNEL_TRANSFER_BYTES: usize = 1024;
/// Stream READ data that fits one pipe transfer with the two-byte frame
/// length, the outer AppNet header, and the inner stream header.
pub const STREAM_READ_SINGLE_TRANSFER_BYTES: usize =
    CHANNEL_TRANSFER_BYTES - core::mem::size_of::<u16>() - HEADER
        - (stream::MAX_MESSAGE - stream::MAX_IO);
pub use policy::{
    MAX_BYTES, MAX_CONNECTIONS, MAX_LIFETIME_MS, MAX_LOOKUPS, MAX_OPENS, MAX_POLICY_BYTES, MAX_PORTS, MAX_RULES,
    MAX_SCOPE_MS, POLICY_HEADER,
};
pub use broker::{MAX_CACHE_MS, MAX_RESOLVED, RATE_WINDOW_MS, SINGLE_USE_MS};

/// Typed refusals; the status byte of a reply. A refused request had no
/// network effect, except [`Refusal::Engine`] and [`Refusal::Resolve`],
/// whose detail byte is the stream or DNS error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed = 1,
    /// No policy is installed (or it was invalid): everything is denied.
    NoPolicy = 2,
    HostDenied = 3,
    PortDenied = 4,
    /// The address was not an answer to an earlier RESOLVE of that name in
    /// this scope.
    NotResolved = 5,
    /// Loopback, multicast, broadcast, unspecified, link-local, or (for DNS
    /// answers without `private-answers yes`) private.
    AddressDenied = 6,
    Connections = 7,
    Bytes = 8,
    Lookups = 9,
    Expired = 10,
    /// The grant, scope or session no longer exists.
    Stale = 11,
    /// The issuer cannot admit now: link down, shutdown, configuration
    /// transition, no NIC, or the resolver is unavailable.
    Unavailable = 12,
    Resolve = 13,
    Engine = 14,
    /// No `resolver` line: names cannot be resolved.
    NoResolver = 15,
    /// The scope's total of OPENs is spent.
    Opens = 16,
    /// The principal's quota or fair share of the system's grants is in
    /// use, or the system's application capacity is.
    Quota = 17,
    /// The principal's RESOLVEs per minute (`lookup-rate`) are spent.
    Rate = 18,
}

impl Refusal {
    pub fn decode(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Malformed,
            2 => Self::NoPolicy,
            3 => Self::HostDenied,
            4 => Self::PortDenied,
            5 => Self::NotResolved,
            6 => Self::AddressDenied,
            7 => Self::Connections,
            8 => Self::Bytes,
            9 => Self::Lookups,
            10 => Self::Expired,
            11 => Self::Stale,
            12 => Self::Unavailable,
            13 => Self::Resolve,
            14 => Self::Engine,
            15 => Self::NoResolver,
            16 => Self::Opens,
            17 => Self::Quota,
            18 => Self::Rate,
            _ => return None,
        })
    }
    pub fn text(self) -> &'static str {
        match self {
            Self::Malformed => "malformed request",
            Self::NoPolicy => "no network access policy (config show net-access says why; config migrate installs the default where there is none)",
            Self::HostDenied => "destination not allowed by policy",
            Self::PortDenied => "port not allowed by policy",
            Self::NotResolved => "address is not a resolved answer for that name",
            Self::AddressDenied => "address class refused",
            Self::Connections => "concurrent connection limit reached",
            Self::Bytes => "byte budget for this command exhausted",
            Self::Lookups => "lookup budget exhausted",
            Self::Expired => "grant or command lifetime over",
            Self::Stale => "stale grant",
            Self::Unavailable => "network admission unavailable",
            Self::Resolve => "name resolution failed",
            Self::Engine => "network engine refused",
            Self::NoResolver => "no resolver configured",
            Self::Opens => "connection total for this command exhausted",
            Self::Quota => "network quota in use (fair share or system capacity)",
            Self::Rate => "name lookup rate limit reached",
        }
    }
}

/// The detail byte of a [`Refusal::Resolve`].
pub fn dns_code(error: crate::dns::Error) -> u8 {
    use crate::dns::Error as E;
    match error {
        E::InvalidName => 1,
        E::Malformed => 2,
        E::NxDomain => 3,
        E::NoAddress => 4,
        E::Refused => 5,
        E::ServerFailure => 6,
        E::ResponseCode(_) => 7,
        E::Truncated => 8,
        E::TooLarge => 9,
        E::CnameLoop => 10,
        E::Exhausted => 11,
        E::Timeout => 12,
        _ => 13,
    }
}

pub fn dns_text(code: u8) -> &'static str {
    match code {
        1 => "invalid name",
        2 => "malformed answer",
        3 => "no such name",
        4 => "no IPv4 address",
        5 => "resolver refused",
        6 => "resolver failure",
        7 => "resolver error code",
        8 => "truncated answer (no TCP fallback)",
        9 => "answer too large",
        10 => "alias loop",
        11 => "too many aliases or records",
        12 => "resolver timeout",
        _ => "resolver transport failure",
    }
}

// ---------------------------------------------------------------- frames

/// A decoded frame header (either direction).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub op: u8,
    pub status: u8,
    pub slot: u16,
    pub generation: u32,
}

pub fn encode(header: Header, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; HEADER + payload.len()];
    frame[0] = VERSION;
    frame[1] = header.op;
    frame[2] = header.status;
    frame[4..6].copy_from_slice(&header.slot.to_be_bytes());
    frame[6..10].copy_from_slice(&header.generation.to_be_bytes());
    frame[10..12].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[HEADER..].copy_from_slice(payload);
    frame
}

pub fn decode(frame: &[u8]) -> Option<(Header, &[u8])> {
    if frame.len() < HEADER || frame.len() > MAX_FRAME || frame[0] != VERSION || frame[3] != 0 {
        return None;
    }
    let length = u16::from_be_bytes([frame[10], frame[11]]) as usize;
    if frame.len() != HEADER + length {
        return None;
    }
    Some((
        Header {
            op: frame[1],
            status: frame[2],
            slot: u16::from_be_bytes([frame[4], frame[5]]),
            generation: u32::from_be_bytes(frame[6..10].try_into().unwrap()),
        },
        &frame[HEADER..],
    ))
}

fn refusal(op: u8, refusal: Refusal, detail: Option<u8>) -> Vec<u8> {
    let header = Header {
        op,
        status: refusal as u8,
        slot: 0,
        generation: 0,
    };
    match detail {
        Some(detail) => encode(header, &[detail]),
        None => encode(header, &[]),
    }
}

/// The issuer's statement of server-certificate trust ([`TRUST`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Nothing is provisioned: the client's built-in root store.
    RootStore,
    /// A pinned issuer profile is provisioned. The SHA-256 of the profile
    /// file and of the issuer certificate file, as the issuer read them.
    Pinned { profile: [u8; 32], issuer: [u8; 32] },
}

impl Trust {
    /// From what the issuer found: the digest of each file, or `None` for a
    /// file that is truly absent. An issuer certificate without a profile is
    /// a broken provisioning and yields no statement; so must any read that
    /// failed for another reason (the caller then has no digest pair to give).
    pub fn of(profile: Option<[u8; 32]>, issuer: Option<[u8; 32]>) -> Option<Self> {
        match (profile, issuer) {
            (None, None) => Some(Self::RootStore),
            (Some(profile), Some(issuer)) => Some(Self::Pinned { profile, issuer }),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::RootStore => vec![TRUST_STATEMENT, 1],
            Self::Pinned { profile, issuer } => {
                let mut body = vec![TRUST_STATEMENT, 2];
                body.extend_from_slice(profile);
                body.extend_from_slice(issuer);
                body
            }
        }
    }

    /// Exact layouts only: anything else is not a statement.
    pub fn decode(body: &[u8]) -> Option<Self> {
        match body {
            [TRUST_STATEMENT, 1] => Some(Self::RootStore),
            [TRUST_STATEMENT, 2, digests @ ..] if digests.len() == 64 => Some(Self::Pinned {
                profile: digests[..32].try_into().ok()?,
                issuer: digests[32..].try_into().ok()?,
            }),
            _ => None,
        }
    }
}

/// The issuer's reply to a [`TRUST`] request with this payload. `stated` is
/// `None` when the issuer could not establish what is provisioned.
pub fn trust_reply(payload: &[u8], stated: Option<Trust>) -> Vec<u8> {
    if payload != [TRUST_STATEMENT] {
        return refusal(TRUST, Refusal::Malformed, None);
    }
    match stated {
        Some(trust) => encode(Header { op: TRUST, status: 0, slot: 0, generation: 0 }, &trust.encode()),
        None => refusal(TRUST, Refusal::Unavailable, None),
    }
}

mod policy;
pub use policy::{Context, Policy, PolicyError, QEMU_USER_RESOLVER, interactive_default, interactive_default_dhcp, is_interactive_default, never, normalize_name, parse_ipv4, restricted};
mod broker;
pub use broker::{Broker, Engine, GrantObservation, Limits, Outcome, Principal, Scope as ScopeKey};
pub mod http;

// ---------------------------------------------------------------- client

/// What a requester sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Refused(Refusal, u8),
    Stream(stream::Error),
    /// The channel failed or answered out of contract; it is no longer used.
    Channel(i64),
}

/// A minted connection, as its requester names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connection {
    pub slot: u16,
    pub generation: u32,
    pub peer: Address,
}

/// The requester's side over any [`Pipe`] (a shell-relayed stdin/stdout in
/// the first slice; a dedicated startup role later). One transaction at a
/// time; a failed transaction retires the client.
pub struct Client<P: Pipe> {
    pipe: P,
    pause: fn(u64),
    live: bool,
}

const CALL_MS: u64 = 5_000;
const RESOLVE_MS: u64 = 10_000;

impl<P: Pipe> Client<P> {
    pub fn new(pipe: P, pause: fn(u64)) -> Self {
        Self {
            pipe,
            pause,
            live: true,
        }
    }

    /// Accepts the issuer's [`HELLO`] only before the deadline. Earlier
    /// complete frames are discarded. The final bounded kernel wait may
    /// return after the cutoff, without accepting a late frame.
    pub fn attach(mut pipe: P, pause: fn(u64), timeout_ms: u64) -> Result<Self, Error> {
        let end = pipe.now_ms().saturating_add(timeout_ms);
        let mut frame = Vec::with_capacity(MAX_FRAME);
        let mut wanted = 2usize;
        loop {
            let now = pipe.now_ms();
            if now >= end {
                return Err(Error::Channel(-110));
            }
            let mut byte = [0u8; 256];
            let room = (wanted - frame.len()).min(byte.len());
            let remaining = end - now;
            match pipe.read_reply(&mut byte[..room], remaining) {
                Ok(Some(n)) if n > 0 && n <= room => frame.extend_from_slice(&byte[..n]),
                Ok(None) => {
                    let left = end.saturating_sub(pipe.now_ms());
                    if left == 0 || remaining == 1 {
                        return Err(Error::Channel(-110));
                    }
                    if left > 1 {
                        pause(1);
                    }
                    continue;
                }
                Ok(_) => return Err(Error::Channel(-32)),
                Err(e) => return Err(Error::Channel(e)),
            }
            if frame.len() == 2 {
                wanted = 2 + u16::from_be_bytes([frame[0], frame[1]]) as usize;
                if !(2 + HEADER..=2 + MAX_FRAME).contains(&wanted) {
                    return Err(Error::Channel(-22));
                }
            }
            if frame.len() == wanted && wanted > 2 {
                let hello = decode(&frame[2..]).is_some_and(|(h, body)| h.op == HELLO && h.status == 0 && body.is_empty());
                if hello {
                    if pipe.now_ms() >= end {
                        return Err(Error::Channel(-110));
                    }
                    return Ok(Self::new(pipe, pause));
                }
                frame.clear();
                wanted = 2;
            }
        }
    }

    fn call(&mut self, header: Header, payload: &[u8], timeout: u64) -> Result<(Header, Vec<u8>), Error> {
        if !self.live {
            return Err(Error::Channel(-32));
        }
        let request = encode(header, payload);
        let mut reply = [0u8; d::MAX_MESSAGE];
        let n = match transact_with_transfer_limit::<P, CHANNEL_TRANSFER_BYTES, true>(
            &mut self.pipe, &request, &mut reply, timeout, VERSION, 0,
        ) {
            Ok(n) => n,
            Err(e) => {
                self.live = false;
                return Err(Error::Channel(e));
            }
        };
        let Some((answer, body)) = decode(&reply[..n]) else {
            self.live = false;
            return Err(Error::Channel(-22));
        };
        if answer.status != 0 {
            let refusal = Refusal::decode(answer.status).ok_or(Error::Channel(-22))?;
            return Err(Error::Refused(refusal, body.first().copied().unwrap_or(0)));
        }
        Ok((answer, body.to_vec()))
    }

    pub fn local_echo(&mut self, ip: [u8; 4]) -> Result<Option<u64>, Error> {
        let header = Header { op: LOCAL_ECHO, status: 0, slot: 0, generation: 0 };
        for turn in 0..=120 {
            let (h, body) = self.call(header, if turn == 0 { &ip } else { &[] }, CALL_MS)?;
            if h.op != LOCAL_ECHO || h.slot != 0 || h.generation != 0 {
                return Err(Error::Channel(-22));
            }
            match body.as_slice() {
                [0] => (self.pause)(25),
                [1, ms @ ..] if ms.len() == 8 => return Ok(Some(u64::from_be_bytes(ms.try_into().unwrap()))),
                [2] => return Ok(None),
                _ => return Err(Error::Channel(-22)),
            }
        }
        Err(Error::Channel(-110))
    }

    pub fn resolve(&mut self, name: &str) -> Result<Vec<[u8; 4]>, Error> {
        let header = Header {
            op: RESOLVE,
            status: 0,
            slot: 0,
            generation: 0,
        };
        let (_, body) = self.call(header, name.as_bytes(), RESOLVE_MS)?;
        if body.is_empty() || body.len() % 4 != 0 {
            self.live = false;
            return Err(Error::Channel(-22));
        }
        Ok(body.chunks_exact(4).map(|c| c.try_into().unwrap()).collect())
    }

    /// The issuer's [`Trust`] statement. Any refusal, and any reply that is
    /// not exactly a statement, is an error: there is no default.
    pub fn trust(&mut self) -> Result<Trust, Error> {
        let header = Header {
            op: TRUST,
            status: 0,
            slot: 0,
            generation: 0,
        };
        let (answer, body) = self.call(header, &[TRUST_STATEMENT], CALL_MS)?;
        match Trust::decode(&body).filter(|_| answer.op == TRUST) {
            Some(trust) => Ok(trust),
            None => {
                self.live = false;
                Err(Error::Channel(-22))
            }
        }
    }

    /// `name`: the resolved name the address must be bound to, or `None`
    /// for an address the policy names literally.
    pub fn open(&mut self, name: Option<&str>, peer: Address) -> Result<Connection, Error> {
        let name = name.unwrap_or("");
        if name.len() > MAX_NAME {
            return Err(Error::Refused(Refusal::Malformed, 0));
        }
        let mut payload = Vec::with_capacity(7 + name.len());
        payload.extend_from_slice(&peer.port.to_be_bytes());
        payload.extend_from_slice(&peer.ip);
        payload.push(name.len() as u8);
        payload.extend_from_slice(name.as_bytes());
        let header = Header {
            op: OPEN,
            status: 0,
            slot: 0,
            generation: 0,
        };
        let (answer, body) = self.call(header, &payload, CALL_MS)?;
        if body.len() != 6 || body[..4] != peer.ip || body[4..] != peer.port.to_be_bytes() {
            self.live = false;
            return Err(Error::Channel(-22));
        }
        Ok(Connection {
            slot: answer.slot,
            generation: answer.generation,
            peer,
        })
    }

    /// One stream v1 operation on a connection; the count of bytes moved.
    fn op(&mut self, c: &Connection, op: u8, data: &[u8], capacity: usize, out: &mut [u8]) -> Result<(usize, u8), Error> {
        let mut inner = vec![0u8; 12 + data.len()];
        inner[0] = stream::VERSION;
        inner[1] = op;
        inner[4..8].copy_from_slice(&c.peer.ip);
        inner[8..10].copy_from_slice(&c.peer.port.to_be_bytes());
        let count = if op == stream::WRITE { data.len() } else { capacity };
        inner[10..12].copy_from_slice(&(count as u16).to_be_bytes());
        inner[12..].copy_from_slice(data);
        let header = Header {
            op: STREAM,
            status: 0,
            slot: c.slot,
            generation: c.generation,
        };
        let (_, body) = self.call(header, &inner, CALL_MS)?;
        if body.len() < 12 || body[0] != stream::VERSION || body[1] != op || body[4..10] != inner[4..10] {
            self.live = false;
            return Err(Error::Channel(-22));
        }
        if body[2] != 0 {
            return Err(Error::Stream(stream::Error::decode(body[2]).unwrap_or(stream::Error::Invalid)));
        }
        let n = u16::from_be_bytes([body[10], body[11]]) as usize;
        match op {
            stream::READ => {
                if n == 0 || n > capacity || body.len() != 12 + n || n > out.len() {
                    self.live = false;
                    return Err(Error::Channel(-22));
                }
                out[..n].copy_from_slice(&body[12..12 + n]);
                Ok((n, 0))
            }
            stream::WRITE => Ok((n, 0)),
            _ => Ok((n, body.get(12).copied().unwrap_or(0))),
        }
    }

    /// CONNECT, then STATUS until established or `deadline_ms` passes.
    pub fn connect(&mut self, c: &Connection, deadline_ms: u64) -> Result<(), Error> {
        let (_, flags) = self.op(c, stream::CONNECT, &[], 0, &mut [])?;
        let mut flags = flags;
        while flags & 1 == 0 {
            if self.pipe.now_ms() >= deadline_ms {
                return Err(Error::Stream(stream::Error::Timeout));
            }
            (self.pause)(5);
            flags = self.op(c, stream::STATUS, &[], 0, &mut [])?.1;
        }
        Ok(())
    }

    pub fn write(&mut self, c: &Connection, data: &[u8]) -> Result<usize, Error> {
        let data = &data[..data.len().min(stream::MAX_IO)];
        self.op(c, stream::WRITE, data, 0, &mut []).map(|(n, _)| n)
    }

    /// `Err(Stream(Again))`: nothing yet; `Err(Stream(Eof))`: the peer is done.
    pub fn read(&mut self, c: &Connection, out: &mut [u8]) -> Result<usize, Error> {
        let capacity = out.len().min(stream::MAX_IO);
        self.op(c, stream::READ, &[], capacity, out).map(|(n, _)| n)
    }

    pub fn shutdown_write(&mut self, c: &Connection) -> Result<(), Error> {
        self.op(c, stream::SHUTDOWN_WRITE, &[], 0, &mut []).map(|_| ())
    }

    /// Releases the grant (the issuer aborts what is left of the connection).
    pub fn close(&mut self, c: &Connection) -> Result<(), Error> {
        let header = Header {
            op: CLOSE,
            status: 0,
            slot: c.slot,
            generation: c.generation,
        };
        self.call(header, &[], CALL_MS).map(|_| ())
    }

    pub fn now_ms(&self) -> u64 {
        self.pipe.now_ms()
    }
}

#[cfg(test)]
mod tests;
