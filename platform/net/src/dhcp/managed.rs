//! Operator-selected DHCP on the served process's existing NIC. The
//! application stack sees ordinary traffic only while a binding is installed.
//! All acquisition, probe and retry steps are nonblocking. No lease survives
//! a carrier interruption, clock regression or restart.
use super::routes::{Routes, usable};
use super::{
    ACQUIRE_MS, Lease, Policy, REFUSED, arp, conflict, decline, dhcp_traffic, parse_message, sum,
};
use crate::{Config, FRAME_MAX, Link, LinkReading, NetError, NicBackend};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Discover = 1,
    Request = 3,
    Release = 7,
}

const MIN_LEASE_SECONDS: u32 = 60;
const SHORT_LEASE_BACKOFF_MS: u64 = 60_000;
const DEFEND_INTERVAL_MS: u64 = 10_000; // RFC 5227 §2.4(b)
// Initial jitter (1 s), two probe intervals (up to 2 s each), then
// two announcements 2 s apart and a final 2 s wait before installation.
const PROBE_WINDOW_MS: u64 = 11_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Acquiring,
    Bound { renew_ms: u64 },
    Renewing,
    Rebinding,
    Expired,
    LinkDown,
    Conflict,
    Nak,
    TooShort(u32),
}

/// Why the last offered lease was not used. Kept until a lease is accepted
/// or the link is lost, so the console can say why no address appeared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidRouter,
    BadRoutes,
    OnLinkSubnet,
    InvalidConfig,
    TooManyRoutes,
    /// The router is the address offered to us.
    RouterIsOurAddress,
    /// Any other failed validation (address, server, mask or lease fields).
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    pub phase: Phase,
    /// Zero while unbound.
    pub expires_ms: u64,
}

#[derive(Clone, Copy)]
struct Binding {
    peer: Policy,
    routes: Routes,
    lease: Lease,
}

#[derive(Clone, Copy)]
enum State {
    Waiting(Phase),
    Selecting,
    Requesting(Policy),
    Probing(Binding, u8),
    Live(Binding),
}

struct Client {
    state: State,
    pending: Option<Binding>,
    last: u64,
    next: u64,
    until: u64,
    xid: u32,
    sent: bool,
    request: Option<u64>,
    broadcast: bool,
    refusal: Option<Refusal>,
    // Survives renewal of this address. Reset when the address is retired.
    last_claim_ms: Option<u64>,
}

impl Client {
    fn new(now: u64) -> Self {
        Self {
            state: State::Waiting(Phase::Acquiring),
            pending: None,
            last: now,
            next: now,
            until: now,
            xid: 0,
            sent: false,
            request: None,
            broadcast: false,
            refusal: None,
            last_claim_ms: None,
        }
    }

    fn reset(&mut self, now: u64, phase: Phase, delay: u64) {
        let refusal = self.refusal.filter(|_| phase == Phase::Acquiring);
        *self = Self::new(now);
        self.refusal = refusal;
        self.state = State::Waiting(phase);
        self.next = now.saturating_add(delay);
    }

    fn status(&self) -> Status {
        let phase = match self.state {
            State::Waiting(reason) => reason,
            State::Live(b) => {
                return Status {
                    phase: if self.last >= b.lease.rebind_ms {
                        Phase::Rebinding
                    } else if self.last >= b.lease.renew_ms {
                        Phase::Renewing
                    } else {
                        Phase::Bound {
                            renew_ms: b.lease.renew_ms,
                        }
                    },
                    expires_ms: b.lease.expires_ms,
                };
            }
            _ => Phase::Acquiring,
        };
        Status {
            phase,
            expires_ms: 0,
        }
    }

    // Run at the frame boundary as well as the outer service loop. A blocked
    // child or a wait crossing expiry cannot give a queued frame extra time.
    fn check<L: Link>(&mut self, link: &L) -> bool {
        let now = link.now_ms();
        if now < self.last || link.read().is_none_or(|r| r.disabled || !r.link_up) {
            self.reset(now, Phase::LinkDown, 0);
            return false;
        }
        self.last = now;
        match self.state {
            State::Selecting | State::Requesting(_) if now >= self.until => {
                self.reset(now, Phase::Acquiring, 1000)
            }
            State::Live(b) | State::Probing(b, _) if now >= b.lease.expires_ms => {
                self.reset(now, Phase::Expired, 1000)
            }
            _ => {}
        }
        matches!(self.state, State::Live(_))
    }

    fn receive<L: Link>(&mut self, link: &mut L, frame: &[u8]) -> bool {
        let live = self.check(link);
        let mac = link.mac();
        if let State::Probing(b, _) | State::Live(b) = self.state
            && conflict(frame, mac, b.peer.address, !live)
        {
            if live
                && self
                    .last_claim_ms
                    .is_none_or(|at| self.last.saturating_sub(at) >= DEFEND_INTERVAL_MS)
            {
                // Record the claim even if the NIC refuses this submission.
                self.last_claim_ms = Some(self.last);
                let _ = link.send(&arp(mac, b.peer.address, true));
                return false;
            }
            self.reset(self.last, Phase::Conflict, 10_000);
            let _ = link.send(&decline(mac, b.peer, b.lease));
            return false;
        }
        if !dhcp_traffic(frame) {
            return live;
        }
        if !self.sent || frame.len() < 282 {
            return false;
        }
        // Direct servers only. Learn the candidate from this frame, then
        // require option 54, source, client identity and the outstanding
        // transaction to agree. Pin IP and Ethernet source until rebind.
        let server: [u8; 4] = frame[26..30].try_into().unwrap();
        let server_mac: [u8; 6] = frame[6..12].try_into().unwrap();
        let address = match self.state {
            State::Selecting => frame[58..62].try_into().unwrap(),
            State::Requesting(p) => p.address,
            State::Live(b) => b.peer.address,
            _ => return false,
        };
        if server_mac[0] & 1 != 0
            || server_mac == [0; 6]
            || server_mac == mac
            || !unicast(server)
            || !unicast(address)
            || server == address
        {
            return false;
        }
        let mut peer = Policy {
            server,
            server_mac,
            address,
            prefix: 0,
            mask: [0; 4],
            lifecycle: live,
        };
        let Ok(m) = parse_message(frame, true, peer, mac, true) else {
            return false;
        };
        if m.xid != self.xid || m.server != Some(server) {
            return false;
        }
        let selected = match self.state {
            State::Selecting if m.kind == 2 => {
                self.state = State::Requesting(peer);
                self.next = self.last;
                self.sent = false;
                return false;
            }
            State::Requesting(p) => Some(p),
            State::Live(b) if !self.broadcast => Some(b.peer),
            State::Live(_) => None,
            _ => return false,
        };
        if selected.is_some_and(|p| p.server != server || p.server_mac != server_mac) {
            return false;
        }
        let Some(request) = self.request else {
            return false;
        };
        if m.kind == 6 {
            self.reset(self.last, Phase::Nak, 1000);
            return false;
        }
        if m.kind != 5 || m.address != address {
            return false;
        }
        let (Some(mask), Some(seconds)) = (m.mask, m.lease) else {
            self.refusal = Some(Refusal::Other);
            return false;
        };
        let bits = u32::from_be_bytes(mask);
        let prefix = bits.leading_ones();
        if prefix == 0
            || prefix + bits.trailing_zeros() != 32
            || seconds == u32::MAX
            || !usable(address, prefix as u8, address)
            || !usable(address, prefix as u8, server)
        {
            self.refusal = Some(Refusal::Other);
            return false;
        }
        let routes = match m.routes {
            Ok(routes) => routes,
            Err(reason) => {
                self.refusal = Some(reason);
                return false;
            }
        };
        peer.prefix = prefix as u8;
        peer.mask = mask;
        // Only an explicit "resolver dhcp" grant may use this lease value.
        let Ok(lease) = m.timed_lease(request, u64::from(seconds), m.dns.unwrap_or_default())
        else {
            self.refusal = Some(Refusal::Other);
            return false;
        };
        let live = matches!(self.state, State::Live(_));
        if seconds < MIN_LEASE_SECONDS
            || (!live && lease.renew_ms.saturating_sub(self.last) <= PROBE_WINDOW_MS)
        {
            if !live {
                self.reset(self.last, Phase::TooShort(seconds), SHORT_LEASE_BACKOFF_MS);
            }
            return false;
        }
        if lease.renew_ms <= self.last {
            return false;
        }
        let binding = Binding {
            peer,
            routes,
            lease,
        };
        if let State::Live(old) = self.state {
            if old.peer.mask != mask || old.routes != routes {
                return false;
            }
            self.refusal = None;
            self.pending = Some(binding);
            self.next = lease.renew_ms;
        } else {
            self.refusal = None;
            self.state = State::Probing(binding, 0);
            self.next = self.last + u64::from(self.xid % 1001);
        }
        self.sent = false;
        self.request = None;
        self.broadcast = false;
        false
    }

    fn step<L: Link>(&mut self, link: &mut L) -> Option<Binding> {
        self.check(link);
        if let Some(binding) = self.pending.take() {
            return Some(binding);
        }
        let now = self.last;
        if now < self.next || link.read().is_none_or(|r| r.disabled || !r.link_up) {
            return None;
        }
        self.next = now.saturating_add(1000);
        if let State::Probing(b, n) = self.state {
            if now >= b.lease.renew_ms {
                let seconds = ((b.lease.expires_ms - b.lease.request_ms) / 1000) as u32;
                self.reset(now, Phase::TooShort(seconds), SHORT_LEASE_BACKOFF_MS);
            } else if n == 5 {
                return Some(b);
            } else if link.send(&arp(link.mac(), b.peer.address, n >= 3)).is_ok() {
                self.state = State::Probing(b, n + 1);
                self.next = now
                    + if n < 2 {
                        1000 + u64::from((self.xid >> (n * 5)) % 1001)
                    } else {
                        2000
                    };
            }
            return None;
        }
        let rebinding = matches!(self.state,State::Live(b) if now >= b.lease.rebind_ms);
        if matches!(self.state, State::Waiting(_))
            || (matches!(self.state, State::Live(_)) && (!self.sent || rebinding != self.broadcast))
        {
            let mut id = [0; 4];
            if link.fill_entropy(&mut id).is_err() {
                return None;
            }
            self.xid = u32::from_be_bytes(id);
            self.sent = false;
            self.request = None;
            if matches!(self.state, State::Waiting(_)) {
                self.state = State::Selecting;
                self.until = now.saturating_add(ACQUIRE_MS);
            }
        }
        let (kind, peer, src, unicast, deadline) = match self.state {
            State::Selecting => (Kind::Discover, None, [0; 4], false, self.until),
            State::Requesting(p) => (Kind::Request, Some(p), [0; 4], false, self.until),
            State::Live(b) => (
                Kind::Request,
                Some(b.peer),
                b.peer.address,
                !rebinding,
                if rebinding {
                    b.lease.expires_ms
                } else {
                    b.lease.rebind_ms
                },
            ),
            _ => return None,
        };
        let retry = if matches!(self.state, State::Live(_)) {
            ((deadline - now) / 2).max(1000)
        } else {
            4000 + u64::from(self.xid % 1000)
        };
        self.next = now.saturating_add(retry).min(deadline);
        if submit(link, kind, self.xid, peer, src, unicast).is_ok() {
            self.sent = true;
            self.broadcast = rebinding;
            if kind == Kind::Request {
                self.request.get_or_insert(now);
            }
        }
        None
    }
}

fn unicast(ip: [u8; 4]) -> bool {
    !matches!(ip[0], 0 | 127 | 224..=255)
}

fn submit<L: Link>(
    link: &mut L,
    kind: Kind,
    xid: u32,
    peer: Option<Policy>,
    src: [u8; 4],
    direct: bool,
) -> Result<(), i64> {
    let mac = link.mac();
    let mut frame = [0u8; 342];
    let (dest, ip) = if direct {
        let p = peer.ok_or(REFUSED)?;
        (p.server_mac, p.server)
    } else {
        ([255; 6], [255; 4])
    };
    frame[..6].copy_from_slice(&dest);
    frame[6..12].copy_from_slice(&mac);
    frame[12..15].copy_from_slice(&[8, 0, 0x45]);
    frame[16..18].copy_from_slice(&328u16.to_be_bytes());
    frame[22..24].copy_from_slice(&[64, 17]);
    frame[26..30].copy_from_slice(&src);
    frame[30..34].copy_from_slice(&ip);
    let mut checksum = sum(&frame[14..34]);
    while checksum > 0xffff {
        checksum = (checksum & 0xffff) + (checksum >> 16);
    }
    frame[24..26].copy_from_slice(&(!(checksum as u16)).to_be_bytes());
    frame[34..38].copy_from_slice(&[0, 68, 0, 67]);
    frame[38..40].copy_from_slice(&308u16.to_be_bytes());
    // Fixed Ethernet BOOTP header and client identity. The largest
    // selecting REQUEST fits in the 300-byte DHCP payload, padded with zero.
    let selecting = src == [0; 4];
    frame[42..45].copy_from_slice(&[1, 1, 6]);
    frame[46..50].copy_from_slice(&xid.to_be_bytes());
    if selecting {
        frame[52] = 0x80;
    }
    frame[54..58].copy_from_slice(&src);
    frame[70..76].copy_from_slice(&mac);
    frame[278..288].copy_from_slice(&[99, 130, 83, 99, 53, 1, kind as u8, 61, 7, 1]);
    frame[288..294].copy_from_slice(&mac);
    let mut at = 294;
    if let Some(peer) = peer {
        if selecting {
            frame[at..at + 2].copy_from_slice(&[50, 4]);
            frame[at + 2..at + 6].copy_from_slice(&peer.address);
            at += 6;
        }
        if selecting || kind == Kind::Release {
            frame[at..at + 2].copy_from_slice(&[54, 4]);
            frame[at + 2..at + 6].copy_from_slice(&peer.server);
            at += 6;
        }
    }
    if kind != Kind::Release {
        frame[at..at + 9].copy_from_slice(&[55, 7, 1, 121, 3, 6, 51, 58, 59]);
        at += 9;
    }
    frame[at] = 255;
    link.send(&frame)
}

/// No second NIC handle. Static mode passes frames through unchanged.
pub struct Managed<L> {
    link: L,
    client: Option<Client>,
}

impl<L: Link> Link for Managed<L> {
    fn mac(&self) -> [u8; 6] {
        self.link.mac()
    }
    fn now_ms(&self) -> u64 {
        self.link.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.link.pause(ms)
    }
    fn backend(&self) -> NicBackend {
        self.link.backend()
    }
    fn readiness_handle(&self) -> Option<u64> {
        self.link.readiness_handle()
    }
    fn read(&self) -> Option<LinkReading> {
        self.link.read()
    }
    fn link_up(&self) -> bool {
        self.link.link_up()
    }
    fn disabled(&self) -> bool {
        self.link.disabled()
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        self.link.fill_entropy(bytes)
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        if let Some(client) = &mut self.client
            && (!client.check(&self.link) || dhcp_traffic(frame))
        {
            return Err(REFUSED);
        }
        self.link.send(frame)
    }
    fn receive(&mut self, buf: &mut [u8; FRAME_MAX], ms: u64) -> Result<Option<usize>, i64> {
        let size = self.link.receive(buf, ms)?;
        if let (Some(n), Some(client)) = (size, &mut self.client)
            && (n > buf.len() || !client.receive(&mut self.link, &buf[..n]))
        {
            return Ok(None);
        }
        Ok(size)
    }
}

impl<L: Link> Managed<L> {
    pub fn automatic(&self) -> bool {
        self.client.is_some()
    }
    pub fn status(&self) -> Option<Status> {
        Some(self.client.as_ref()?.status())
    }
    pub fn resolver(&self) -> Option<[u8; 4]> {
        let State::Live(binding) = self.client.as_ref()?.state else {
            return None;
        };
        let resolver = binding.lease.resolver;
        (resolver != [0; 4]).then_some(resolver)
    }
    pub fn refusal(&self) -> Option<Refusal> {
        self.client.as_ref()?.refusal
    }
    pub fn new(link: L, automatic: bool) -> Self {
        let client = automatic.then(|| Client::new(link.now_ms()));
        Self { link, client }
    }
}

/// Both engines install a complete candidate before the frame gate opens.
/// Withdrawal closes the gate first, even if the owner is draining sockets.
pub trait Engine: crate::serve::Host {
    type Device: Link;
    fn managed(&mut self) -> &mut Managed<Self::Device>;
    fn refusal(&self) -> Option<Refusal>;
    fn lease_resolver(&mut self) -> Option<[u8; 4]> {
        let State::Live(binding) = self.managed().client.as_ref()?.state else {
            return None;
        };
        let resolver = binding.lease.resolver;
        (resolver != [0; 4]).then_some(resolver)
    }
    fn withdraw(&mut self);
    fn binding_changed(&mut self) {}
    fn current_binding(&self) -> crate::serve::Ipv4Binding {
        crate::serve::Host::ipv4_binding(self)
    }
    fn addressing_changed(&mut self, _previous: crate::serve::Ipv4Binding) {}
    fn install(
        &mut self,
        config: Config,
        routes: Routes,
        resolver: Option<[u8; 4]>,
    ) -> Result<(), NetError>;
    fn busy(&self) -> bool;

    fn validate_static(&self, config: Config) -> Result<(), NetError> {
        if !(1..=32).contains(&config.prefix_len) || config.rx_buffer == 0 || config.tx_buffer == 0
        {
            return Err(NetError::Config);
        }
        Ok(())
    }

    /// Configuration changes use the same drain boundary as static IPv4.
    /// None starts fresh discovery and cannot reuse a previous address.
    fn set_addressing(&mut self, config: Option<Config>) -> Result<(), NetError> {
        if self.busy() {
            return Err(NetError::InUse);
        }
        if let Some(config) = config {
            self.validate_static(config)?;
        }
        let previous = self.current_binding();
        let result = (|| {
            let _ = self.release_dhcp();
            if let Some(config) = config {
                self.managed().client = None;
                self.reconfigure_ipv4(config)?;
            } else {
                self.withdraw();
                self.managed().client = Some(Client::new(self.now_ms()));
            }
            Ok(())
        })();
        self.addressing_changed(previous);
        result
    }

    /// The owner retires listeners and endpoints on an unbound result.
    /// Reconfiguration refuses until that retirement has actually completed.
    fn drive_dhcp(&mut self) -> Option<Status> {
        let managed = self.managed();
        let client = managed.client.as_mut()?;
        let pending = client.step(&mut managed.link);
        if let Some(b) = pending {
            let config = Config {
                address: b.peer.address.into(),
                prefix_len: b.peer.prefix,
                gateway: b.routes.gateway().map(Into::into),
                ..self.config()
            };
            let resolver = (b.lease.resolver != [0; 4]).then_some(b.lease.resolver);
            let installed = self.install(config, b.routes, resolver);
            let client = self.managed().client.as_mut()?;
            match installed {
                Ok(()) => {
                    client.state = State::Live(b);
                    client.next = b.lease.renew_ms;
                    self.binding_changed();
                }
                Err(NetError::InUse) => {
                    if matches!(client.state, State::Live(_)) {
                        client.pending = Some(b);
                    }
                }
                Err(error) => {
                    client.reset(client.last, Phase::Acquiring, 1000);
                    client.refusal = Some(match error {
                        NetError::Exhausted => Refusal::TooManyRoutes,
                        NetError::Config => Refusal::InvalidConfig,
                        _ => Refusal::Other,
                    });
                }
            }
        }
        let managed = self.managed();
        let client = managed.client.as_mut()?;
        let live = client.check(&managed.link);
        let status = client.status();
        if !live && self.effective_ipv4().is_some() {
            self.withdraw();
        }
        Some(status)
    }

    /// One best-effort submission. Independent of transmission success the
    /// old lease cannot be used again. No submission after expiry.
    fn release_dhcp(&mut self) -> Option<Result<(), i64>> {
        let managed = self.managed();
        let client = managed.client.as_mut()?;
        client.check(&managed.link);
        let result = match client.state {
            State::Live(b) => Some(submit(
                &mut managed.link,
                Kind::Release,
                b.lease.xid,
                Some(b.peer),
                b.peer.address,
                true,
            )),
            _ => None,
        };
        client.reset(client.last, Phase::Acquiring, 0);
        self.withdraw();
        result
    }
}
