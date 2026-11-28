//! Bounded Ethernet policy for the private QEMU owner profile.

use super::serve::TcpTransport;

pub const PROFILE: &str = "qemu-private-v1";
pub const LOCAL: [u8; 4] = [10, 0, 2, 15];
pub const PREFIX: u8 = 24;
pub const GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const SSH_PORT: u16 = 22;
const RECEIVE_BUDGET: usize = 8;
const DNS: [u8; 4] = [10, 0, 2, 3];
const BROADCAST: [u8; 4] = [255; 4];
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;
const FIN: u8 = 1;
const SSH_SLOTS: usize = 16;
const EGRESS_SLOTS: usize = 32;
const PENDING_MS: u64 = 10_000;
const TCP_IDLE_MS: u64 = 120_000;
const UDP_IDLE_MS: u64 = 15_000;
/// The kernel's NIC results for a link that is gone: no carrier (the
/// crate's `NIC_NO_CARRIER`) and the disabled latch. Literal because the
/// native engine's host tests include this file outside this crate.
pub(crate) const NO_CARRIER: i64 = -100;
const DISABLED: i64 = -5;

pub fn parse_profile(bytes: &[u8]) -> Result<bool, &'static str> {
    match bytes {
        b"qemu-private-v1" | b"qemu-private-v1\n" => Ok(true),
        b"off" | b"off\n" => Ok(false),
        _ => Err("expected one profile name: qemu-private-v1 or off"),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub ingress_admitted: u64,
    pub ingress_dropped: u64,
    pub egress_admitted: u64,
    pub egress_dropped: u64,
    pub state_full: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Tuple {
    remote: [u8; 4],
    remote_port: u16,
    local_port: u16,
    protocol: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    IncomingSyn,
    OutgoingSyn,
    Open,
    PendingReset,
    TimeWait,
}

#[derive(Clone, Copy)]
struct Flow {
    tuple: Tuple,
    phase: Phase,
    deadline: u64,
}

struct Table<const N: usize> {
    entries: [Option<Flow>; N],
}

impl<const N: usize> Table<N> {
    const fn new() -> Self {
        Self { entries: [None; N] }
    }

    fn find(&self, tuple: Tuple) -> Option<usize> {
        self.entries
            .iter()
            .position(|flow| flow.is_some_and(|f| f.tuple == tuple))
    }

    fn expire(&mut self, now: u64) {
        for entry in &mut self.entries {
            if entry.is_some_and(|flow| now >= flow.deadline) {
                *entry = None;
            }
        }
    }

    fn space(&self, tuple: Tuple) -> Option<usize> {
        self.find(tuple)
            .or_else(|| self.entries.iter().position(Option::is_none))
    }
}

#[derive(Clone, Copy)]
enum Update {
    None,
    Ssh(usize, Option<Flow>),
    Egress(usize, Flow),
    Dhcp([u8; 4], u64),
    Full,
}

pub(crate) struct Filter {
    mac: [u8; 6],
    ssh: Table<SSH_SLOTS>,
    egress: Table<EGRESS_SLOTS>,
    dhcp: Option<([u8; 4], u64)>,
    now: u64,
    counters: Counters,
}

impl Filter {
    pub(crate) const fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            ssh: Table::new(),
            egress: Table::new(),
            dhcp: None,
            now: 0,
            counters: Counters {
                ingress_admitted: 0,
                ingress_dropped: 0,
                egress_admitted: 0,
                egress_dropped: 0,
                state_full: 0,
            },
        }
    }

    pub(crate) fn counters(&self) -> Counters {
        self.counters
    }

    pub(crate) fn reset(&mut self) {
        self.ssh = Table::new();
        self.egress = Table::new();
        self.dhcp = None;
    }

    /// The link lost carrier, refused a frame, or refused an observation.
    /// Return state for the owner's own requests and handshakes still
    /// pending is forgotten: the far side may not be the same after
    /// recovery, and the owner fences those users on the same signal.
    ///
    /// An admitted management tuple stays. The engine keeps that socket
    /// across a carrier gap and only a handshake can create an entry, so
    /// forgetting it here would leave an established session whose every
    /// later segment is dropped. Its lifetime is the engine's:
    /// `reconcile_ssh` removes the entry when the engine no longer holds
    /// the socket.
    pub(crate) fn link_lost(&mut self) {
        for entry in &mut self.ssh.entries {
            if entry.is_some_and(|flow| flow.phase == Phase::IncomingSyn) {
                *entry = None;
            }
        }
        self.egress = Table::new();
        self.dhcp = None;
    }

    /// One link observation: `usable` when the reading was answered and
    /// showed carrier on an enabled device.
    pub(crate) fn observe(&mut self, usable: bool) {
        if !usable {
            self.link_lost();
        }
    }

    fn link_result<T>(&mut self, result: Result<T, i64>) -> Result<T, i64> {
        if matches!(result, Err(NO_CARRIER | DISABLED)) {
            self.link_lost();
        }
        result
    }

    fn age(&mut self, now: u64) {
        if now < self.now {
            self.reset();
        }
        self.now = now;
        self.ssh.expire(now);
        self.egress.expire(now);
        if self.dhcp.is_some_and(|(_, deadline)| now >= deadline) {
            self.dhcp = None;
        }
    }

    /// Reconcile open and terminal policy entries against owner-side sockets.
    /// A live transport can stay idle without receiving unverified traffic
    /// as a clock update. An observation cannot create a new policy entry.
    pub(crate) fn reconcile_ssh(
        &mut self,
        now: u64,
        transport: impl Fn([u8; 4], u16) -> Option<TcpTransport>,
    ) {
        self.age(now);
        for entry in &mut self.ssh.entries {
            let Some(flow) = entry.as_mut().filter(|flow| flow.phase != Phase::IncomingSyn) else {
                continue;
            };
            let Some(state) = transport(flow.tuple.remote, flow.tuple.remote_port) else {
                *entry = None;
                continue;
            };
            flow.phase = match state {
                TcpTransport::Live => Phase::Open,
                TcpTransport::PendingReset => Phase::PendingReset,
                TcpTransport::TimeWait => Phase::TimeWait,
            };
            flow.deadline = now.saturating_add(TCP_IDLE_MS);
        }
    }

    pub(crate) fn receive(&mut self, now: u64, frame: &[u8]) -> bool {
        self.age(now);
        let update = self.inspect(frame, false);
        if let Some(update) = update.filter(|update| !matches!(update, Update::Full)) {
            self.commit(update);
            self.counters.ingress_admitted = self.counters.ingress_admitted.saturating_add(1);
            true
        } else {
            self.account_capacity(update);
            self.counters.ingress_dropped = self.counters.ingress_dropped.saturating_add(1);
            false
        }
    }

    pub(crate) fn read<const N: usize>(
        &mut self,
        buffer: &mut [u8; N],
        mut timeout: u64,
        clock: impl Fn() -> u64,
        mut receive: impl FnMut(&mut [u8; N], u64) -> Result<Option<usize>, i64>,
    ) -> Result<Option<usize>, i64> {
        for _ in 0..RECEIVE_BUDGET {
            let received = receive(buffer, timeout);
            let Some(length) = self.link_result(received)? else {
                return Ok(None);
            };
            if self.receive(clock(), buffer.get(..length).unwrap_or(&[])) {
                return Ok(Some(length));
            }
            timeout = 0;
        }
        Ok(None)
    }

    /// An intentional policy discard completes with ordinary Ethernet drop
    /// semantics. Only successful physical sends establish or refresh state.
    pub(crate) fn send(
        &mut self,
        now: u64,
        frame: &[u8],
        transmit: impl FnOnce() -> Result<(), i64>,
    ) -> Result<(), i64> {
        self.age(now);
        let update = self.inspect(frame, true);
        if let Some(update) = update.filter(|update| !matches!(update, Update::Full)) {
            let sent = transmit();
            self.link_result(sent)?;
            self.commit(update);
            self.counters.egress_admitted = self.counters.egress_admitted.saturating_add(1);
        } else {
            self.account_capacity(update);
            self.counters.egress_dropped = self.counters.egress_dropped.saturating_add(1);
        }
        Ok(())
    }

    fn account_capacity(&mut self, update: Option<Update>) {
        if matches!(update, Some(Update::Full)) {
            self.counters.state_full = self.counters.state_full.saturating_add(1);
        }
    }

    fn commit(&mut self, update: Update) {
        match update {
            Update::Ssh(index, flow) => self.ssh.entries[index] = flow,
            Update::Egress(index, flow) => self.egress.entries[index] = Some(flow),
            Update::Dhcp(id, deadline) => self.dhcp = Some((id, deadline)),
            Update::None | Update::Full => {}
        }
    }

    fn inspect(&self, frame: &[u8], outgoing: bool) -> Option<Update> {
        let header = frame.get(..14)?;
        let broadcast_or_multicast = header[0] & 1 != 0;
        if frame.len() > 1514
            || (outgoing && header[6..12] != self.mac)
            || (!outgoing && header[..6] != self.mac && !broadcast_or_multicast)
        {
            return None;
        }
        let payload = &frame[14..];
        match word(&header[12..]) {
            0x0806 => arp(payload, &header[6..12], outgoing).then_some(Update::None),
            0x0800 => self.ipv4(payload, outgoing, broadcast_or_multicast),
            0x86dd => ipv6_control(payload).then_some(Update::None),
            _ => None,
        }
    }

    fn ipv4(&self, bytes: &[u8], outgoing: bool, multicast: bool) -> Option<Update> {
        let ip = Ipv4::parse(bytes, false)?;
        if ip.protocol == 17 {
            let udp = Udp::parse(ip.payload)?;
            if let Some(update) = self.dhcp(&ip, &udp, outgoing) {
                return Some(update);
            }
        }
        let (local, remote) = if outgoing {
            (ip.source, ip.destination)
        } else {
            (ip.destination, ip.source)
        };
        if local != LOCAL || !private_peer(remote) || multicast {
            return None;
        }

        match ip.protocol {
            6 => self.tcp(ip.payload, remote, outgoing),
            17 => self.dns(ip.payload, remote, outgoing),
            1 if !outgoing => self.feedback(ip.payload),
            _ => None,
        }
    }

    fn tcp(&self, tcp: &[u8], remote: [u8; 4], outgoing: bool) -> Option<Update> {
        let tcp = tcp.get(..).filter(|tcp| tcp.len() >= 20)?;
        let size = usize::from(tcp[12] >> 4) * 4;
        if !(20..=tcp.len()).contains(&size) {
            return None;
        }
        let tuple = tuple(tcp, remote, 6, outgoing)?;
        let flags = tcp[13];
        let syn = flags & (SYN | ACK | RST | FIN) == SYN;
        let syn_ack = flags & (SYN | ACK | RST | FIN) == SYN | ACK;
        let deadline = self.now.saturating_add(TCP_IDLE_MS);

        if tuple.local_port == SSH_PORT {
            if let Some(index) = self.ssh.find(tuple) {
                let phase = self.ssh.entries[index]?.phase;
                if outgoing && flags & RST != 0 {
                    return Some(Update::Ssh(index, None));
                }
                if phase == Phase::PendingReset {
                    return None;
                }
                if phase == Phase::TimeWait && !(outgoing && syn_ack) {
                    let reply = outgoing && flags == ACK && tcp.len() == size;
                    let peer_control = !outgoing && (syn || flags & (SYN | RST | FIN) == FIN);
                    return (reply || peer_control).then_some(Update::None);
                }
                let pending = phase == Phase::IncomingSyn;
                if outgoing && (!pending || syn_ack) {
                    return Some(Update::Ssh(
                        index,
                        Some(Flow {
                            tuple,
                            phase: Phase::Open,
                            deadline,
                        }),
                    ));
                }
                return (!outgoing && (!pending || syn)).then_some(Update::None);
            }
            if !outgoing && syn {
                let flow = Flow {
                    tuple,
                    phase: Phase::IncomingSyn,
                    deadline: self.now.saturating_add(PENDING_MS),
                };
                // TIME-WAIT still answers late FINs while space is available,
                // but it cannot consume a slot needed by a new private SYN.
                let index = self.ssh.space(tuple).or_else(|| {
                    self.ssh.entries.iter().position(|entry| {
                        entry.is_some_and(|flow| flow.phase == Phase::TimeWait)
                    })
                });
                return Some(index.map_or(Update::Full, |i| Update::Ssh(i, Some(flow))));
            }
            return None;
        }

        let existing = self.egress.find(tuple);
        if !outgoing {
            let flow = self.egress.entries[existing?]?;
            return (flow.phase == Phase::Open || syn_ack || flags & RST != 0)
                .then_some(Update::None);
        }
        if !syn && existing.is_none() {
            return None;
        }
        let (phase, deadline) = if syn {
            (Phase::OutgoingSyn, self.now.saturating_add(PENDING_MS))
        } else {
            (Phase::Open, deadline)
        };
        let flow = Flow {
            tuple,
            phase,
            deadline,
        };
        Some(
            self.egress
                .space(tuple)
                .map_or(Update::Full, |i| Update::Egress(i, flow)),
        )
    }

    fn dns(&self, bytes: &[u8], remote: [u8; 4], outgoing: bool) -> Option<Update> {
        let tuple = tuple(bytes, remote, 17, outgoing)?;
        if remote != DNS || tuple.remote_port != 53 || tuple.local_port < 1024 {
            return None;
        }
        if !outgoing {
            return self.egress.find(tuple).map(|_| Update::None);
        }
        let flow = Flow {
            tuple,
            phase: Phase::Open,
            deadline: self.now.saturating_add(UDP_IDLE_MS),
        };
        Some(
            self.egress
                .space(tuple)
                .map_or(Update::Full, |i| Update::Egress(i, flow)),
        )
    }

    fn dhcp(&self, ip: &Ipv4<'_>, udp: &Udp<'_>, outgoing: bool) -> Option<Update> {
        let request = outgoing
            && udp.source == 68
            && udp.destination == 67
            && (ip.source == [0; 4] || ip.source == LOCAL)
            && (ip.destination == BROADCAST || ip.destination == GATEWAY);
        let reply = !outgoing
            && udp.source == 67
            && udp.destination == 68
            && ip.source == GATEWAY
            && (ip.destination == BROADCAST || ip.destination == LOCAL);
        if !(request || reply)
            || udp.payload.get(1..3)? != [1, 6]
            || udp.payload.get(236..240)? != [99, 130, 83, 99]
            || udp.payload.get(28..34)? != self.mac
        {
            return None;
        }
        let id: [u8; 4] = udp.payload[4..8].try_into().ok()?;
        match udp.payload[0] {
            1 if request => Some(Update::Dhcp(id, self.now.saturating_add(UDP_IDLE_MS))),
            2 if reply && self.dhcp.is_some_and(|(sent, _)| sent == id) => Some(Update::None),
            _ => None,
        }
    }

    fn feedback(&self, icmp: &[u8]) -> Option<Update> {
        if !matches!(*icmp.first()?, 3 | 11) {
            return None;
        }
        let quoted = Ipv4::parse(icmp.get(8..)?, true)?;
        if quoted.source != LOCAL || !matches!(quoted.protocol, 6 | 17) {
            return None;
        }
        let tuple = tuple(quoted.payload, quoted.destination, quoted.protocol, true)?;
        let ssh_sent = self.ssh.find(tuple).is_some_and(|index| {
            self.ssh.entries[index].is_some_and(|flow| flow.phase == Phase::Open)
        });
        (ssh_sent || self.egress.find(tuple).is_some()).then_some(Update::None)
    }
}

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn tuple(bytes: &[u8], remote: [u8; 4], protocol: u8, outgoing: bool) -> Option<Tuple> {
    let ports = bytes.get(..4)?;
    let (from, to) = (word(ports), word(&ports[2..]));
    if from == 0 || to == 0 {
        return None;
    }
    let (local_port, remote_port) = if outgoing { (from, to) } else { (to, from) };
    Some(Tuple {
        remote,
        remote_port,
        local_port,
        protocol,
    })
}

fn private_peer(ip: [u8; 4]) -> bool {
    ip[..3] == LOCAL[..3] && ip != LOCAL && (1..=254).contains(&ip[3])
}

struct Ipv4<'a> {
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    payload: &'a [u8],
}

impl<'a> Ipv4<'a> {
    fn parse(bytes: &'a [u8], quote: bool) -> Option<Self> {
        let header = bytes.get(..20)?;
        let size = usize::from(header[0] & 15) * 4;
        let total = usize::from(word(&header[2..]));
        if header[0] >> 4 != 4
            || size < 20
            || size > total
            || word(&header[6..]) & 0xbfff != 0
            || header[8] == 0
            || (!quote && total > bytes.len())
        {
            return None;
        }
        Some(Self {
            source: header[12..16].try_into().ok()?,
            destination: header[16..20].try_into().ok()?,
            protocol: header[9],
            payload: bytes.get(size..total.min(bytes.len()))?,
        })
    }
}

struct Udp<'a> {
    source: u16,
    destination: u16,
    payload: &'a [u8],
}

impl<'a> Udp<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let header = bytes.get(..8)?;
        let size = usize::from(word(&header[4..]));
        if size != bytes.len() {
            return None;
        }
        Some(Self {
            source: word(header),
            destination: word(&header[2..]),
            payload: &bytes[8..],
        })
    }
}

fn arp(bytes: &[u8], source_mac: &[u8], outgoing: bool) -> bool {
    let Some(header) = bytes.get(..28) else {
        return false;
    };
    if header[..6] != [0, 1, 8, 0, 6, 4]
        || !matches!(word(&header[6..]), 1 | 2)
        || header[8..14] != *source_mac
    {
        return false;
    }
    let from = header[14..18].try_into().expect("fixed IPv4");
    let to = header[24..28].try_into().expect("fixed IPv4");
    if outgoing {
        from == LOCAL && (private_peer(to) || to == LOCAL)
    } else {
        to == LOCAL && (private_peer(from) || from == [0; 4])
    }
}

fn link_local(bytes: &[u8]) -> bool {
    bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
}

fn ipv6_control(bytes: &[u8]) -> bool {
    let Some(ip) = bytes.get(..40) else {
        return false;
    };
    if ip[0] >> 4 != 6 || ip[6] != 58 {
        return false;
    }
    let source = &ip[8..24];
    let destination = &ip[24..40];
    if !link_local(destination) && destination[..2] != [0xff, 0x02] {
        return false;
    }
    let Some(icmp) = bytes.get(40..40 + usize::from(word(&ip[4..]))) else {
        return false;
    };
    if icmp.len() < 8 || icmp[1] != 0 {
        return false;
    }
    match icmp[0] {
        2 => {
            // A Packet Too Big quotes a local link-scope ICMPv6 packet.
            let Some(quote) = icmp.get(8..49) else {
                return false;
            };
            link_local(destination)
                && quote[0] >> 4 == 6
                && quote[6] == 58
                && quote[8..24] == *destination
                && matches!(quote[40], 133..=136)
        }
        133 => ip[7] == 255 && (link_local(source) || source == [0; 16]),
        134 => ip[7] == 255 && link_local(source) && icmp.len() >= 16,
        135 => ip[7] == 255 && (link_local(source) || source == [0; 16]) && icmp.len() >= 24,
        136 => ip[7] == 255 && link_local(source) && icmp.len() >= 24,
        _ => false,
    }
}

#[cfg(test)]
#[path = "frame_policy/tests.rs"]
mod tests;
