//! Shared direct-server framing, conflict detection and lease deadlines.
//! Installed service policy lives in [`managed`].
//! RFC 2131/2132 supply DHCP; RFC 5227 supplies the bounded ARP probe shape.
//! Managed acquisition starts without a remembered lease.
use super::*;

pub mod managed;
pub mod routes;

pub const ACQUIRE_MS: u64 = 20_000;
pub const ACTIVE_MS: u64 = 8_000;
pub const DNS_LOCAL_PORT: u16 = 7204;
const REFUSED: i64 = -125;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Malformed,
    Clock,
    Timeout,
    Link,
    Conflict,
    Nak,
    Retired,
    Engine,
    /// No entropy for the DHCP transaction ID; refused.
    Entropy,
}

/// Trusted construction selects this controlled, direct-server fixture.
/// Fields are private: DHCP bytes cannot change the authorization rule.
#[derive(Clone, Copy)]
pub struct Policy {
    server: [u8; 4],
    server_mac: [u8; 6],
    address: [u8; 4],
    mask: [u8; 4],
    prefix: u8,
    lifecycle: bool,
}
impl Policy {
    pub const fn fixture() -> Self {
        Self {
            server: [192, 0, 2, 1],
            server_mac: [0x52, 0x55, 0, 0, 3, 1],
            address: [192, 0, 2, 100],
            mask: [255, 255, 255, 0],
            prefix: 24,
            lifecycle: false,
        }
    }

    /// Keep the DHCP socket for the same explicitly authorized direct-server
    /// binding. Server, address, route and resolver replacement stay refused.
    pub const fn direct_lifecycle() -> Self {
        Self {
            lifecycle: true,
            ..Self::fixture()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: [u8; 4],
    pub resolver: [u8; 4],
    pub xid: u32,
    /// Conservative origin: first successful selecting REQUEST submission.
    pub request_ms: u64,
    pub renew_ms: u64,
    pub rebind_ms: u64,
    pub expires_ms: u64,
}

fn conflict(frame: &[u8], mac: [u8; 6], address: [u8; 4], probing: bool) -> bool {
    if frame.len() < 42
        || frame[12..14] != [8, 6]
        || frame[14..20] != [0, 1, 8, 0, 6, 4]
        || !matches!(u16::from_be_bytes([frame[20], frame[21]]), 1 | 2)
        || (probing && frame[6..12] != frame[22..28])
        || frame[22..28] == mac
    {
        return false;
    }
    frame[28..32] == address || (probing && frame[28..32] == [0; 4] && frame[38..42] == address)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Renewal {
    Unicast,
    Broadcast,
}

#[cfg_attr(not(feature = "dhcpv4"), allow(dead_code))]
#[derive(Clone, Copy)]
struct Message {
    kind: u8,
    xid: u32,
    address: [u8; 4],
    server: Option<[u8; 4]>,
    mask: Option<[u8; 4]>,
    routes: Result<routes::Routes, managed::Refusal>,
    dns: Option<[u8; 4]>,
    lease: Option<u32>,
    renew: Option<u32>,
    rebind: Option<u32>,
}
impl Message {

    fn timed_lease(self, request: u64, seconds: u64, resolver: [u8; 4]) -> Result<Lease, Error> {
        let t1 = self.renew.map(u64::from).unwrap_or(seconds / 2);
        let t2 = self.rebind.map(u64::from).unwrap_or(seconds * 7 / 8);
        if t1 == 0 || t1 >= t2 || t2 >= seconds {
            return Err(Error::Denied);
        }
        let stamp = |seconds: u64| {
            request
                .checked_add(seconds * 1000)
                .filter(|time| *time <= i64::MAX as u64)
                .ok_or(Error::Clock)
        };
        Ok(Lease {
            address: self.address,
            resolver,
            xid: self.xid,
            request_ms: request,
            renew_ms: stamp(t1)?,
            rebind_ms: stamp(t2)?,
            expires_ms: stamp(seconds)?,
        })
    }
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|s| u16::from_be_bytes([s[0], *s.get(1).unwrap_or(&0)]) as u32)
        .sum()
}
fn valid_sum(mut sum: u32) -> bool {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}
fn dhcp_traffic(frame: &[u8]) -> bool {
    if frame.len() < 34 || frame[12..14] != [8, 0] || frame[23] != 17 {
        return false;
    }
    let at = 14 + usize::from(frame[14] & 15) * 4;
    frame.len() >= at + 4
        && (matches!(word(frame, at), 67 | 68) || matches!(word(frame, at + 2), 67 | 68))
}

fn parse_message(
    frame: &[u8],
    inbound: bool,
    p: Policy,
    mac: [u8; 6],
    managed: bool,
) -> Result<Message, Error> {
    if frame.len() < 282
        || frame.len() > FRAME_MAX
        || frame[12..14] != [8, 0]
        || frame[14] != 0x45
        || frame[23] != 17
        || word(frame, 20) & 0x3fff != 0
        || usize::from(word(frame, 16)) + 14 != frame.len()
        || !valid_sum(sum(&frame[14..34]))
    {
        return Err(Error::Malformed);
    }
    let ip = &frame[14..];
    let udp = &frame[34..];
    if usize::from(word(udp, 4)) != udp.len() || udp.len() < 248 {
        return Err(Error::Malformed);
    }
    if word(udp, 6) != 0 && !valid_sum(sum(&ip[12..20]) + 17 + udp.len() as u32 + sum(udp)) {
        return Err(Error::Malformed);
    }
    let packet = &udp[8..];
    if packet[1..4] != [1, 6, 0]
        || packet[24..28] != [0; 4]
        || word(packet, 10) & 0x7fff != 0
        || packet[28..34] != mac
    {
        return Err(Error::Denied);
    }
    let client: [u8; 4] = packet[12..16].try_into().unwrap();
    if client != [0; 4] && !(p.lifecycle && client == p.address) {
        return Err(Error::Denied);
    }
    let mut _renewal = None;
    if inbound {
        if frame[6..12] != p.server_mac
            || (frame[..6] != mac && frame[..6] != [255; 6])
            || ip[12..16] != p.server
            || (ip[16..20] != [255; 4] && ip[16..20] != p.address)
            || word(udp, 0) != 67
            || word(udp, 2) != 68
            || packet[0] != 2
        {
            return Err(Error::Denied);
        }
    } else {
        if frame[6..12] != mac || word(udp, 0) != 68 || word(udp, 2) != 67 || packet[0] != 1 {
            return Err(Error::Denied);
        }
        if frame[..6] == [255; 6] && ip[16..20] == [255; 4] {
            if client == p.address && ip[12..16] == p.address {
                _renewal = Some(Renewal::Broadcast);
            } else if client != [0; 4] || ip[12..16] != [0; 4] {
                return Err(Error::Denied);
            }
        } else if client == p.address
            && ip[12..16] == p.address
            && frame[..6] == p.server_mac
            && ip[16..20] == p.server
        {
            _renewal = Some(Renewal::Unicast);
        } else {
            return Err(Error::Denied);
        }
    }
    if packet[236..240] != [99, 130, 83, 99] {
        return Err(Error::Malformed);
    }
    let mut options = [None; 62];
    // RFC 3396 concatenation, bounded by the checked Ethernet frame.
    let mut classless = alloc::vec::Vec::new();
    let mut seen = [false; 256];
    let mut at = 240;
    let mut ended = false;
    while at < packet.len() {
        let kind = packet[at] as usize;
        at += 1;
        if kind == 0 {
            continue;
        }
        if kind == 255 {
            ended = true;
            break;
        }
        let length = *packet.get(at).ok_or(Error::Malformed)? as usize;
        at += 1;
        if (seen[kind] && !(managed && kind == 121)) || at + length > packet.len() || kind == 52 {
            return Err(Error::Malformed);
        }
        seen[kind] = true;
        if kind == 121 && managed {
            classless.extend_from_slice(&packet[at..at + length]);
        } else if kind < options.len() {
            options[kind] = Some(&packet[at..at + length]);
        }
        let expected = match kind {
            53 => Some(1),
            61 if managed => Some(7),
            3 if managed => None,
            6 if managed && length > 0 && length.is_multiple_of(4) => None,
            1 | 3 | 6 | 50 | 51 | 54 | 58 | 59 => Some(4),
            _ => None,
        };
        if expected.is_some_and(|n| n != length) {
            return Err(Error::Malformed);
        }
        at += length;
    }
    if !ended || packet[at..].iter().any(|b| *b != 0) || !seen[53] {
        return Err(Error::Malformed);
    }
    if options[61].is_some_and(|id| id.len() != 7 || id[0] != 1 || id[1..] != mac) {
        return Err(Error::Denied);
    }
    let kind = options[53].unwrap()[0];
    if inbound && !matches!(kind, 2 | 5 | 6) {
        return Err(Error::Denied);
    }
    let address = packet[16..20].try_into().unwrap();
    if inbound && kind == 6 && address != [0; 4] {
        return Err(Error::Malformed);
    }
    let ip = |code: usize| -> Option<[u8; 4]> { options[code]?.get(..4)?.try_into().ok() };
    let mask = ip(1);
    let router = ip(3);
    let routes = if managed
        && !seen[121]
        && options[3].is_some_and(|bytes| bytes.is_empty() || !bytes.len().is_multiple_of(4))
    {
        Err(managed::Refusal::InvalidRouter)
    } else {
        routes::Routes::lease(
            address,
            u32::from_be_bytes(mask.unwrap_or_default()).leading_ones() as u8,
            router,
            seen[121].then_some(classless.as_slice()),
        )
    };
    Ok(Message {
        kind,
        xid: u32::from_be_bytes(packet[4..8].try_into().unwrap()),
        address,
        server: ip(54),
        mask,
        routes,
        dns: ip(6),
        lease: ip(51).map(u32::from_be_bytes),
        renew: ip(58).map(u32::from_be_bytes),
        rebind: ip(59).map(u32::from_be_bytes),
    })
}

fn arp(mac: [u8; 6], address: [u8; 4], announce: bool) -> [u8; 42] {
    let mut frame = [0; 42];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&mac);
    frame[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    frame[22..28].copy_from_slice(&mac);
    if announce {
        frame[28..32].copy_from_slice(&address);
    }
    frame[38..42].copy_from_slice(&address);
    frame
}

fn decline(mac: [u8; 6], policy: Policy, lease: Lease) -> [u8; 298] {
    let mut frame = [0; 298];
    frame[..6].fill(255);
    frame[6..12].copy_from_slice(&mac);
    frame[12..14].copy_from_slice(&[8, 0]);
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&284u16.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[30..34].fill(255);
    // Fold before complementing; the fixed IPv4 header can carry a sum > u16.
    let mut folded = sum(&frame[14..34]);
    while folded > 0xffff {
        folded = (folded & 0xffff) + (folded >> 16);
    }
    frame[24..26].copy_from_slice(&(!(folded as u16)).to_be_bytes());
    frame[34..36].copy_from_slice(&68u16.to_be_bytes());
    frame[36..38].copy_from_slice(&67u16.to_be_bytes());
    frame[38..40].copy_from_slice(&264u16.to_be_bytes());
    frame[42..46].copy_from_slice(&[1, 1, 6, 0]);
    frame[46..50].copy_from_slice(&lease.xid.to_be_bytes());
    frame[70..76].copy_from_slice(&mac);
    frame[278..282].copy_from_slice(&[99, 130, 83, 99]);
    frame[282..285].copy_from_slice(&[53, 1, 4]);
    frame[285..287].copy_from_slice(&[50, 4]);
    frame[287..291].copy_from_slice(&lease.address);
    frame[291..293].copy_from_slice(&[54, 4]);
    frame[293..297].copy_from_slice(&policy.server);
    frame[297] = 255;
    frame
}

#[cfg(test)]
mod tests;
