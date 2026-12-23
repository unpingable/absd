//! Private to the single-peer diagnostic. The engine handles DAD, ND and
//! Echo. Recheck correspondence and spend the reply before calling the NIC.
use super::native_wire6 as wire6;
use absd_net::{FRAME_MAX, Link, LinkReading};

use std::{cell::RefCell, rc::Rc, vec::Vec};

pub const LOCAL: [u8; 16] = [0xfd, 0, 0xab, 0x5d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15];
const PEER: [u8; 16] = [0xfd, 0, 0xab, 0x5d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Again,
    Spent,
    Stale,
    Exhausted,
    Interrupted,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Observation {
    pub identifier: u16,
    pub sequence: u16,
    pub icmp_bytes: usize,
    pub submitted_at_ms: u64,
}

#[derive(Default)]
pub struct Gate {
    last: u64,
    until: u64,
    missed: u64,
    active: bool,
    retired: bool,
    consumed: bool,
    received: u16,
    defenses: u8,
    last_defense: Option<u64>,
    request: Option<Vec<u8>>,
    attempted: bool,
    submitted: Option<u64>,
}

impl Gate {
    pub fn start<L: Link>(link: &L, start: u64) -> Result<Self, Error> {
        let missed = link.read().ok_or(Error::Interrupted)?.rx_missed;
        let mut gate = Self {
            last: start,
            until: start.checked_add(3000).ok_or(Error::Interrupted)?,
            missed,
            ..Self::default()
        };
        gate.check(link)?;
        Ok(gate)
    }
    pub fn check<L: Link>(&mut self, link: &L) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Stale);
        }
        let now = link.now_ms();
        if now < self.last
            || now >= self.until
            || !link
                .read()
                .is_some_and(|r| r.link_up && !r.disabled && r.rx_missed == self.missed)
        {
            self.retire();
            return Err(Error::Interrupted);
        }
        self.last = now;
        Ok(())
    }
    pub fn activate(&mut self) -> Result<u64, Error> {
        if self.retired {
            return Err(Error::Stale);
        }
        if self.active {
            return Err(Error::Exhausted);
        }
        self.until = self.last.checked_add(8000).ok_or(Error::Interrupted)?;
        self.active = true;
        Ok(self.until)
    }
    pub fn retire(&mut self) {
        self.retired = true;
        self.request = None;
        self.submitted = None;
    }
    pub fn effects(&self) -> u8 {
        u8::from(self.attempted)
    }
    pub fn observe(&mut self) -> Result<Observation, Error> {
        if self.retired {
            return Err(Error::Stale);
        }
        if self.consumed {
            return Err(Error::Spent);
        }
        let submitted_at_ms = self.submitted.ok_or(Error::Again)?;
        let frame = self.request.take().ok_or(Error::Stale)?;
        self.consumed = true;
        Ok(Observation {
            identifier: u16::from_be_bytes([frame[58], frame[59]]),
            sequence: u16::from_be_bytes([frame[60], frame[61]]),
            icmp_bytes: frame.len() - 54,
            submitted_at_ms,
        })
    }
    fn received(&mut self, f: &[u8], mac: [u8; 6]) -> Result<(), i64> {
        self.received += 1;
        if self.received > 128 || conflict(f, mac) {
            self.retire();
            return Err(-5);
        }
        Ok(())
    }
    fn defense(&mut self) -> Result<(), i64> {
        if self.defenses >= 4
            || self
                .last_defense
                .is_some_and(|t| self.last.saturating_sub(t) < 1000)
        {
            self.retire();
            return Err(-5);
        }
        self.defenses += 1;
        self.last_defense = Some(self.last);
        Ok(())
    }
    fn admit(&mut self, f: &[u8], mac: [u8; 6]) -> bool {
        if !self.active
            || self.retired
            || self.attempted
            || self.request.is_some()
            || !(62..=1294).contains(&f.len())
            || f[..6] != mac
            || f[6] & 1 != 0
            || f[6..12] == mac
            || f[6..12] == [0; 6]
            || !echo(f, PEER, LOCAL, 128)
        {
            return false;
        }
        self.request = Some(f.to_vec());
        true
    }
    fn spend(&mut self, f: &[u8]) -> bool {
        let Some(req) = self.request.as_ref() else {
            return false;
        };
        if self.retired
            || self.attempted
            || f.len() != req.len()
            || f[..6] != req[6..12]
            || f[6..12] != req[..6]
            || f[58..] != req[58..]
            || !echo(f, LOCAL, PEER, 129)
        {
            return false;
        }
        self.attempted = true;
        true
    }
}
fn echo(f: &[u8], src: [u8; 16], dst: [u8; 16], kind: u8) -> bool {
    f[12..14] == [0x86, 0xdd]
        && f[14] >> 4 == 6
        && f[20] == 58
        && f[21] != 0
        && usize::from(u16::from_be_bytes([f[18], f[19]])) == f.len() - 54
        && f[22..38] == src
        && f[38..54] == dst
        && f[54..56] == [kind, 0]
        && wire6::checksum(src, dst, 58, &f[54..]) == 0
}
fn conflict(f: &[u8], mac: [u8; 6]) -> bool {
    if !nd(f) {
        return false;
    }
    let Ok(ip) = wire6::parse_ipv6(&f[14..]) else {
        return false;
    };
    let Ok(icmp) = wire6::parse_icmpv6(&ip) else {
        return false;
    };
    let Ok(msg) = wire6::parse_nd(&ip, &icmp) else {
        return false;
    };
    if msg.target != LOCAL {
        return false;
    }
    let all_nodes = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    match icmp.kind {
        136 => {
            (ip.destination == LOCAL && f[..6] == mac)
                || (ip.destination == all_nodes
                    && !msg.solicited
                    && f[..6] == wire6::multicast_mac(all_nodes))
        }
        135 => {
            ip.source == [0; 16]
                && ip.destination == wire6::solicited_node(LOCAL)
                && f[6..12] == mac
        }
        _ => false,
    }
}
fn nd(f: &[u8]) -> bool {
    f.len() >= 78 && f[12..14] == [0x86, 0xdd] && f[20] == 58 && matches!(f[54], 135 | 136)
}

pub struct Guard<L> {
    pub inner: L,
    pub gate: Rc<RefCell<Gate>>,
}
impl<L: Link> Guard<L> {
    fn check(&self) -> Result<(), i64> {
        self.gate.borrow_mut().check(&self.inner).map_err(|_| -5)
    }
}
impl<L: Link> Link for Guard<L> {
    fn mac(&self) -> [u8; 6] {
        self.inner.mac()
    }
    fn backend(&self) -> absd_net::NicBackend {
        self.inner.backend()
    }
    fn fill_entropy(&mut self, b: &mut [u8]) -> Result<(), i64> {
        self.inner.fill_entropy(b)
    }
    fn now_ms(&self) -> u64 {
        self.inner.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.inner.pause(ms)
    }
    fn read(&self) -> Option<LinkReading> {
        self.inner.read()
    }
    fn receive(&mut self, b: &mut [u8; FRAME_MAX], timeout: u64) -> Result<Option<usize>, i64> {
        self.check()?;
        let result = self.inner.receive(b, timeout);
        self.check()?;
        match result {
            Ok(Some(n)) if n <= b.len() => {
                self.gate.borrow_mut().received(&b[..n], self.mac())?;
                // A filtered frame consumes receive budget. It is never
                // evidence of an empty ring during address discovery.
                if nd(&b[..n]) || self.gate.borrow_mut().admit(&b[..n], self.mac()) {
                    Ok(Some(n))
                } else {
                    Ok(Some(0))
                }
            }
            Ok(None) => Ok(None),
            _ => {
                self.gate.borrow_mut().retire();
                Err(-5)
            }
        }
    }
    fn send(&mut self, f: &[u8]) -> Result<(), i64> {
        self.check()?;
        let reply = !nd(f);
        if !reply && f[54] == 136 && f[38] == 0xff {
            self.gate.borrow_mut().defense()?;
        }
        if reply && !self.gate.borrow_mut().spend(f) {
            self.gate.borrow_mut().retire();
            return Err(-5);
        }
        if let Err(code) = self.inner.send(f) {
            self.gate.borrow_mut().retire();
            return Err(code);
        }
        self.check()?;
        if reply {
            let mut g = self.gate.borrow_mut();
            g.submitted = Some(g.last);
        }
        Ok(())
    }
}
