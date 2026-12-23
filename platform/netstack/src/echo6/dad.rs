//! One private link throughout address acquisition and the client grant.
use super::*;
pub const TOTAL_MS: u64 = 12_000;
pub const ACQUIRE_MS: u64 = 3_000;
pub const ACTIVE_MS: u64 = 8_000;
pub const OBSERVE_MS: u64 = 1_000;
pub const MAX_DEFENSES: u8 = 4;
pub(super) const REFUSED: i64 = -125;
const MAX_FRAMES: u16 = 128;
const ACQUIRE_CALLS: u32 = 4096;
const ACTIVE_CALLS: u32 = 32768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Entropy,
    Clock,
    Timeout,
    Link,
    Conflict,
    Ambiguous,
    Exhausted,
    Interrupted,
    Retired,
    Engine,
}

/// Trusted construction selects a fixed controlled direct-link profile.
/// Values in received frames cannot change it.
#[derive(Clone, Copy)]
pub struct Policy {
    pub(super) config: Config,
    pub(super) peer: absd_net::ipv6::Address,
}
impl Policy {
    pub const fn fixture() -> Self {
        let mut address = [0; 16];
        address[0] = 0xfd;
        address[2] = 0xab;
        address[3] = 0x5d;
        address[15] = 0x15;
        let mut peer = address;
        peer[15] = 2;
        Self {
            config: Config {
                address,
                prefix_len: 64,
                scope: 1,
            },
            peer: absd_net::ipv6::Address {
                ip: peer,
                port: 42010,
                scope: 1,
            },
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Observations {
    pub probes_submitted: u8,
    pub defenses_submitted: u8,
    pub received_frames: u16,
    pub malformed: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Tentative,
    Active,
    Retired,
}
pub(super) struct Guard {
    policy: Policy,
    mac: [u8; 6],
    phase: Phase,
    pub(super) last: u64,
    until: u64,
    deadline: u64,
    missed: u64,
    error: Option<Error>,
    last_defense: Option<u64>,
    defense_attempts: u8,
    calls: u32,
    observations: Observations,
}
impl Guard {
    fn new(
        policy: Policy,
        mac: [u8; 6],
        start: u64,
        now: u64,
        link: Option<LinkReading>,
    ) -> Result<Self, Error> {
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(Error::Denied);
        }
        let until = start
            .checked_add(TOTAL_MS)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or(Error::Clock)?;
        let deadline = start.checked_add(ACQUIRE_MS).ok_or(Error::Clock)?;
        let missed = link.ok_or(Error::Link)?.rx_missed;
        let mut guard = Self {
            policy,
            mac,
            phase: Phase::Tentative,
            last: start,
            until,
            deadline,
            missed,
            error: None,
            last_defense: None,
            defense_attempts: 0,
            calls: 0,
            observations: Observations::default(),
        };
        guard.check(now, link)?;
        Ok(guard)
    }
    fn retire(&mut self, error: Error) -> Error {
        let error = *self.error.get_or_insert(error);
        self.phase = Phase::Retired;
        error
    }
    fn time(&mut self, now: u64) -> Result<(), Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let error = if now < self.last || now > i64::MAX as u64 {
            Some(Error::Clock)
        } else if now >= self.deadline || now >= self.until {
            Some(Error::Timeout)
        } else {
            None
        };
        self.last = now;
        match error {
            Some(error) => Err(self.retire(error)),
            None => Ok(()),
        }
    }
    fn check(&mut self, now: u64, link: Option<LinkReading>) -> Result<(), Error> {
        self.time(now)?;
        if link.is_none_or(|r| !r.link_up || r.disabled || r.rx_missed != self.missed) {
            return Err(self.retire(Error::Link));
        }
        Ok(())
    }
    fn activate(&mut self, now: u64) -> Result<(), Error> {
        self.time(now)?;
        if self.phase != Phase::Tentative || self.observations.probes_submitted != 1 {
            return Err(self.retire(Error::Denied));
        }
        self.deadline = now
            .checked_add(ACTIVE_MS)
            .ok_or_else(|| self.retire(Error::Clock))?
            .min(self.until);
        self.phase = Phase::Active;
        self.calls = 0;
        Ok(())
    }
    fn call(&mut self) -> Result<(), Error> {
        let bound = if self.phase == Phase::Tentative {
            ACQUIRE_CALLS
        } else {
            ACTIVE_CALLS
        };
        if self.calls >= bound {
            return Err(self.retire(Error::Exhausted));
        }
        self.calls += 1;
        Ok(())
    }
    fn defend(&mut self, now: u64) -> Result<(), Error> {
        self.time(now)?;
        if self.phase != Phase::Active {
            return Err(self.retire(Error::Denied));
        }
        if self.defense_attempts >= MAX_DEFENSES
            || self
                .last_defense
                .is_some_and(|at| now.saturating_sub(at) < OBSERVE_MS)
        {
            return Err(self.retire(Error::Exhausted));
        }
        self.defense_attempts += 1;
        self.last_defense = Some(now);
        Ok(())
    }
}

impl<L: Link> EchoLink<L> {
    fn valid(&self) -> Result<(), i64> {
        self.guard
            .borrow_mut()
            .check(self.inner.now_ms(), self.inner.read())
            .map_err(|_| REFUSED)
    }
    fn fail(&self, error: Error) -> i64 {
        self.guard.borrow_mut().retire(error);
        REFUSED
    }
    pub(super) fn before_send(&self, f: &[u8]) -> Result<(), i64> {
        self.valid()?;
        if f.len() < 62 || f[12..14] != [0x86, 0xdd] || f[20] != 58 || f[6..12] != self.inner.mac()
        {
            return Err(self.fail(Error::Denied));
        }
        let mut g = self.guard.borrow_mut();
        let local = g.policy.config.address;
        match f[54] {
            135 if g.phase == Phase::Tentative
                && g.observations.probes_submitted == 0
                && f[22..38] == [0; 16]
                && f.get(62..78) == Some(&local[..]) => {}
            135 if g.phase == Phase::Active
                && f[22..38] == local
                && f.get(62..78) == Some(&g.policy.peer.ip[..]) => {}
            136 if g.phase == Phase::Active
                && f[22..38] == local
                && f.get(62..78) == Some(&local[..]) =>
            {
                if f[38] == 255 {
                    let now = g.last;
                    g.defend(now).map_err(|_| REFUSED)?;
                }
            }
            128 if g.phase == Phase::Active => self
                .admission
                .borrow_mut()
                .sending(f)
                .map_err(|_| REFUSED)?,
            _ => {
                g.retire(Error::Denied);
                return Err(REFUSED);
            }
        }
        Ok(())
    }
    pub(super) fn after_send(&self, f: &[u8], result: Result<(), i64>) -> Result<(), i64> {
        result.map_err(|_| self.fail(Error::Interrupted))?;
        self.valid()?;
        let mut g = self.guard.borrow_mut();
        if f[54] == 135 && f[22..38] == [0; 16] {
            g.observations.probes_submitted += 1;
        }
        if f[54] == 136 && f[38] == 255 {
            g.observations.defenses_submitted += 1;
        }
        Ok(())
    }
    pub(super) fn receive_checked(
        &mut self,
        b: &mut [u8; FRAME_MAX],
        timeout: u64,
    ) -> Result<Option<usize>, i64> {
        self.valid()?;
        self.guard.borrow_mut().call().map_err(|_| REFUSED)?;
        let result = self.inner.receive(b, timeout);
        self.valid()?;
        let Some(n) = result.map_err(|_| self.fail(Error::Interrupted))? else {
            return Ok(None);
        };
        let f = b.get(..n).ok_or_else(|| self.fail(Error::Interrupted))?;
        let mut g = self.guard.borrow_mut();
        if g.observations.received_frames >= MAX_FRAMES {
            g.retire(Error::Exhausted);
            return Err(REFUSED);
        }
        g.observations.received_frames += 1;
        if self.admission.borrow().accepts(f) {
            self.admission.borrow_mut().matched = true;
            return Ok(None);
        }
        // Count filtered frames against the receive budget. Tentative DAD
        // requires an actual empty ring before activating the address.
        if f.len() < 55 || f[12..14] != [0x86, 0xdd] || f[20] != 58 || !matches!(f[54], 135 | 136) {
            return Ok(Some(0));
        }
        let nd = wire6::parse_ipv6(&f[14..]).and_then(|ip| {
            let icmp = wire6::parse_icmpv6(&ip)?;
            Ok((ip.source, ip.destination, wire6::parse_nd(&ip, &icmp)?))
        });
        let Ok((src, dst, msg)) = nd else {
            g.observations.malformed += 1;
            return Ok(Some(0));
        };
        let local = g.policy.config.address;
        let all_nodes = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        if msg.target == local {
            if f[54] == 136
                && ((dst == local && f[..6] == g.mac)
                    || (dst == all_nodes && !msg.solicited && f[..6] == wire6::multicast_mac(dst)))
            {
                g.retire(Error::Conflict);
                return Err(REFUSED);
            }
            if f[54] == 135
                && src == [0; 16]
                && dst == wire6::solicited_node(local)
                && f[6..12] == g.mac
            {
                g.retire(Error::Ambiguous);
                return Err(REFUSED);
            }
        }
        if src != [0; 16] && src != g.policy.peer.ip {
            return Ok(Some(0));
        }
        Ok(Some(n))
    }
}

pub(super) struct Dad<L: Link> {
    pub(super) guard: Rc<RefCell<Guard>>,
    pub(super) stack: Option<NativeStack<EchoLink<L>>>,
}
impl<L: Link> Dad<L> {
    pub(super) fn acquire<E>(
        link: L,
        admission: Rc<RefCell<Admission>>,
        policy: Policy,
        start: u64,
        entropy: impl FnMut(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, Error> {
        let guard = Rc::new(RefCell::new(Guard::new(
            policy,
            link.mac(),
            start,
            link.now_ms(),
            link.read(),
        )?));
        let secret = Secret::draw(entropy).map_err(|_| Error::Entropy)?;
        let link = EchoLink {
            inner: link,
            admission,
            guard: guard.clone(),
        };
        let mut stack = NativeStack::open_net_with(link, absd_net::Config::qemu_user(), secret)
            .map_err(|_| Error::Engine)?;
        stack
            .configure_ipv6(policy.config)
            .map_err(|_| Error::Engine)?;
        loop {
            stack.poll();
            let l = &stack.link().inner;
            guard.borrow_mut().check(l.now_ms(), l.read())?;
            match stack.engine().ipv6_state() {
                Some(AddressState::Preferred) => break,
                Some(AddressState::Tentative) => {
                    let before = l.now_ms();
                    stack.wait(1);
                    if stack.link().now_ms() == before {
                        stack.link().pause(1);
                    }
                }
                _ => return Err(Error::Conflict),
            }
        }
        let now = stack.link().now_ms();
        guard.borrow_mut().activate(now)?;
        Ok(Self {
            guard,
            stack: Some(stack),
        })
    }
    pub(super) fn check(&self) -> Result<(), Error> {
        let stack = self.stack.as_ref().ok_or(Error::Retired)?;
        let mut g = self.guard.borrow_mut();
        let l = &stack.link().inner;
        g.check(l.now_ms(), l.read())?;
        if stack.engine().ipv6_state() != Some(AddressState::Preferred) {
            return Err(g.retire(Error::Conflict));
        }
        Ok(())
    }
    pub(super) fn wait(&mut self) -> Result<(), Error> {
        self.check()?;
        self.stack.as_mut().unwrap().wait(1);
        self.check()
    }
    pub(super) fn retire(&mut self) {
        self.guard.borrow_mut().retire(Error::Retired);
        self.stack.take();
    }
    pub(super) fn stop_ms(&self) -> u64 {
        self.guard.borrow().deadline
    }
    pub(super) fn until_ms(&self) -> u64 {
        self.guard.borrow().until
    }
    pub(super) fn observations(&self) -> Observations {
        self.guard.borrow().observations
    }
}
