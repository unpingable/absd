//! A bounded ARP check for the current on-link IPv4 default router.
//! The SSH owner supplies the effective binding. The NIC owner submits
//! requests through its normal filter and observes the same receive stream
//! as the transport. This check neither reads nor writes a transport cache.

use crate::{Link, serve::Ipv4State};
use alloc::rc::Rc;
use core::cell::RefCell;

const REPLY_MS: u64 = 1_000;
const REFRESH_MS: u64 = 30_000;
const ATTEMPTS: u8 = 3;
// Ethernet type, hardware/protocol types, and their address lengths.
const ARP_IPV4: [u8; 8] = [8, 6, 0, 1, 8, 0, 6, 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    NotConfirmed,
}

#[derive(Clone, Default)]
pub struct Probe(Rc<RefCell<State>>);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    source: [u8; 4],
    prefix: u8,
    router: [u8; 4],
}

impl Binding {
    fn new(ip: Ipv4State) -> Option<Self> {
        let router = ip.gateway?;
        // Host::effective_ipv4 reports the installed default next hop.
        // A gateway host route makes it reachable even outside our prefix.
        if !(1..=32).contains(&ip.prefix)
            || ip.address == router
            || !crate::dhcp::routes::usable(ip.address, ip.prefix, ip.address)
            || !crate::dhcp::routes::usable(ip.address, ip.prefix, router)
        {
            return None;
        }
        Some(Self {
            source: ip.address,
            prefix: ip.prefix,
            router,
        })
    }

    fn request(self, mac: [u8; 6]) -> [u8; 42] {
        let mut frame = [0; 42];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&mac);
        frame[12..20].copy_from_slice(&ARP_IPV4);
        frame[20..22].copy_from_slice(&[0, 1]);
        frame[22..28].copy_from_slice(&mac);
        frame[28..32].copy_from_slice(&self.source);
        frame[38..42].copy_from_slice(&self.router);
        frame
    }

    fn answered_by(self, frame: &[u8], mac: [u8; 6]) -> bool {
        frame.len() >= 42
            && frame[..6] == mac
            && frame[6] & 1 == 0
            && frame[6..12] != [0; 6]
            && frame[6..12] != mac
            && frame[12..20] == ARP_IPV4
            && frame[20..22] == [0, 2]
            && frame[22..28] == frame[6..12]
            && frame[28..32] == self.router
            && frame[32..38] == mac
            && frame[38..42] == self.source
    }
}

#[derive(Default)]
struct State {
    binding: Option<Binding>,
    attempts: u8,
    missed: u64,
    discarded: bool,
    next: u64,
    result: Option<(Answer, u64)>,
}

impl State {
    fn interrupt(&mut self, now: u64) {
        self.attempts = 0;
        self.next = now.saturating_add(REPLY_MS);
        self.result = None;
    }

    fn settle(&mut self, answer: Answer, now: u64) {
        self.attempts = 0;
        self.next = now.saturating_add(REFRESH_MS);
        self.result = Some((answer, now));
    }
}

impl Probe {
    /// None withdraws the binding and all observations of it.
    pub fn bind(&self, ip: Option<Ipv4State>) {
        let binding = ip.and_then(Binding::new);
        let mut state = self.0.borrow_mut();
        if state.binding != binding {
            *state = State {
                binding,
                ..State::default()
            };
        }
    }

    pub fn answer(&self, now: u64) -> Answer {
        let state = self.0.borrow();
        match state.result {
            Some((answer, at)) if now.checked_sub(at).is_some_and(|age| age < REFRESH_MS) => answer,
            _ => Answer::NotConfirmed,
        }
    }

    #[cfg_attr(not(any(target_os = "absd", test)), allow(dead_code))]
    pub(crate) fn poll<L: Link>(&self, link: &mut L, submit: impl FnOnce(&mut L, &[u8]) -> bool) {
        let mut state = self.0.borrow_mut();
        let Some(binding) = state.binding else { return };
        let now = link.now_ms();
        if now < state.next || state.attempts == ATTEMPTS {
            return;
        }
        let Some(reading) = link.read().filter(|read| read.link_up && !read.disabled) else {
            state.interrupt(now);
            return;
        };
        if state.attempts == 0 {
            state.missed = reading.rx_missed;
            state.discarded = false;
        }
        let request = binding.request(link.mac());
        if reading.rx_missed != state.missed || !submit(link, &request) {
            state.interrupt(now);
            return;
        }
        state.attempts += 1;
        state.next = now.saturating_add(REPLY_MS);
    }

    #[cfg_attr(not(any(target_os = "absd", test)), allow(dead_code))]
    pub(crate) fn received(
        &self,
        link: &impl Link,
        input: Result<Option<&[u8]>, i64>,
        discarded: bool,
    ) {
        let mut state = self.0.borrow_mut();
        let Some(binding) = state.binding else { return };
        let now = link.now_ms();
        state.discarded |= discarded;
        match input {
            Err(_) => state.interrupt(now),
            Ok(Some(frame)) if state.attempts > 0 && binding.answered_by(frame, link.mac()) => {
                state.settle(Answer::Yes, now);
            }
            // Drain through the ordinary receiver before treating silence as
            // a completed check. A refusal, policy discard, or known missed
            // frame is ambiguous.
            Ok(None) if state.attempts == ATTEMPTS && now >= state.next => {
                if !state.discarded
                    && link.read().is_some_and(|read| {
                        read.link_up && !read.disabled && read.rx_missed == state.missed
                    })
                {
                    state.settle(Answer::No, now);
                } else {
                    state.interrupt(now);
                }
            }
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests;
