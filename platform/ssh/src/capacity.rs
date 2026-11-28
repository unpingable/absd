//! #234 admission capacity (owner decision 2026-11-20). Pure policy, shared
//! by the native accept loop and the host tests.
//!
//! - Ordinary authenticated sessions: at most `max-connections`.
//! - Management authenticated sessions (an `/ssh/admin_keys` key, bound
//!   only at a verified signature): at most `MANAGEMENT_SLOTS`, in addition.
//! - Sockets: at most `max-connections + MANAGEMENT_SLOTS` live connections.
//!   Whenever no management session is authenticated, ordinary sessions
//!   leave at least one socket free, and it is usable only before
//!   authentication.
//! - Pre-authentication cannot be classified, so protection is bounded and
//!   fair rather than an identity check. A pre-auth connection is never
//!   evicted before `HANDSHAKE_ALLOWANCE`. At capacity, the next arrival in
//!   the listener backlog evicts the oldest pre-auth connection that has had
//!   its allowance, so pre-auth connections cannot monopolize sockets.
//!   Until then arrivals wait in the backlog, in order. They are refused,
//!   readably, only when every socket is authenticated. The existing
//!   per-source limit (`PREAUTH_PER_SOURCE`) and login grace still apply.
//!
//! Declared failure model: the hostile load is pre-auth connections that
//! hold a socket without authenticating, or ordinary authentications.
//! An administrator whose connection is accepted completes authentication
//! within `HANDSHAKE_ALLOWANCE`. Accepted arrivals are served in order from
//! the bounded listener backlog. An arrival the backlog drops (SYN overflow)
//! is retried by the client's TCP, and is not modelled here. Under that
//! model an administrator waiting in the backlog is admitted within
//! `backlog * HANDSHAKE_ALLOWANCE / pre-auth sockets` and keeps the socket
//! long enough to authenticate.
use std::time::Duration;

pub const MANAGEMENT_SLOTS: usize = 1;
/// The time an accepted connection keeps its socket before it can be evicted by a new
/// arrival while it is still unauthenticated.
pub const HANDSHAKE_ALLOWANCE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class { Ordinary, Management }

/// One live (not ended) connection as admission sees it. `refused`: it
/// authenticated over its class's capacity and holds no claim; it is only
/// delivering its refusal and yields its socket to any real arrival.
#[derive(Clone, Copy, Debug)]
pub struct View { pub class: Option<Class>, pub age: Duration, pub refused: bool }

pub fn sockets(max_connections: usize) -> usize { max_connections + MANAGEMENT_SLOTS }

#[derive(Debug, PartialEq, Eq)]
pub enum Admit {
    Accept,
    /// Accept after ending this pre-auth connection (index into the views).
    Evict(usize),
    /// Leave the newcomer in the listener backlog: a pre-auth connection
    /// will reach its allowance, so the backlog's order is kept.
    Wait,
    /// Every socket is authenticated: give the readable global refusal.
    Refuse,
}

pub fn admit(live: &[View], max_connections: usize) -> Admit {
    if live.len() < sockets(max_connections) {
        return Admit::Accept;
    }
    // A capacity-refused login holds no claim: it yields first, at once.
    if let Some((index, _)) = live.iter().enumerate().find(|(_, view)| view.refused) {
        return Admit::Evict(index);
    }
    let preauth = || live.iter().enumerate().filter(|(_, view)| view.class.is_none());
    match preauth().filter(|(_, view)| view.age >= HANDSHAKE_ALLOWANCE).max_by_key(|(_, view)| view.age) {
        Some((index, _)) => Admit::Evict(index),
        None if preauth().next().is_some() => Admit::Wait,
        None => Admit::Refuse,
    }
}

/// The per-source limit gets the same allowance rule: a source at its
/// pre-auth limit may still connect by taking the place of its own oldest
/// pre-auth connection that has had its allowance. So a staller sharing an
/// administrator's address (one NAT, or QEMU user networking) cannot hold
/// the administrator off for the whole login grace. `same_source` holds
/// that source's live pre-auth connections.
pub fn source_victim(same_source: &[View], limit: usize) -> Option<usize> {
    if same_source.len() < limit { return None; }
    same_source.iter().enumerate()
        .filter(|(_, view)| view.class.is_none() && view.age >= HANDSHAKE_ALLOWANCE)
        .max_by_key(|(_, view)| view.age).map(|(index, _)| index)
}

/// One arrival evicts at most one connection. A per-source victim is a live
/// socket too, so evicting it also frees the socket a global eviction was
/// chosen to free.
pub fn one_victim(global: Option<usize>, source: Option<usize>) -> Option<usize> {
    source.or(global)
}

/// The verdict for a connection that has just authenticated as `class`,
/// given every other live connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict { Keep, OrdinaryFull, ManagementFull }

pub fn authenticated(others: &[View], class: Class, max_connections: usize) -> Verdict {
    let holding = others.iter().filter(|view| view.class == Some(class)).count();
    match class {
        Class::Ordinary if holding >= max_connections => Verdict::OrdinaryFull,
        Class::Management if holding >= MANAGEMENT_SLOTS => Verdict::ManagementFull,
        _ => Verdict::Keep,
    }
}

/// The authenticated holders of class capacity, shared by the owner and
/// every connection (single-threaded). A connection claims at its
/// `Authenticated` event, before it can request any session, and releases
/// when it ends.
#[derive(Debug, Default)]
pub struct Ledger { pub max_connections: usize, holders: Vec<(u64, Class)> }
impl Ledger {
    pub fn new(max_connections: usize) -> Self { Self { max_connections, holders: Vec::new() } }
    pub fn claim(&mut self, id: u64, class: Class) -> Verdict {
        let others: Vec<View> = self.holders.iter().filter(|(holder, _)| *holder != id)
            .map(|(_, class)| View { class: Some(*class), age: Duration::ZERO, refused: false }).collect();
        let verdict = authenticated(&others, class, self.max_connections);
        if verdict == Verdict::Keep && !self.holders.iter().any(|(holder, _)| *holder == id) { self.holders.push((id, class)); }
        verdict
    }
    pub fn release(&mut self, id: u64) { self.holders.retain(|(holder, _)| *holder != id); }
    // Read by the tests; the owner reports counts through `management`.
    #[allow(dead_code)]
    pub fn holding(&self, class: Class) -> usize { self.holders.iter().filter(|(_, held)| *held == class).count() }
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;
