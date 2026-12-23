//! The issuer's state: execution principals, their scopes (one admitted
//! command each), the grants minted in them, and the totals, quotas and
//! fences that bound them. Runs inside the current NIC holder and reaches
//! the protocol stack only through [`Engine`].
//!
//! A principal is an authorized execution context (a remote or local
//! session today; a service or boot component later). Its key is held by
//! whatever authenticated it; nothing on the wire names a principal.
use crate::serve::{LocalEcho, EchoStatus};
use super::policy::{Context, Policy, Target, normalize_name};
use super::{CLOSE, HEADER, Header, OPEN, RESOLVE, Refusal, STREAM, decode, encode, refusal};
use crate::datagram::{self as d, Address};
use crate::stream;
use alloc::string::String;
use alloc::vec::Vec;

/// The protocol engine under the issuer. A grant is exact-peer and bounded
/// by `lifetime_ms`; `request` answers one stream v1 frame exactly as
/// `stream::Session::request` does; `revoke` aborts. The broker also checks
/// the frame's peer itself, so a replacement engine (#156) cannot widen it.
pub trait Engine {
    fn local_echo(&mut self, _: LocalEcho) -> EchoStatus { EchoStatus::Unavailable }
    type Endpoint;
    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<Self::Endpoint, stream::Error>;
    fn request(&mut self, endpoint: &mut Self::Endpoint, inner: &[u8], reply: &mut [u8; d::MAX_MESSAGE]) -> usize;
    fn revoke(&mut self, endpoint: &mut Self::Endpoint);
    /// The NIC monotonic clock used by the engine's grant deadlines.
    fn now_ms(&self) -> u64;
}

/// System-wide bounds, independent of any one policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Grants across every principal: the engine's stream pool minus what
    /// is reserved for system use (the document issuer, management).
    pub capacity: usize,
    /// Grants one principal may hold across its scopes.
    pub per_principal: usize,
    /// Concurrent scopes (admitted commands) per principal.
    pub scopes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            capacity: stream::MAX_ENDPOINTS - 2,
            per_principal: 4,
            scopes: 2,
        }
    }
}

/// Version 1 observation of Broker grants charged within their lifetime at
/// `observed_ms`. This is application authority, not TCP connection state or
/// a principal's fair-share allowance. Reading it does not expire retained
/// entries or change admission counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantObservation {
    pub schema_version: u32,
    pub observed_ms: u64,
    pub live_grants: usize,
    pub capacity: usize,
    /// Minimum time to the earlier scope/grant deadline. None iff empty;
    /// every counted grant has strictly positive remaining lifetime.
    pub min_remaining_ms: Option<u64>,
}

/// An execution principal's key. Its generation fences a reused index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Principal {
    index: usize,
    generation: u64,
}

/// One admitted command's scope within a principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    principal: Principal,
    id: u64,
}

struct Grant<T> {
    slot: u16,
    generation: u32,
    peer: Address,
    expires: u64,
    endpoint: T,
}

struct Resolution {
    name: String,
    addresses: Vec<[u8; 4]>,
    expires: u64,
    /// TTL 0: the answer may serve one OPEN, then it is gone (never reused).
    single_use: bool,
}

struct ScopeState<T> {
    id: u64,
    echo_started: bool,
    echo_live: bool,
    policy: Policy,
    ends: u64,
    lookups: u32,
    opens: u32,
    bytes: u64,
    resolved: Vec<Resolution>,
    grants: Vec<Grant<T>>,
    /// Generations this scope's grants ended by expiry, their own lifetime
    /// or the scope's end (the newest [`MAX_LAPSED`]): a later request on
    /// one is refused `Expired`,
    /// not `Stale`, so the client learns why it ended (test host m54fix-4).
    lapsed: Vec<u32>,
    next_slot: u16,
}

/// Lapsed generations remembered per scope.
pub const MAX_LAPSED: usize = 8;

impl<T> ScopeState<T> {
    fn lapse(&mut self, generation: u32) {
        if self.lapsed.len() >= MAX_LAPSED {
            self.lapsed.remove(0);
        }
        self.lapsed.push(generation);
    }

    /// The refusal for a request naming a grant this scope does not hold.
    fn missing(&self, generation: u32) -> Refusal {
        if self.lapsed.contains(&generation) { Refusal::Expired } else { Refusal::Stale }
    }
}

/// What a principal has used over its whole life, across every command.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Totals {
    opens: u32,
    bytes: u64,
    lookups: u32,
}

struct PrincipalState<T> {
    generation: u64,
    context: Context,
    totals: Totals,
    /// When this principal's recent RESOLVEs were admitted (rate limit).
    lookup_times: Vec<u64>,
    scopes: Vec<ScopeState<T>>,
}

/// What the NIC holder must do with a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Reply(Vec<u8>),
    /// Resolve `name` at `resolver`, then call [`Broker::resolved`] with
    /// the same `scope`. The request's reply waits for that.
    Resolve { scope: Scope, name: String, resolver: Address },
}

/// The longest any answer is kept for binding, whatever its TTL says. The
/// authoritative TTL is honoured below this; TTL 0 means a single use.
pub const MAX_CACHE_MS: u64 = 300_000;
/// How long a TTL-0 answer waits for its one OPEN (the requester's own
/// RESOLVE-then-OPEN, not a cache).
pub const SINGLE_USE_MS: u64 = 10_000;
/// The window over which `lookup-rate` counts a principal's RESOLVEs.
pub const RATE_WINDOW_MS: u64 = 60_000;
/// Names remembered per scope for OPEN binding.
pub const MAX_RESOLVED: usize = 8;

pub struct Broker<T> {
    principals: Vec<Option<PrincipalState<T>>>,
    limits: Limits,
    /// The NIC holder's own on-link network, as answers are judged.
    local: Option<([u8; 4], u8)>,
    next_principal: u64,
    next_scope: u64,
    next_grant: u32,
}

impl<T> Default for Broker<T> {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

fn revoke_all<T, E: Engine<Endpoint = T>>(scope: &mut ScopeState<T>, engine: &mut E) {
    if core::mem::take(&mut scope.echo_live) {
        engine.local_echo(LocalEcho::Cancel(scope.id));
    }
    for mut grant in scope.grants.drain(..) {
        engine.revoke(&mut grant.endpoint);
    }
}

impl<T> Broker<T> {
    pub fn new(limits: Limits) -> Self {
        Self {
            principals: Vec::new(),
            limits,
            local: None,
            next_principal: 1,
            next_scope: 1,
            next_grant: 1,
        }
    }

    /// The current on-link network (from the engine's configuration); the
    /// address checks at OPEN use it as `resolved` does.
    pub fn set_local(&mut self, local: Option<([u8; 4], u8)>) {
        self.local = local;
    }

    pub fn open_principal(&mut self, context: Context) -> Principal {
        let generation = self.next_principal;
        self.next_principal += 1;
        let state = PrincipalState { generation, context, totals: Totals::default(), lookup_times: Vec::new(), scopes: Vec::new() };
        let index = match self.principals.iter().position(Option::is_none) {
            Some(index) => {
                self.principals[index] = Some(state);
                index
            }
            None => {
                self.principals.push(Some(state));
                self.principals.len() - 1
            }
        };
        Principal { index, generation }
    }

    fn principal(&mut self, key: Principal) -> Option<&mut PrincipalState<T>> {
        self.principals
            .get_mut(key.index)
            .and_then(Option::as_mut)
            .filter(|p| p.generation == key.generation)
    }

    fn scope(&mut self, key: Scope) -> Option<(Context, &mut Totals, &mut ScopeState<T>)> {
        self.scope_with_times(key).map(|(c, t, _, s)| (c, t, s))
    }

    fn scope_with_times(&mut self, key: Scope) -> Option<(Context, &mut Totals, &mut Vec<u64>, &mut ScopeState<T>)> {
        let principal = self.principal(key.principal)?;
        let context = principal.context;
        let PrincipalState { totals, scopes, lookup_times, .. } = principal;
        scopes.iter_mut().find(|s| s.id == key.id).map(|s| (context, totals, lookup_times, s))
    }

    /// Logout, kill of the session's shell, loss of its channel, end of a
    /// service: every grant the principal holds is revoked; its key, and
    /// every scope key under it, go stale.
    pub fn close_principal<E: Engine<Endpoint = T>>(&mut self, key: Principal, engine: &mut E) {
        if let Some(principal) = self.principal(key) {
            for scope in &mut principal.scopes {
                revoke_all(scope, engine);
            }
            self.principals[key.index] = None;
        }
    }

    /// One admitted command starts under `policy` (read now). `None`: the
    /// principal is gone or already has its maximum of concurrent scopes.
    pub fn begin(&mut self, key: Principal, policy: Policy, now: u64) -> Option<Scope> {
        let id = self.next_scope;
        let limit = self.limits.scopes;
        let principal = self.principal(key)?;
        if principal.scopes.len() >= limit {
            return None;
        }
        self.next_scope += 1;
        let ends = now.saturating_add(policy.scope_ms);
        let principal = self.principal(key)?;
        principal.scopes.push(ScopeState {
            id,
            echo_started: false,
            echo_live: false,
            policy,
            ends,
            lookups: 0,
            opens: 0,
            bytes: 0,
            resolved: Vec::new(),
            grants: Vec::new(),
            lapsed: Vec::new(),
            next_slot: 1,
        });
        Some(Scope { principal: key, id })
    }

    /// The admitted command ended: its grants are revoked, the scope gone.
    pub fn end<E: Engine<Endpoint = T>>(&mut self, key: Scope, engine: &mut E) {
        if let Some(principal) = self.principal(key.principal)
            && let Some(at) = principal.scopes.iter().position(|s| s.id == key.id)
        {
            let mut scope = principal.scopes.remove(at);
            revoke_all(&mut scope, engine);
        }
    }

    /// Link down, device failure, configuration or shutdown fence: every
    /// grant everywhere is revoked and every resolution forgotten (answers
    /// from one network never bind on the next).
    pub fn fence<E: Engine<Endpoint = T>>(&mut self, engine: &mut E) {
        for principal in self.principals.iter_mut().flatten() {
            for scope in &mut principal.scopes {
                revoke_all(scope, engine);
                scope.resolved.clear();
            }
        }
    }

    /// The policy changed: fence, and leave every scope that began under the
    /// old policy with none. A command still running keeps its channel but
    /// can resolve and open nothing more (`NoPolicy`); the next command's
    /// scope reads the new policy. Without this a revoked policy would serve
    /// a running command until its scope's own end.
    pub fn retire<E: Engine<Endpoint = T>>(&mut self, engine: &mut E) {
        self.fence(engine);
        for principal in self.principals.iter_mut().flatten() {
            for scope in &mut principal.scopes {
                scope.policy = Policy::deny_all();
            }
        }
    }

    /// Revokes grants whose own lifetime, or whose scope's, is over.
    pub fn expire<E: Engine<Endpoint = T>>(&mut self, now: u64, engine: &mut E) {
        for principal in self.principals.iter_mut().flatten() {
            for scope in &mut principal.scopes {
                let scope_over = now >= scope.ends;
                if scope_over && core::mem::take(&mut scope.echo_live) {
                    engine.local_echo(LocalEcho::Cancel(scope.id));
                }
                let mut lapsed = Vec::new();
                scope.grants.retain_mut(|grant| {
                    let keep = !scope_over && now < grant.expires;
                    if !keep {
                        engine.revoke(&mut grant.endpoint);
                        lapsed.push(grant.generation);
                    }
                    keep
                });
                for generation in lapsed {
                    scope.lapse(generation);
                }
                scope.resolved.retain(|r| now < r.expires);
            }
        }
    }

    /// Observe only grants strictly inside both scope and grant deadlines.
    /// Unlike `total`, this filters expired retained entries without removing
    /// them. Capacity remains the configured system bound; fair-share and
    /// per-principal admission limits are separate from this observation.
    pub fn observation(&self, now: u64) -> GrantObservation {
        let mut live_grants = 0;
        let mut min_remaining_ms: Option<u64> = None;
        for principal in self.principals.iter().flatten() {
            for scope in &principal.scopes {
                for grant in &scope.grants {
                    let deadline = scope.ends.min(grant.expires);
                    if now < deadline {
                        live_grants += 1;
                        let remaining = deadline - now;
                        min_remaining_ms = Some(min_remaining_ms.map_or(remaining, |min| min.min(remaining)));
                    }
                }
            }
        }
        GrantObservation { schema_version: 1, observed_ms: now, live_grants,
            capacity: self.limits.capacity, min_remaining_ms }
    }

    /// Live grants everywhere.
    pub fn total(&self) -> usize {
        self.principals.iter().flatten().flat_map(|p| &p.scopes).map(|s| s.grants.len()).sum()
    }

    pub fn active(&self) -> bool {
        self.total() != 0 || self.principals.iter().flatten().flat_map(|p| &p.scopes).any(|s| s.echo_live)
    }

    /// Whether anything (grant or remembered resolution) would need a fence.
    pub fn holds_state(&self) -> bool {
        self.principals.iter().flatten().flat_map(|p| &p.scopes).any(|s| s.echo_live || !s.grants.is_empty() || !s.resolved.is_empty())
    }

    /// Live grants of one principal, across its scopes.
    pub fn grants(&self, key: Principal) -> usize {
        self.principals
            .get(key.index)
            .and_then(Option::as_ref)
            .filter(|p| p.generation == key.generation)
            .map_or(0, |p| p.scopes.iter().map(|s| s.grants.len()).sum())
    }

    fn active_principals(&self) -> usize {
        self.principals.iter().flatten().filter(|p| !p.scopes.is_empty()).count()
    }

    /// One request from a scope's channel. `admit` is false while the
    /// issuer admits no new authority (RESOLVE and OPEN are refused).
    pub fn request<E: Engine<Endpoint = T>>(&mut self, key: Scope, frame: &[u8], now: u64, admit: bool, engine: &mut E) -> Outcome {
        let op = frame.get(1).copied().unwrap_or(0);
        let Some((header, payload)) = decode(frame).filter(|(h, _)| h.status == 0) else {
            return Outcome::Reply(refusal(op, Refusal::Malformed, None));
        };
        let generation = self.next_grant;
        // Fair share: a principal may hold no more than an equal part of the
        // capacity among the principals currently admitted, and never more
        // than its own quota. Holdings above it drain within the lifetime.
        let total = self.total();
        let mine = self.grants(key.principal);
        let share = (self.limits.capacity / self.active_principals().max(1)).max(1);
        let quota_left = total < self.limits.capacity && mine < share && mine < self.limits.per_principal;
        let local = self.local;
        let Some((context, totals, lookup_times, scope)) = self.scope_with_times(key) else {
            return Outcome::Reply(refusal(op, Refusal::Stale, None));
        };
        if now >= scope.ends && header.op != CLOSE {
            let ended: Vec<u32> = scope.grants.iter().map(|g| g.generation).collect();
            for generation in ended {
                scope.lapse(generation);
            }
            revoke_all(scope, engine);
            return Outcome::Reply(refusal(op, Refusal::Expired, None));
        }
        let mut minted = false;
        let result = match header.op {
            super::LOCAL_ECHO => {
                let deny = |r| Outcome::Reply(refusal(op, r, None));
                if header.slot != 0 || header.generation != 0 {
                    return deny(Refusal::Malformed);
                }
                let id = scope.id;
                let action = match payload {
                    [] if scope.echo_live => LocalEcho::Observe(id),
                    [a,b,c,d] if !scope.echo_started => {
                        let peer = [*a,*b,*c,*d];
                        if !scope.policy.local_echo(peer, context) {
                            return deny(Refusal::AddressDenied);
                        }
                        if !admit { return deny(Refusal::Unavailable); }
                        lookup_times.retain(|&t| now.saturating_sub(t) < RATE_WINDOW_MS);
                        if lookup_times.len() >= scope.policy.lookup_rate as usize {
                            return deny(Refusal::Rate);
                        }
                        lookup_times.push(now);
                        scope.echo_started = true;
                        LocalEcho::Start { id, peer, until: scope.ends.min(now.saturating_add(2000)) }
                    }
                    [] | [_,_,_,_] => return deny(Refusal::Stale),
                    _ => return deny(Refusal::Malformed),
                };
                let result = engine.local_echo(action);
                scope.echo_live = result == EchoStatus::Pending;
                match result {
                    EchoStatus::Pending => Ok(encode(header, &[0])),
                    EchoStatus::NoReply => Ok(encode(header, &[2])),
                    EchoStatus::Reply(ms) => {
                        let mut bytes = [1; 9];
                        bytes[1..].copy_from_slice(&ms.to_be_bytes());
                        Ok(encode(header, &bytes))
                    }
                    EchoStatus::Unavailable => Err((Refusal::Unavailable, None)),
                }
            }
            RESOLVE => {
                return match resolve(scope, totals, lookup_times, now, context, header, payload, admit) {
                    Ok((name, resolver)) => Outcome::Resolve { scope: key, name, resolver },
                    Err(r) => Outcome::Reply(refusal(op, r, None)),
                };
            }
            OPEN => {
                let result = open(scope, totals, context, local, header, payload, now, admit, quota_left, generation, engine);
                minted = result.is_ok();
                result
            }
            STREAM => stream_op(scope, totals, header, payload, now, engine),
            CLOSE if payload.is_empty() => match scope
                .grants
                .iter()
                .position(|g| g.slot == header.slot && g.generation == header.generation)
            {
                Some(at) => {
                    let mut grant = scope.grants.remove(at);
                    engine.revoke(&mut grant.endpoint);
                    Ok(encode(Header { status: 0, ..header }, &[]))
                }
                None => Err((scope.missing(header.generation), None)),
            },
            _ => Err((Refusal::Malformed, None)),
        };
        if minted {
            self.next_grant = generation.wrapping_add(1).max(1);
        }
        Outcome::Reply(result.unwrap_or_else(|(r, detail)| refusal(op, r, detail)))
    }

    /// The answer to an [`Outcome::Resolve`]: addresses and the smallest TTL
    /// (ms) of the records used, or the DNS error code (`None`: transport or
    /// admission failure). Answers are filtered by the rule's range and
    /// address class before they are recorded or returned; `local` is the
    /// issuer's own on-link network.
    pub fn resolved(
        &mut self,
        key: Scope,
        name: &str,
        answer: Result<(&[[u8; 4]], u64), Option<u8>>,
        now: u64,
        local: Option<([u8; 4], u8)>,
    ) -> Vec<u8> {
        let Some((context, _, scope)) = self.scope(key) else {
            return refusal(RESOLVE, Refusal::Stale, None);
        };
        let (addresses, ttl_ms) = match answer {
            Ok(answer) => answer,
            Err(Some(code)) => return refusal(RESOLVE, Refusal::Resolve, Some(code)),
            Err(None) => return refusal(RESOLVE, Refusal::Unavailable, None),
        };
        let kept: Vec<[u8; 4]> = addresses
            .iter()
            .copied()
            .filter(|ip| scope.policy.admissible_answer(name, *ip, context, local))
            .collect();
        if kept.is_empty() {
            return refusal(RESOLVE, Refusal::AddressDenied, None);
        }
        // The authoritative TTL, capped by MAX_CACHE_MS and the scope; TTL 0
        // is honoured as "do not reuse": one OPEN may use it, then it is gone.
        let single_use = ttl_ms == 0;
        let expires = if single_use {
            now.saturating_add(SINGLE_USE_MS).min(scope.ends)
        } else {
            now.saturating_add(ttl_ms.min(MAX_CACHE_MS)).min(scope.ends)
        };
        scope.resolved.retain(|r| r.name != name);
        if scope.resolved.len() == MAX_RESOLVED {
            scope.resolved.remove(0);
        }
        scope.resolved.push(Resolution { name: name.into(), addresses: kept.clone(), expires, single_use });
        let payload: Vec<u8> = kept.iter().flatten().copied().collect();
        encode(Header { op: RESOLVE, status: 0, slot: 0, generation: 0 }, &payload)
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve<T>(
    scope: &mut ScopeState<T>,
    totals: &mut Totals,
    lookup_times: &mut Vec<u64>,
    now: u64,
    context: Context,
    header: Header,
    payload: &[u8],
    admit: bool,
) -> Result<(String, Address), Refusal> {
    if header.slot != 0 || header.generation != 0 {
        return Err(Refusal::Malformed);
    }
    let name = core::str::from_utf8(payload).ok().and_then(normalize_name).ok_or(Refusal::Malformed)?;
    scope.policy.check_name(&name, context)?;
    let resolver = scope.policy.resolver().ok_or(Refusal::NoResolver)?;
    if !admit {
        return Err(Refusal::Unavailable);
    }
    if scope.lookups >= scope.policy.lookups || totals.lookups >= scope.policy.principal_lookups {
        return Err(Refusal::Lookups);
    }
    // A rate limit on top of the totals: a principal's RESOLVEs per minute.
    lookup_times.retain(|&t| now.saturating_sub(t) < RATE_WINDOW_MS);
    if lookup_times.len() >= scope.policy.lookup_rate as usize {
        return Err(Refusal::Rate);
    }
    lookup_times.push(now);
    scope.lookups += 1;
    totals.lookups += 1;
    Ok((name, resolver))
}

#[allow(clippy::too_many_arguments)]
fn open<T, E: Engine<Endpoint = T>>(
    scope: &mut ScopeState<T>,
    totals: &mut Totals,
    context: Context,
    local: Option<([u8; 4], u8)>,
    header: Header,
    payload: &[u8],
    now: u64,
    admit: bool,
    quota_left: bool,
    generation: u32,
    engine: &mut E,
) -> Result<Vec<u8>, (Refusal, Option<u8>)> {
    let bad = (Refusal::Malformed, None);
    if header.slot != 0 || header.generation != 0 || payload.len() < 7 {
        return Err(bad);
    }
    let port = u16::from_be_bytes([payload[0], payload[1]]);
    let ip: [u8; 4] = payload[2..6].try_into().unwrap();
    let length = payload[6] as usize;
    if port == 0 || payload.len() != 7 + length {
        return Err(bad);
    }
    if super::policy::never(ip) {
        return Err((Refusal::AddressDenied, None));
    }
    let mut binding = None;
    if length == 0 {
        scope.policy.check_port(Target::Address(ip), port, context).map_err(|r| (r, None))?;
    } else {
        let text = core::str::from_utf8(&payload[7..]).map_err(|_| bad)?;
        let name = normalize_name(text).filter(|n| n == text).ok_or(bad)?;
        scope.policy.check_port(Target::Name(name.clone()), port, context).map_err(|r| (r, None))?;
        binding = scope
            .resolved
            .iter()
            .position(|r| r.name == name && r.addresses.contains(&ip) && now < r.expires);
        let bound = binding.is_some();
        // The address restrictions hold at every OPEN, not only when the
        // answer arrived (a redirect is a fresh RESOLVE and OPEN).
        if !bound || !scope.policy.admissible_answer(&name, ip, context, local) {
            return Err((Refusal::NotResolved, None));
        }
    }
    if !admit {
        return Err((Refusal::Unavailable, None));
    }
    if scope.grants.len() >= scope.policy.connections {
        return Err((Refusal::Connections, None));
    }
    if scope.opens >= scope.policy.opens || totals.opens >= scope.policy.principal_opens {
        return Err((Refusal::Opens, None));
    }
    if scope.bytes >= scope.policy.bytes || totals.bytes >= scope.policy.principal_bytes {
        return Err((Refusal::Bytes, None));
    }
    if !quota_left {
        return Err((Refusal::Quota, None));
    }
    let lifetime = scope.policy.lifetime_ms.min(scope.ends.saturating_sub(now));
    if lifetime < 1000 {
        return Err((Refusal::Expired, None));
    }
    let peer = Address { ip, port };
    let endpoint = engine.grant(peer, lifetime).map_err(|e| (Refusal::Engine, Some(e.code())))?;
    scope.opens += 1;
    totals.opens += 1;
    if let Some(at) = binding.filter(|&at| scope.resolved[at].single_use) {
        scope.resolved.remove(at);
    }
    let slot = scope.next_slot;
    scope.next_slot = scope.next_slot.wrapping_add(1).max(1);
    scope.grants.push(Grant { slot, generation, peer, expires: now.saturating_add(lifetime), endpoint });
    let mut body = [0u8; 6];
    body[..4].copy_from_slice(&ip);
    body[4..].copy_from_slice(&port.to_be_bytes());
    Ok(encode(Header { op: OPEN, status: 0, slot, generation }, &body))
}

fn stream_op<T, E: Engine<Endpoint = T>>(
    scope: &mut ScopeState<T>,
    totals: &mut Totals,
    header: Header,
    inner: &[u8],
    now: u64,
    engine: &mut E,
) -> Result<Vec<u8>, (Refusal, Option<u8>)> {
    let Some(at) = scope
        .grants
        .iter()
        .position(|g| g.slot == header.slot && g.generation == header.generation)
    else {
        return Err((scope.missing(header.generation), None));
    };
    if now >= scope.grants[at].expires {
        let mut grant = scope.grants.remove(at);
        engine.revoke(&mut grant.endpoint);
        scope.lapse(grant.generation);
        return Err((Refusal::Expired, None));
    }
    if inner.len() < 12 || inner.len() > stream::MAX_MESSAGE {
        return Err((Refusal::Malformed, None));
    }
    let peer = scope.grants[at].peer;
    if inner[4..8] != peer.ip || inner[8..10] != peer.port.to_be_bytes() {
        return Err((Refusal::HostDenied, None));
    }
    let left = scope
        .policy
        .bytes
        .saturating_sub(scope.bytes)
        .min(scope.policy.principal_bytes.saturating_sub(totals.bytes));
    let mut request = [0u8; stream::MAX_MESSAGE];
    request[..inner.len()].copy_from_slice(inner);
    let request = &mut request[..inner.len()];
    let count = u16::from_be_bytes([request[10], request[11]]) as u64;
    match request[1] {
        stream::WRITE if count > left => return Err((Refusal::Bytes, None)),
        stream::READ if left == 0 => return Err((Refusal::Bytes, None)),
        stream::READ if count > left => request[10..12].copy_from_slice(&(left as u16).to_be_bytes()),
        _ => {}
    }
    let expires = scope.grants[at].expires;
    let mut reply = [0u8; d::MAX_MESSAGE];
    let length = engine.request(&mut scope.grants[at].endpoint, request, &mut reply).min(d::MAX_MESSAGE);
    let succeeded = length >= HEADER && reply[2] == 0;
    if succeeded && matches!(request[1], stream::WRITE | stream::READ) {
        let moved = u16::from_be_bytes([reply[10], reply[11]]) as u64;
        scope.bytes += moved;
        totals.bytes += moved;
    }
    if engine.now_ms() >= expires {
        let mut grant = scope.grants.remove(at);
        engine.revoke(&mut grant.endpoint);
        scope.lapse(grant.generation);
        if !succeeded {
            return Err((Refusal::Expired, None));
        }
    }
    Ok(encode(Header { status: 0, ..header }, &reply[..length]))
}

#[cfg(test)]
mod observation_tests {
    use super::*;

    #[derive(Default)]
    struct CountingEngine { granted: usize, requests: usize, revoked: usize }
    impl Engine for CountingEngine {
        type Endpoint = usize;
        fn grant(&mut self, _: Address, _: u64) -> Result<usize, stream::Error> {
            self.granted += 1;
            Ok(self.granted)
        }
        fn request(&mut self, _: &mut usize, _: &[u8], _: &mut [u8; d::MAX_MESSAGE]) -> usize {
            self.requests += 1;
            0
        }
        fn revoke(&mut self, _: &mut usize) { self.revoked += 1; }
        fn now_ms(&self) -> u64 { 0 }
    }
    fn policy(lifetime_ms: u64, scope_ms: u64) -> Policy {
        let mut policy = Policy::parse(b"absd-net-access/1\nallow 198.51.100.7 80\nconnections 4\nopens 64\n").unwrap();
        policy.lifetime_ms = lifetime_ms;
        policy.scope_ms = scope_ms;
        policy
    }
    fn mint(broker: &mut Broker<usize>, engine: &mut CountingEngine, scope: Scope, now: u64) {
        let frame = encode(Header { op: OPEN, status: 0, slot: 0, generation: 0 }, &[0, 80, 198, 51, 100, 7, 0]);
        let Outcome::Reply(reply) = broker.request(scope, &frame, now, true, engine) else { panic!("OPEN reply") };
        assert_eq!(decode(&reply).unwrap().0.status, 0);
    }

    #[test]
    fn observation_empty_has_no_remaining_lifetime_and_preserves_capacity() {
        let broker = Broker::<usize>::new(Limits { capacity: 5, per_principal: 3, scopes: 2 });
        let observation = broker.observation(777);
        assert_eq!(observation.schema_version, 1);
        assert_eq!(observation.observed_ms, 777);
        assert_eq!(observation.capacity, 5);
        assert_eq!(observation.live_grants, 0);
        assert_eq!(observation.min_remaining_ms, None);
    }

    #[test]
    fn observation_counts_six_charged_grants_within_their_ttl_without_effects() {
        let mut broker = Broker::default();
        let mut engine = CountingEngine::default();
        for now in [0, 100] {
            let principal = broker.open_principal(Context::Remote);
            let scope = broker.begin(principal, policy(30_000, 60_000), now).unwrap();
            for _ in 0..3 { mint(&mut broker, &mut engine, scope, now); }
        }
        let before = broker.observation(1_000);
        assert_eq!(before.live_grants, 6);
        assert_eq!(before.capacity, 6);
        assert_eq!(before.min_remaining_ms, Some(29_000));
        // Counting is not fair-share admission: a third principal lowers the
        // share, but never changes the actual six charged grant identities.
        let principal = broker.open_principal(Context::Remote);
        let _scope = broker.begin(principal, policy(30_000, 60_000), 1_000).unwrap();
        assert_eq!(broker.observation(1_000), before);
        assert_eq!(broker.observation(30_000).live_grants, 3);
        assert_eq!(broker.observation(30_000).min_remaining_ms, Some(100));
        assert_eq!(broker.observation(30_100).live_grants, 0);
        assert_eq!(broker.observation(30_100).min_remaining_ms, None);
        // Observation filters elapsed authority but does not reap retained
        // entries, spend counters, call the engine, or make admission capacity.
        assert_eq!(broker.total(), 6);
        assert_eq!(broker.next_grant, 7);
        assert_eq!(engine.granted, 6);
        assert_eq!(engine.requests, 0);
        assert_eq!(engine.revoked, 0);
        assert_eq!(broker.observation(1_000), before);
        for principal in broker.principals.iter().flatten() {
            assert_eq!(principal.totals.opens, if principal.scopes[0].grants.is_empty() { 0 } else { 3 });
        }
    }

    #[test]
    fn observation_uses_strict_scope_and_grant_deadlines_even_without_expire() {
        let mut broker = Broker::default();
        let mut engine = CountingEngine::default();
        let principal = broker.open_principal(Context::Remote);
        let scope = broker.begin(principal, policy(30_000, 5_000), 0).unwrap();
        mint(&mut broker, &mut engine, scope, 0);
        // A scope normally bounds mint lifetime. Keep a later retained grant
        // deadline to directly exercise the observer's independent scope bound.
        broker.principals[principal.index].as_mut().unwrap().scopes[0].grants[0].expires = 30_000;
        assert_eq!(broker.observation(4_999).min_remaining_ms, Some(1));
        assert_eq!(broker.observation(5_000).live_grants, 0);
        assert_eq!(broker.observation(5_000).min_remaining_ms, None);
        assert_eq!(broker.total(), 1);
        assert_eq!(engine.revoked, 0);
        broker.expire(5_000, &mut engine);
        assert_eq!(broker.total(), 0);
        assert_eq!(engine.revoked, 1);
    }
}
