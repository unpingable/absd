//! TEMPORARY sshd-HOSTED ADAPTER for #225 application network admission.
//!
//! Named so it can be removed: when #223 moves NIC ownership out of sshd,
//! this file goes with it and the new NIC holder hosts the same
//! `absd_net::appnet::Broker`. Nothing of the admission contract lives here
//! (frames, policy, budgets, quotas, fences are `absd_net::appnet`); this
//! file connects what sshd already has:
//!
//! * the principal: each authenticated session's shell is one execution
//!   principal (remote or local context), opened by its [`Lease`] at spawn;
//! * the request channels: sshd creates [`absd_runtime::netchan`] pipe pairs
//!   for the shell (startup roles 26/27) and holds the issuer's ends here.
//!   The shell delegates a copy to a `net` command at spawn. A command's
//!   **scope is derived from kernel state**: it begins when the channel's
//!   request pipe has a writer besides the shell and ends when it has none
//!   (`pipe_info` writers). A command cannot open, extend or reset a scope by
//!   anything it sends; the shell's only message (`NET_RELEASE`) asks to be
//!   told when sshd has *observed* the end, so it never reuses a channel
//!   whose previous scope is still live;
//! * the policy: the configuration owner's active `net-access` component
//!   (`/etc/net-access.conf`), read when a scope begins. When that component
//!   changes, every scope begun under the old one is retired;
//! * the engine ([`Nic`]): sshd's `Stack`, minting exact-peer stream grants
//!   and running one nonblocking DNS lookup at a time (random id and random
//!   source port per query, refused without entropy).
//!
//! Administration has precedence. Loss of link fences at once. Shutdown and
//! configuration apply withdraw admission, let live grants drain for at most
//! [`DRAIN_MS`], then fence them (abort: unknown effect, as for any abort).
use absd_net::serve::{LocalEcho, EchoStatus};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use absd_net::appnet::{self, Broker, Context, Engine, Outcome, Policy, Principal, Refusal, ScopeKey};
use absd_net::datagram::{self, Address};
use absd_net::{dns, stream};

pub const POLICY_PATH: &str = "/etc/net-access.conf";
/// What https-fetch(1) may be provisioned with: a pinned issuer profile and
/// that issuer's certificate. The issuer states which of them exist
/// (`appnet::TRUST`), because it reads the machine's own `/etc` and a
/// command's view of `/etc` can be narrower.
pub const TRUST_PROFILE_PATH: &str = "/etc/https-fetch.conf";
pub const TRUST_ISSUER_PATH: &str = "/etc/https-issuer.der";
/// Each file's limit in https-fetch; a larger one is not a usable profile.
pub const TRUST_FILE_BYTES: usize = 4096;

/// One provisioning file as the trust statement needs it: `Ok(None)` only
/// for a file that does not exist, its SHA-256 when it is a usable size,
/// and `Err` for anything else (unreadable, empty, oversized).
pub fn trust_file(read: std::io::Result<Vec<u8>>) -> Result<Option<[u8; 32]>, ()> {
    use sha2::Digest;
    match read {
        Ok(bytes) if !bytes.is_empty() && bytes.len() <= TRUST_FILE_BYTES => Ok(Some(sha2::Sha256::digest(&bytes).into())),
        Ok(_) => Err(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

/// The statement from the two reads; `None` when it cannot be made.
pub fn trust_of(profile: std::io::Result<Vec<u8>>, issuer: std::io::Result<Vec<u8>>) -> Option<appnet::Trust> {
    appnet::Trust::of(trust_file(profile).ok()?, trust_file(issuer).ok()?)
}

/// The machine's own `/etc`, read by the issuer at each request.
pub fn machine_trust() -> Option<appnet::Trust> {
    trust_of(std::fs::read(TRUST_PROFILE_PATH), std::fs::read(TRUST_ISSUER_PATH))
}
/// Longest drain before an administrative fence.
pub const DRAIN_MS: u64 = 2_000;
/// Longest a configuration request is held for the drain and the engine's
/// endpoint release, before it is passed on regardless.
pub const HOLD_MS: u64 = 5_000;
/// Longest a request frame may stay partial before its scope is poisoned.
pub const FRAME_MS: u64 = 1_000;
/// Queued DNS lookups, all sessions (each command has at most one).
pub const MAX_WAITING: usize = 8;

/// The NIC holder's protocol engine, as the issuer uses it.
pub trait Nic {
    fn local_echo(&mut self, _: LocalEcho) -> EchoStatus { EchoStatus::Unavailable }
    type Stream;
    type Datagram: Copy;
    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<Self::Stream, stream::Error>;
    fn request(&mut self, endpoint: &mut Self::Stream, inner: &[u8], reply: &mut [u8; datagram::MAX_MESSAGE]) -> usize;
    fn revoke(&mut self, endpoint: &mut Self::Stream);
    fn bind(&mut self, local_port: u16, peer: Address) -> Result<Self::Datagram, datagram::Error>;
    fn send(&mut self, endpoint: Self::Datagram, peer: Address, bytes: &[u8]) -> Result<(), datagram::Error>;
    fn receive(&mut self, endpoint: Self::Datagram, bytes: &mut [u8]) -> Result<(usize, Address), datagram::Error>;
    fn close(&mut self, endpoint: Self::Datagram);
    /// The NIC monotonic clock used by the engine's grant deadlines.
    fn now_ms(&self) -> u64;
    /// The NIC holder's own on-link network.
    fn local(&self) -> Option<([u8; 4], u8)>;
}

struct AsEngine<'a, N>(&'a mut N);
impl<N: Nic> Engine for AsEngine<'_, N> {
    type Endpoint = N::Stream;
    fn local_echo(&mut self, op: LocalEcho) -> EchoStatus { self.0.local_echo(op) }
    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<N::Stream, stream::Error> {
        self.0.grant(peer, lifetime_ms)
    }
    fn request(&mut self, e: &mut N::Stream, inner: &[u8], reply: &mut [u8; datagram::MAX_MESSAGE]) -> usize {
        self.0.request(e, inner, reply)
    }
    fn revoke(&mut self, e: &mut N::Stream) {
        self.0.revoke(e)
    }
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
}

/// sshd's NIC engine (`Stack`, or the ABSD engine) as the issuer's engine. Stream grants take local ports
/// from a counter in 32768..49151; DNS binds use random ports (above).
pub struct StackNic<'a, S: ?Sized> {
    pub stack: &'a mut S,
    pub cursor: &'a mut u16,
}

impl<S> Nic for StackNic<'_, S>
where
    S: stream::Service + datagram::Service + absd_net::serve::Host + ?Sized,
{
    type Stream = stream::Session;
    fn local_echo(&mut self, op: LocalEcho) -> EchoStatus {
        absd_net::serve::Host::local_echo(self.stack, op)
    }
    type Datagram = datagram::Endpoint;
    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<stream::Session, stream::Error> {
        for _ in 0..=stream::MAX_ENDPOINTS {
            let local_port = 32768 + *self.cursor % 16384;
            *self.cursor = self.cursor.wrapping_add(1);
            let grant = stream::Grant { local_port, peer, connect_timeout_ms: lifetime_ms.min(10_000), lifetime_ms };
            match stream::Session::grant(self.stack, grant) {
                Err(stream::Error::InUse) => continue,
                other => return other,
            }
        }
        Err(stream::Error::InUse)
    }
    fn request(&mut self, e: &mut stream::Session, inner: &[u8], reply: &mut [u8; datagram::MAX_MESSAGE]) -> usize {
        e.request(self.stack, inner, reply)
    }
    fn revoke(&mut self, e: &mut stream::Session) {
        e.revoke(self.stack)
    }
    fn bind(&mut self, local_port: u16, peer: Address) -> Result<datagram::Endpoint, datagram::Error> {
        self.stack.datagram_bind(datagram::Grant { local_port, peer })
    }
    fn send(&mut self, e: datagram::Endpoint, peer: Address, bytes: &[u8]) -> Result<(), datagram::Error> {
        self.stack.datagram_send(e, peer, bytes)
    }
    fn receive(&mut self, e: datagram::Endpoint, bytes: &mut [u8]) -> Result<(usize, Address), datagram::Error> {
        self.stack.datagram_receive(e, bytes)
    }
    fn close(&mut self, e: datagram::Endpoint) {
        let _ = self.stack.datagram_close(e);
    }
    fn now_ms(&self) -> u64 {
        absd_net::serve::Host::now_ms(self.stack)
    }
    fn local(&self) -> Option<([u8; 4], u8)> {
        let config = absd_net::serve::Host::config(self.stack);
        let prefix = config.prefix_len.min(32);
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
        Some(((u32::from_be_bytes(config.address.octets()) & mask).to_be_bytes(), prefix))
    }
}

/// The issuer's ends of one request channel.
pub trait Channel {
    /// The request pipe's readiness handle, when this is a kernel channel.
    fn readiness_handle(&self) -> Option<u64> { None }
    /// `pipe_info` of the request pipe: (bytes available, writers).
    fn requests(&self) -> Result<(u64, u64), i64>;
    /// Reads at most `bytes.len()` of what is available, without waiting.
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, i64>;
    /// Writes what fits now (`Ok(0)`: full); `Err` once the reader is gone.
    fn write(&mut self, bytes: &[u8]) -> Result<usize, i64>;
}

/// sshd's ends of a channel made by `absd_runtime::netchan`.
#[cfg(target_os = "absd")]
pub struct KernelChannel {
    pub requests: u64,
    pub replies: u64,
}

#[cfg(target_os = "absd")]
impl Channel for KernelChannel {
    fn readiness_handle(&self) -> Option<u64> {
        Some(self.requests)
    }
    fn requests(&self) -> Result<(u64, u64), i64> {
        absd_runtime::fsd::pipe_info(self.requests).map(|[available, _, _, writers]| (available, writers))
    }
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, i64> {
        match absd_runtime::read_within(self.requests, bytes, 1) {
            Err(-110) => Ok(0),
            other => other,
        }
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, i64> {
        let [_, free, readers, _] = absd_runtime::fsd::pipe_info(self.replies)?;
        if readers == 0 {
            return Err(-32);
        }
        let count = bytes.len().min(free as usize);
        if count == 0 {
            return Ok(0);
        }
        match absd_runtime::write_within(self.replies, &bytes[..count], 1) {
            Err(-110) => Ok(0),
            Ok(n) if n <= count => Ok(n),
            Ok(_) => Err(-5),
            Err(code) => Err(code),
        }
    }
}

#[cfg(target_os = "absd")]
impl Drop for KernelChannel {
    fn drop(&mut self) {
        let _ = absd_runtime::close(self.requests);
        let _ = absd_runtime::close(self.replies);
    }
}

/// The control-channel answer a shell waits for.
pub struct Answer(pub u8, pub String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// No command holds the channel.
    Idle,
    /// A command holds it; `None` when no scope could be admitted.
    Attached(Option<ScopeKey>),
    /// The command broke the framing: its scope is gone, nothing more is
    /// read until it lets go of the channel.
    Poisoned,
    /// The shell's end is gone.
    Dead,
}

struct NetChannel<C> {
    io: C,
    state: State,
    input: Vec<u8>,
    output: Vec<u8>,
    partial_since: Option<u64>,
    resolving: bool,
    // Holder-derived scope identity and one bounded first-OPEN audit. Exhausted
    // serials disable correlation rather than reuse an earlier identity.
    scope_serial: Option<u64>,
    open_audited: bool,
    /// This scope has had its one trust statement (`appnet::TRUST`).
    trust_stated: bool,
}

impl<C: Channel> NetChannel<C> {
    /// One bounded reply transfer, if any is queued. `true`: nothing is
    /// left queued. A reader that is gone drops what was queued.
    fn offer_output(&mut self) -> bool {
        if !self.output.is_empty() {
            let count = self.output.len().min(appnet::CHANNEL_TRANSFER_BYTES);
            match self.io.write(&self.output[..count]) {
                Ok(n) => {
                    self.output.drain(..n);
                }
                Err(_) => self.output.clear(),
            }
        }
        self.output.is_empty()
    }
}

struct LeaseState<C> {
    id: u64,
    principal: Principal,
    channels: Vec<NetChannel<C>>,
    release: Option<usize>,
    answer: Option<Answer>,
    hold: Option<u64>,
}

struct Lookup<D> {
    lease: u64,
    channel: usize,
    scope: ScopeKey,
    name: String,
    resolver: Address,
    endpoint: Option<D>,
    query: dns::Lookup,
    deadline: u64,
    retry: u64,
    sent: u32,
}

pub struct Issuer<C, S, D> {
    /// False in a boot without a NIC holder's stack: nothing is admitted.
    nic: bool,
    broker: Broker<S>,
    leases: Vec<LeaseState<C>>,
    closing: Vec<Principal>,
    waiting: VecDeque<(u64, usize, ScopeKey, String, Address)>,
    lookup: Option<Lookup<D>>,
    next_lease: u64,
    entropy: fn(&mut [u8]) -> Result<(), ()>,
    drain_until: Option<u64>,
    engine_busy: bool,
    /// The configuration owner's count of policy changes, as last seen.
    policy_epoch: Option<u64>,
    policy_changed: bool,
    /// The engine's IPv4 binding generation, as last seen.
    network_generation: Option<u64>,
    network_changed: bool,
    /// Answers `appnet::TRUST`. `None`: no statement, the request is refused.
    trust: fn() -> Option<appnet::Trust>,
}

/// One ordinary operator audit record per holder-derived scope's first OPEN.
/// `none` means no live grant; it never denotes an unknown positive lifetime.
fn first_open_audit(lease: u64, channel: usize, scope: u64, observation: appnet::GrantObservation, status: u8) {
    let remaining = observation.min_remaining_ms.map_or_else(|| "none".into(), |ms| ms.to_string());
    info!("APPNET POOL v={} lease={lease} channel={channel} scope={scope} observed_ms={} live={} capacity={} min_remaining_ms={remaining} status={status}",
        observation.schema_version, observation.observed_ms, observation.live_grants, observation.capacity);
}

pub fn getrandom_entropy(bytes: &mut [u8]) -> Result<(), ()> {
    getrandom::fill(bytes).map_err(|_| ())
}

/// One session's standing with the issuer. Dropping it closes the principal:
/// every grant it holds is revoked at the next pass.
pub struct Lease<C, S, D> {
    issuer: Rc<RefCell<Issuer<C, S, D>>>,
    id: u64,
}

impl<C: Channel, S, D> Lease<C, S, D> {
    pub fn open(issuer: &Rc<RefCell<Issuer<C, S, D>>>, context: Context, channels: Vec<C>) -> Self {
        let mut state = issuer.borrow_mut();
        let principal = state.broker.open_principal(context);
        let id = state.next_lease;
        state.next_lease += 1;
        let channels = channels
            .into_iter()
            .map(|io| NetChannel { io, state: State::Idle, input: Vec::new(), output: Vec::new(), partial_since: None, resolving: false, scope_serial: Some(0), open_audited: false, trust_stated: false })
            .collect();
        state.leases.push(LeaseState { id, principal, channels, release: None, answer: None, hold: None });
        Lease { issuer: issuer.clone(), id }
    }

    /// Issuer-local identity for trusted operator audit correlation only.
    pub fn id(&self) -> u64 { self.id }

    pub fn readiness_handles(&self) -> Vec<u64> {
        let issuer = self.issuer.borrow();
        issuer.leases.iter().find(|lease| lease.id == self.id).map_or_else(Vec::new, |lease| {
            lease.channels.iter().filter_map(|channel| channel.io.readiness_handle()).collect()
        })
    }

    /// The shell asks to be told once sshd has seen channel `index` free.
    /// `false`: a request is already outstanding (out of turn).
    pub fn submit_release(&self, index: usize) -> bool {
        let mut issuer = self.issuer.borrow_mut();
        let Some(lease) = issuer.leases.iter_mut().find(|l| l.id == self.id) else { return false };
        if lease.release.is_some() || lease.answer.is_some() {
            return false;
        }
        lease.release = Some(index);
        true
    }

    pub fn take_answer(&self) -> Option<Answer> {
        let mut issuer = self.issuer.borrow_mut();
        issuer.leases.iter_mut().find(|l| l.id == self.id).and_then(|l| l.answer.take())
    }

    /// An operator configuration request arrived on this session: hold it
    /// while the issuer drains. `true`: pass it on now.
    pub fn configuration_may_proceed(&self, now: u64) -> bool {
        let mut issuer = self.issuer.borrow_mut();
        let quiet = !issuer.broker.active() && !issuer.engine_busy;
        let Some(lease) = issuer.leases.iter_mut().find(|l| l.id == self.id) else { return true };
        let since = *lease.hold.get_or_insert(now);
        let done = quiet || now.saturating_sub(since) >= HOLD_MS;
        if done {
            lease.hold = None;
        }
        done
    }
}

impl<C, S, D> Drop for Lease<C, S, D> {
    fn drop(&mut self) {
        // Never reentered: the issuer is borrowed only inside its own calls.
        let mut issuer = self.issuer.borrow_mut();
        if let Some(at) = issuer.leases.iter().position(|l| l.id == self.id) {
            let lease = issuer.leases.remove(at);
            issuer.closing.push(lease.principal);
        }
    }
}

/// Whether a configuration request takes part in the configuration-change
/// lifecycle, so it waits (bounded) for application grants to drain. Only a
/// mutating request (try, apply, confirm, rollback) does; inspection (show,
/// check) and an undecodable request never do. `absd.rs` uses exactly this.
pub fn configuration_holds(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"KEY1YES ") {return true}
    use crate::config_request::Request;
    !matches!(Request::decode(bytes), Ok(Request::Show(_) | Request::Hostname(None) | Request::Check { .. }) | Err(_))
}

/// The issuer's administrative drain input, from the system's state:
/// shutdown or restart latched, or the configuration owner no longer
/// admitting new application networking. `absd.rs` uses exactly this.
pub fn administrative_drain(shutdown: bool, restart_requested: bool, owner_admits: bool) -> bool {
    shutdown || restart_requested || !owner_admits
}

/// The policy a scope begins under, from the configuration owner's active
/// `net-access` component. Empty is absent: a machine whose configuration
/// has no such component, or a peer that never sent one. Absent and invalid
/// both deny everything; neither falls back to the interactive default,
/// which exists only as a stored component (`Owner::open_interactive`).
///
/// `lease_resolver` is the resolver of the DHCP lease in force, read from
/// the engine's binding by the caller at this moment
/// (`absd_net::serve::Ipv4Binding::resolver`). Only a policy that says
/// `resolver dhcp` uses it. Nothing stores the result: the next command
/// derives it again, and scopes begun under an earlier binding are retired
/// when the binding's generation moves (`Issuer::set_network_generation`).
pub fn policy_of(component: &[u8], lease_resolver: Option<[u8; 4]>) -> (Policy, String) {
    if component.is_empty() {
        return (Policy::deny_all(), format!("no {POLICY_PATH}: every request refused"));
    }
    match Policy::parse(component) {
        Ok(policy) => (policy.bind_lease(lease_resolver), String::new()),
        Err(e) => (Policy::deny_all(), format!("{POLICY_PATH} line {}: invalid; every request refused", e.line)),
    }
}

/// What `net-status` says of that same component.
pub fn policy_source(component: &[u8]) -> absd_fsd::net_status::AppPolicy {
    use absd_fsd::net_status::AppPolicy;
    if component.is_empty() {
        AppPolicy::None
    } else if Policy::parse(component).is_err() {
        AppPolicy::Invalid
    } else if appnet::is_interactive_default(component) {
        AppPolicy::Default
    } else {
        AppPolicy::File
    }
}

/// The issuer's standing for the status sample.
pub fn standing(component: &[u8], generation: u64, observation: appnet::GrantObservation) -> absd_fsd::net_status::Appnet {
    let bounded = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
    absd_fsd::net_status::Appnet {
        policy: policy_source(component),
        generation,
        live: bounded(observation.live_grants),
        capacity: bounded(observation.capacity),
    }
}

fn frame_reply(output: &mut Vec<u8>, reply: &[u8]) {
    output.extend_from_slice(&(reply.len() as u16).to_be_bytes());
    output.extend_from_slice(reply);
}

impl<C: Channel, S, D: Copy> Issuer<C, S, D> {
    pub fn new(nic: bool, entropy: fn(&mut [u8]) -> Result<(), ()>) -> Self {
        Self {
            nic,
            broker: Broker::default(),
            leases: Vec::new(),
            closing: Vec::new(),
            waiting: VecDeque::new(),
            lookup: None,
            next_lease: 1,
            entropy,
            drain_until: None,
            engine_busy: false,
            policy_epoch: None,
            policy_changed: false,
            network_generation: None,
            network_changed: false,
            trust: || None,
        }
    }

    /// Where trust statements come from ([`machine_trust`] in the server).
    /// Until this is set every `appnet::TRUST` request is refused.
    pub fn set_trust_source(&mut self, trust: fn() -> Option<appnet::Trust>) {
        self.trust = trust;
    }

    /// The configuration owner's count of application network policy changes
    /// (`Owner::net_access_epoch`). The first value is the baseline; a later
    /// different one retires every scope at the next pass.
    pub fn set_policy_epoch(&mut self, epoch: u64) {
        if self.policy_epoch.is_none() {
            self.policy_epoch = Some(epoch);
        } else if self.policy_epoch != Some(epoch) {
            self.policy_epoch = Some(epoch);
            self.policy_changed = true;
        }
    }

    /// The engine's count of IPv4 binding changes
    /// (`absd_net::serve::Ipv4Binding::generation`): a lease acquired, lost
    /// or renewed on other terms, or static configuration replaced. The
    /// first value is the baseline; a later different one retires every
    /// scope at the next pass, because each holds the resolver and local
    /// address of the binding it began under. A renewal that changes
    /// nothing does not move the count and retires nothing.
    pub fn set_network_generation(&mut self, generation: u64) {
        if self.network_generation.is_none() {
            self.network_generation = Some(generation);
        } else if self.network_generation != Some(generation) {
            self.network_generation = Some(generation);
            self.network_changed = true;
        }
    }

    /// Live grants and the issuer's capacity at `now`, for the status sample.
    pub fn observation(&self, now: u64) -> appnet::GrantObservation {
        self.broker.observation(now)
    }

    /// Live application grants, all principals.
    pub fn grants(&self) -> usize {
        self.broker.total()
    }

    /// Whether this boot's issuer has a stack to serve requests with.
    pub fn has_nic(&self) -> bool {
        self.nic
    }

    /// No grant live and no lookup in flight.
    pub fn idle(&self) -> bool {
        !self.broker.active() && self.lookup.is_none()
    }

    /// A held configuration request (from any session) wants the issuer
    /// drained; derived from every lease, so one finishing never reopens
    /// admission while another still holds.
    pub fn hold_requested(&self) -> bool {
        self.leases.iter().any(|l| l.hold.is_some())
    }

    /// Whether the engine still reports application endpoints (an aborted
    /// socket lingers briefly after its grant is revoked).
    pub fn set_engine_busy(&mut self, busy: bool) {
        self.engine_busy = busy;
    }

    fn random_u16(&self) -> Option<u16> {
        let mut bytes = [0u8; 2];
        (self.entropy)(&mut bytes).ok().map(|_| u16::from_be_bytes(bytes))
    }

    /// One bounded pass. `link_ok`: carrier up and NIC enabled. `drain`:
    /// shutdown, restart or configuration pending (admission withdrawn,
    /// grants fenced after [`DRAIN_MS`]).
    pub fn step<N: Nic<Stream = S, Datagram = D>>(
        &mut self,
        nic: &mut N,
        link_ok: bool,
        drain: bool,
        now: u64,
        policy: &dyn Fn() -> (Policy, String),
    ) -> bool {
        let drain = drain || self.hold_requested();
        let mut moved = !self.closing.is_empty();
        self.broker.set_local(nic.local());
        for principal in std::mem::take(&mut self.closing) {
            self.broker.close_principal(principal, &mut AsEngine(nic));
        }
        // Before any channel is served: a command that was running when the
        // policy changed keeps nothing of the old one.
        if std::mem::take(&mut self.policy_changed) {
            moved = true;
            self.broker.retire(&mut AsEngine(nic));
            info!("APPNET FENCE reason=policy");
        }
        // The same for the network: every scope holds the resolver and
        // local address of the binding it began under. None keeps them
        // past that binding, whether or not it holds a grant yet; the next
        // command's scope reads the binding in force.
        if std::mem::take(&mut self.network_changed) {
            moved = true;
            self.broker.retire(&mut AsEngine(nic));
            self.finish_lookup(nic, Err(None));
            while let Some((lease, channel, scope, name, _)) = self.waiting.pop_front() {
                if self.lookup_live(lease, channel, scope) {
                    let reply = self.broker.resolved(scope, &name, Err(None), now, None);
                    self.deliver(lease, channel, reply);
                }
            }
            info!("APPNET FENCE reason=network");
        }
        if !link_ok || !self.nic {
            if self.broker.holds_state() {
                self.broker.fence(&mut AsEngine(nic));
                info!("APPNET FENCE reason=link");
            }
        } else if drain {
            let until = *self.drain_until.get_or_insert(now + DRAIN_MS);
            if self.broker.holds_state() && (now >= until || !self.broker.active()) {
                self.broker.fence(&mut AsEngine(nic));
                info!("APPNET FENCE reason=administration");
            }
        } else {
            self.drain_until = None;
        }
        let admit = self.nic && link_ok && !drain;
        self.broker.expire(now, &mut AsEngine(nic));
        for at in 0..self.leases.len() {
            for index in 0..self.leases[at].channels.len() {
                moved |= self.step_channel(nic, at, index, admit, now, policy);
            }
            let lease = &mut self.leases[at];
            if let Some(index) = lease.release {
                let answer = match lease.channels.get(index).map(|c| (c.state, c.io.requests().map(|(a, _)| a).unwrap_or(0))) {
                    // Idle and empty: nothing of the last command can reach the next.
                    Some((State::Idle, 0)) => Some(Answer(0, String::new())),
                    Some((State::Idle, _)) => None,
                    Some((State::Dead, _)) | None => Some(Answer(1, "net: no such channel\n".into())),
                    _ => None,
                };
                if let Some(answer) = answer {
                    lease.release = None;
                    lease.answer = Some(answer);
                    moved = true;
                }
            }
        }
        let lookup = self.lookup.is_some();
        self.step_lookup(nic, admit, now);
        moved || lookup != self.lookup.is_some()
    }

    fn step_channel<N: Nic<Stream = S, Datagram = D>>(
        &mut self,
        nic: &mut N,
        at: usize,
        index: usize,
        admit: bool,
        now: u64,
        policy: &dyn Fn() -> (Policy, String),
    ) -> bool {
        let principal = self.leases[at].principal;
        let lease_id = self.leases[at].id;
        let channel = &mut self.leases[at].channels[index];
        let mut moved = false;
        if channel.state == State::Dead {
            return false;
        }
        // An unreadable channel counts as abandoned (no writers).
        let (available, writers) = channel.io.requests().unwrap_or_default();
        // Scope boundaries come from who holds the channel, nothing else.
        match (channel.state, writers) {
            (_, 0) => {
                if let State::Attached(Some(scope)) = channel.state {
                    self.broker.end(scope, &mut AsEngine(nic));
                }
                channel.state = State::Dead;
                return true;
            }
            (State::Attached(_) | State::Poisoned, 1) => {
                if let State::Attached(Some(scope)) = channel.state {
                    self.broker.end(scope, &mut AsEngine(nic));
                    info!("APPNET SCOPE end");
                }
                channel.state = State::Idle;
                channel.input.clear();
                channel.output.clear();
                channel.partial_since = None;
                channel.resolving = false;
                moved = true;
            }
            (State::Idle, 2..) => {
                moved = true;
                channel.scope_serial = channel.scope_serial.and_then(|serial| serial.checked_add(1));
                channel.open_audited = false;
                channel.trust_stated = false;
                let (policy, note) = policy();
                let installed = policy.installed();
                let scope = self.broker.begin(principal, policy, now);
                info!(
                    "APPNET SCOPE begin policy={} admitted={}{}",
                    if installed { "installed" } else { "deny-all" },
                    scope.is_some(),
                    if note.is_empty() { String::new() } else { format!(" note={note:?}") }
                );
                channel.state = State::Attached(scope);
                // The scope's first frame: the command's client discards
                // anything before it (an earlier command's unread replies).
                frame_reply(&mut channel.output, &appnet::encode(appnet::Header { op: appnet::HELLO, status: 0, slot: 0, generation: 0 }, &[]));
            }
            _ => {}
        }
        // Bytes with no command attached (or after a framing failure) are
        // never interpreted: discard them, bounded per pass.
        if !matches!(channel.state, State::Attached(_)) {
            let mut sink = [0u8; 256];
            let mut left = available;
            for _ in 0..8 {
                if left == 0 {
                    break;
                }
                match channel.io.read(&mut sink[..(left as usize).min(256)]) {
                    Ok(n) if n > 0 => {
                        left = left.saturating_sub(n as u64);
                        moved = true;
                    }
                    _ => break,
                }
            }
            return moved;
        }
        let output_before = channel.output.len();
        let offered = channel.offer_output();
        moved |= channel.output.len() < output_before;
        if !offered {
            return moved;
        }
        if channel.resolving {
            return moved;
        }
        // Consume one already queued frame before unrelated session work can
        // interrupt this issuer. Reading only its prefix would manufacture a
        // partial-frame deadline even when the complete request was ready.
        // The fixed budget also permits short transfers. Never consume
        // bytes from the next frame in this pass.
        let mut left = available;
        for _ in 0..8 {
            if left == 0 {
                break;
            }
            let wanted = if channel.input.len() < 2 {
                2
            } else {
                let length = u16::from_be_bytes([channel.input[0], channel.input[1]]) as usize;
                if !(appnet::HEADER..=appnet::MAX_FRAME).contains(&length) {
                    break;
                }
                2 + length
            };
            if channel.input.len() == wanted {
                break;
            }
            let mut buffer = [0u8; appnet::CHANNEL_TRANSFER_BYTES];
            let room = (wanted - channel.input.len()).min(buffer.len()).min(left as usize);
            match channel.io.read(&mut buffer[..room]) {
                Ok(n) if n > 0 => {
                    channel.input.extend_from_slice(&buffer[..n]);
                    channel.partial_since.get_or_insert(now);
                    left = left.saturating_sub(n as u64);
                    moved = true;
                }
                _ => break,
            }
        }
        let poisoned = if channel.input.len() >= 2 {
            let length = u16::from_be_bytes([channel.input[0], channel.input[1]]) as usize;
            !(appnet::HEADER..=appnet::MAX_FRAME).contains(&length)
        } else {
            false
        } || channel.partial_since.is_some_and(|since| now.saturating_sub(since) >= FRAME_MS);
        if poisoned {
            if let State::Attached(Some(scope)) = channel.state {
                self.broker.end(scope, &mut AsEngine(nic));
            }
            info!("APPNET POISONED framing");
            channel.state = State::Poisoned;
            channel.input.clear();
            channel.partial_since = None;
            return true;
        }
        let complete = channel.input.len() > 2
            && channel.input.len() == 2 + u16::from_be_bytes([channel.input[0], channel.input[1]]) as usize;
        if !complete {
            return moved;
        }
        let frame: Vec<u8> = channel.input.drain(..).skip(2).collect();
        channel.partial_since = None;
        let State::Attached(scope) = channel.state else { return true };
        let first_open = frame[1] == appnet::OPEN && !channel.open_audited;
        if first_open { channel.open_audited = true; }
        let audit_serial = if first_open { channel.scope_serial } else { None };
        let Some(scope) = scope else {
            if let Some(serial) = audit_serial {
                first_open_audit(lease_id, index, serial, self.broker.observation(now), Refusal::Quota as u8);
            }
            let op = frame[1];
            frame_reply(&mut channel.output, &appnet::encode(appnet::Header { op, status: Refusal::Quota as u8, slot: 0, generation: 0 }, &[]));
            return true;
        };
        // A trust statement is not an admission: it grants nothing, mints
        // nothing and does not depend on the policy. It is answered here,
        // from the issuer's own view of /etc, for a command that holds a scope.
        if frame[1] == appnet::TRUST {
            // One statement per scope, and /etc is read only for a request
            // that is well formed: a command cannot make the server read
            // files in a loop.
            let asked = appnet::decode(&frame).is_some_and(|(_, payload)| payload == [appnet::TRUST_STATEMENT]);
            let refused = |refusal: Refusal| appnet::encode(appnet::Header { op: appnet::TRUST, status: refusal as u8, slot: 0, generation: 0 }, &[]);
            let reply = if !asked {
                refused(Refusal::Malformed)
            } else if std::mem::replace(&mut channel.trust_stated, true) {
                refused(Refusal::Quota)
            } else {
                appnet::trust_reply(&[appnet::TRUST_STATEMENT], (self.trust)())
            };
            if let Some((h, _)) = appnet::decode(&reply).filter(|(h, _)| h.status != 0) {
                info!("APPNET REFUSED op={} status={}", h.op, h.status);
            }
            frame_reply(&mut channel.output, &reply);
            channel.offer_output();
            return true;
        }
        // Save the pure observation at the exact decision time. Logging follows
        // the actual reply, so a record joins predecision occupancy and outcome.
        let observation = audit_serial.map(|_| self.broker.observation(now));
        match self.broker.request(scope, &frame, now, admit, &mut AsEngine(nic)) {
            Outcome::Reply(reply) => {
                if let (Some(serial), Some(observation)) = (audit_serial, observation)
                    && let Some((header, _)) = appnet::decode(&reply)
                {
                    first_open_audit(lease_id, index, serial, observation, header.status);
                }
                if let Some((h, _)) = appnet::decode(&reply).filter(|(h, _)| h.status != 0) {
                    info!("APPNET REFUSED op={} status={}", h.op, h.status);
                } else if frame[1] == appnet::OPEN {
                    info!("APPNET GRANT minted");
                }
                frame_reply(&mut channel.output, &reply);
                // #263: offer the reply in the pass that produced it. Leaving
                // it for the next pass cost every request one more main-loop
                // wait. Still one bounded transfer; what does not fit waits
                // for the next pass as before, ahead of any further request.
                channel.offer_output();
                return true;
            }
            Outcome::Resolve { scope, name, resolver } => {
                // One outstanding lookup per command (its channel waits for the
                // answer), so at most two per session; the queue is bounded.
                // A per-session limit of one refused the second command of an
                // ordinary `net a | net b` pipeline (test host, appnet225-m54fix-1).
                let busy = self.waiting.len() >= MAX_WAITING;
                if busy {
                    let refused = appnet::encode(appnet::Header { op: appnet::RESOLVE, status: Refusal::Quota as u8, slot: 0, generation: 0 }, &[]);
                    frame_reply(&mut channel.output, &refused);
                } else {
                    channel.resolving = true;
                    self.waiting.push_back((lease_id, index, scope, name, resolver));
                }
            }
        }
        true
    }

    fn deliver(&mut self, lease: u64, channel: usize, reply: Vec<u8>) {
        if let Some(c) = self.leases.iter_mut().find(|l| l.id == lease).and_then(|l| l.channels.get_mut(channel))
            && c.resolving
        {
            c.resolving = false;
            frame_reply(&mut c.output, &reply);
        }
    }

    fn finish_lookup<N: Nic<Stream = S, Datagram = D>>(&mut self, nic: &mut N, result: Result<(&[[u8; 4]], u64), Option<u8>>) {
        let Some(lookup) = self.lookup.take() else { return };
        if let Some(endpoint) = lookup.endpoint {
            nic.close(endpoint);
        }
        // Only failures come here: no answer is recorded, so `now` is unused.
        let reply = self.broker.resolved(lookup.scope, &lookup.name, result, 0, None);
        info!("APPNET RESOLVE status={}", reply.get(2).copied().unwrap_or(0));
        self.deliver(lookup.lease, lookup.channel, reply);
    }

    /// Whether a lookup's scope is still the live scope of its channel.
    fn lookup_live(&self, lease: u64, channel: usize, scope: ScopeKey) -> bool {
        self.leases
            .iter()
            .find(|l| l.id == lease)
            .and_then(|l| l.channels.get(channel))
            .is_some_and(|c| c.state == State::Attached(Some(scope)))
    }

    fn step_lookup<N: Nic<Stream = S, Datagram = D>>(&mut self, nic: &mut N, admit: bool, now: u64) {
        // A lookup never outlives its scope: no query for an ended command.
        let waiting = std::mem::take(&mut self.waiting);
        self.waiting = waiting.into_iter().filter(|w| self.lookup_live(w.0, w.1, w.2)).collect();
        if let Some(l) = &self.lookup
            && !self.lookup_live(l.lease, l.channel, l.scope)
        {
            let lookup = self.lookup.take().unwrap();
            if let Some(endpoint) = lookup.endpoint {
                nic.close(endpoint);
            }
        }
        if self.lookup.is_none() {
            let Some((lease, channel, scope, name, resolver)) = self.waiting.pop_front() else { return };
            // Fail closed: no entropy, no query (ids and ports must be unpredictable).
            let Some(id) = self.random_u16() else {
                info!("APPNET RESOLVE refused: no entropy");
                let reply = self.broker.resolved(scope, &name, Err(None), now, None);
                return self.deliver(lease, channel, reply);
            };
            let Ok(query) = dns::Lookup::new(&name, id) else {
                let reply = self.broker.resolved(scope, &name, Err(Some(appnet::dns_code(dns::Error::InvalidName))), now, None);
                return self.deliver(lease, channel, reply);
            };
            self.lookup = Some(Lookup { lease, channel, scope, name, resolver, endpoint: None, query, deadline: now + dns::LOOKUP_MS, retry: now, sent: 0 });
        }
        if !admit {
            return self.finish_lookup(nic, Err(None));
        }
        if now >= self.lookup.as_ref().unwrap().deadline {
            return self.finish_lookup(nic, Err(Some(appnet::dns_code(dns::Error::Timeout))));
        }
        if self.lookup.as_ref().unwrap().endpoint.is_none() {
            let resolver = self.lookup.as_ref().unwrap().resolver;
            let mut bound = None;
            for _ in 0..8 {
                // A fresh random source port per lookup, never the stream counter.
                let Some(port) = self.random_u16() else { break };
                match nic.bind(1024 + port % (65535 - 1024), resolver) {
                    Ok(endpoint) => {
                        bound = Some(endpoint);
                        break;
                    }
                    Err(datagram::Error::InUse) => continue,
                    Err(_) => break,
                }
            }
            match bound {
                Some(endpoint) => self.lookup.as_mut().unwrap().endpoint = Some(endpoint),
                None => return self.finish_lookup(nic, Err(None)),
            }
        }
        let endpoint = self.lookup.as_ref().unwrap().endpoint.unwrap();
        let resolver = self.lookup.as_ref().unwrap().resolver;
        let mut packet = [0u8; datagram::MAX_DATAGRAM];
        match nic.receive(endpoint, &mut packet) {
            // Only the configured resolver's address and port are offered.
            Ok((n, from)) if from == resolver => {
                let next = self.random_u16();
                let lookup = self.lookup.as_mut().unwrap();
                match lookup.query.answer(&packet[..n], next.unwrap_or(0)) {
                    Ok(None) => {}
                    Ok(Some(dns::Progress::Requery)) if next.is_some() => {
                        lookup.sent = 0;
                        lookup.retry = now;
                    }
                    Ok(Some(dns::Progress::Requery)) => return self.finish_lookup(nic, Err(None)),
                    Ok(Some(dns::Progress::Addresses(answer))) => {
                        let ttl_ms = u64::from(lookup.query.ttl()).saturating_mul(1000);
                        let addresses = answer.addresses[..answer.count].to_vec();
                        let local = nic.local();
                        let lookup = self.lookup.take().unwrap();
                        nic.close(endpoint);
                        let reply = self.broker.resolved(lookup.scope, &lookup.name, Ok((&addresses, ttl_ms)), now, local);
                        info!("APPNET RESOLVE status={}", reply.get(2).copied().unwrap_or(0));
                        return self.deliver(lookup.lease, lookup.channel, reply);
                    }
                    Err(error) => return self.finish_lookup(nic, Err(Some(appnet::dns_code(error)))),
                }
            }
            Ok(_) | Err(datagram::Error::Again) => {}
            Err(_) => return self.finish_lookup(nic, Err(None)),
        }
        let lookup = self.lookup.as_mut().unwrap();
        if lookup.sent < 2 && now >= lookup.retry {
            let query = lookup.query.query().to_vec();
            match nic.send(endpoint, resolver, &query) {
                Ok(()) => {
                    lookup.sent += 1;
                    lookup.retry = now + 750;
                }
                Err(datagram::Error::Again) => {}
                Err(_) => self.finish_lookup(nic, Err(None)),
            }
        }
    }
}

#[cfg(test)]
#[path = "appnet_session_tests.rs"]
mod tests;
