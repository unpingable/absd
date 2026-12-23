//! TCP (RFC 9293) for the engine: connection table, state machine,
//! bounded buffers, RFC 6298 retransmission timing and RFC 5681 congestion
//! control (with RFC 6582 NewReno recovery), RFC 5961 blind-attack checks
//! and RFC 6528 initial sequence numbers. Written from those RFCs; no
//! other implementation's source was adapted.
//!
//! Pure like the rest of the engine: every call takes the time, segments
//! arrive as parsed [`Segment`]s and leave as [`Out`] records the engine
//! frames. Addresses are plain bytes; nothing here knows IPv4 framing.
//!
//! Supported profile: active and passive open, simultaneous open and
//! close, half-close, TIME-WAIT; MSS option (sent on SYN, honoured from the
//! peer, 536 when absent), and one-bit window scaling when offered. SACK,
//! timestamps, ECN and urgent data are not negotiated or interpreted
//! (options are skipped, URG data is ordinary in-band data). No SYN cookies:
//! a full backlog drops SYNs.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;


use crate::wire::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
use crate::{Drop, Limits};

/// The MSS this host announces: a 1500-byte IP MTU less 40 header bytes.
pub const LOCAL_MSS: u16 = 1460;
/// RFC 9293 3.7.1: assumed when the peer sends no MSS option.
pub const DEFAULT_MSS: u16 = 536;
/// RFC 6298 2.1 initial RTO, and the bounds this engine applies (2.4 and
/// 2.5; the 200 ms floor is a declared deviation from the 1 s SHOULD).
pub const INITIAL_RTO_MS: u64 = 1000;
pub const MIN_RTO_MS: u64 = 200;
pub const MAX_RTO_MS: u64 = 60_000;
/// Delayed acknowledgement: at most this long, and at least every second
/// full segment (RFC 9293 3.8.6.3, RFC 5681 4.2).
pub const DELAYED_ACK_MS: u64 = 40;
/// Out-of-order ranges held per connection.
pub const REASSEMBLY_RANGES: usize = 4;
/// Replies (RST, challenge ACK) waiting for transmit room, all connections.
const PENDING_REPLIES: usize = 32;
/// RFC 5961 7: challenge ACKs, burst and one per refill period.
const CHALLENGE_BURST: u32 = 10;
const CHALLENGE_REFILL_MS: u64 = 100;
/// Persist (zero-window probe) interval bounds.
const PERSIST_MAX_MS: u64 = 60_000;

/// RFC 9293 3.3.2 connection states (LISTEN is a listener, not a table
/// entry; CLOSED is a released or failed connection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// Refusals and outcomes of local calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpError {
    /// Port zero, or an address the caller may not use.
    Invalid,
    InUse,
    Exhausted,
    /// The handle names a released or reused connection or listener.
    Stale,
    /// Not open for this operation (no data can be sent or received now).
    Closed,
    /// The peer's FIN has been reached; no more data will arrive.
    Finished,
    /// The peer reset the connection.
    Reset,
    /// The peer refused the connection (RST in answer to our SYN).
    Refused,
    /// Retransmission or the transport timeout gave up.
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHandle {
    slot: usize,
    generation: u64,
}

impl TcpHandle {
    pub fn slot(self) -> usize {
        self.slot
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListenHandle {
    slot: usize,
    generation: u64,
}

impl ListenHandle {
    pub fn slot(self) -> usize {
        self.slot
    }
}

/// ICMP feedback about one of our segments (RFC 1122 4.2.3.9, RFC 1191,
/// RFC 5461, RFC 5927).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advice {
    Unreachable {
        code: u8,
    },
    TimeExceeded,
    /// `mtu` 0: the router gave none; `quoted_length` is the quoted
    /// datagram's IP total length.
    FragmentationNeeded {
        mtu: u16,
        quoted_length: u16,
    },
}

/// The smallest MSS PMTU advice may bring a connection to: a 576-byte
/// path (RFC 1122 3.3.3) less 40 header bytes.
pub const MIN_PMTU_MSS: u16 = 536;

/// A peer address: IPv4 (`[u8; 4]`) or IPv6 (`[u8; 16]`). The state
/// machine is one; only the address type and the family's sizes differ.
pub trait Addr: Copy + Eq + core::fmt::Debug + AsRef<[u8]> {
    /// IP plus TCP header bytes (no options).
    const HEADERS: u16;
    /// Announced: a 1500-byte link MTU less `HEADERS`.
    const LOCAL_MSS: u16;
    /// Assumed without an MSS option (RFC 9293 3.7.1).
    const DEFAULT_MSS: u16;
    /// The floor for path MTU advice: the family's minimum path less
    /// `HEADERS` (576 for IPv4, RFC 1122 3.3.3; 1280 for IPv6, RFC 8200 5).
    const MIN_PMTU_MSS: u16;
}
impl Addr for [u8; 4] {
    const HEADERS: u16 = 40;
    const LOCAL_MSS: u16 = LOCAL_MSS;
    const DEFAULT_MSS: u16 = DEFAULT_MSS;
    const MIN_PMTU_MSS: u16 = MIN_PMTU_MSS;
}
impl Addr for [u8; 16] {
    const HEADERS: u16 = 60;
    const LOCAL_MSS: u16 = 1440;
    const DEFAULT_MSS: u16 = 1220;
    const MIN_PMTU_MSS: u16 = 1220;
}

/// One received segment, already checksum-verified and addressed to us.
#[derive(Clone, Copy, Debug)]
pub struct Segment<'a, A = [u8; 4]> {
    pub peer: A,
    pub peer_port: u16,
    pub local_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub payload: &'a [u8],
}

/// One segment to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Out<A = [u8; 4]> {
    pub peer: A,
    pub local_port: u16,
    pub peer_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub payload: Vec<u8>,
    /// A connection's own traffic may wait for address resolution; a reply
    /// to a stranger (RST, challenge ACK) goes only to a cached address.
    pub own: bool,
}

/// TCP counters since construction; every field saturates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpCounters {
    pub segments_in: u64,
    pub segments_out: u64,
    pub accepted: u64,
    pub connected: u64,
    pub retransmits: u64,
    pub fast_retransmits: u64,
    pub timeouts: u64,
    pub resets_in: u64,
    pub resets_out: u64,
    pub challenge_acks: u64,
    pub challenge_limited: u64,
    pub persist_probes: u64,
    /// PMTU advice that lowered a connection's MSS.
    pub mss_reductions: u64,
    /// ICMP errors recorded as soft (no state change).
    pub soft_errors: u64,
    pub time_wait_reclaimed: u64,
    pub replies_dropped: u64,
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// Sequence-space comparisons (RFC 9293 3.4, modulo 2^32).
fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn le(a: u32, b: u32) -> bool {
    !lt(b, a)
}

/// SipHash-2-4 (Aumasson and Bernstein), for RFC 6528 ISNs.
fn siphash(key: [u64; 2], data: &[u8]) -> u64 {
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]));
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    let mut last = [0u8; 8];
    last[..chunks.remainder().len()].copy_from_slice(chunks.remainder());
    last[7] = data.len() as u8;
    let m = u64::from_le_bytes(last);
    v[3] ^= m;
    round(&mut v);
    round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Received bytes: the in-order unread stream and bounded out-of-order
/// ranges, all inside the advertised window (so within `capacity`).
struct Receive {
    data: VecDeque<u8>,
    capacity: usize,
    /// Sorted by sequence relative to RCV.NXT, disjoint and non-adjacent.
    ranges: Vec<(u32, Vec<u8>)>,
}

impl Receive {
    fn new(capacity: usize) -> Self {
        Self {
            data: VecDeque::with_capacity(capacity),
            capacity,
            ranges: Vec::new(),
        }
    }

    fn free(&self) -> usize {
        self.capacity - self.data.len()
    }

    /// Stores `bytes` at `seq` (not before `rcv_nxt`, clipped to `limit`
    /// bytes past it). Returns how far RCV.NXT advanced, or None when the
    /// range bound refused it (nothing stored).
    fn insert(&mut self, rcv_nxt: u32, seq: u32, bytes: &[u8], limit: usize) -> Option<usize> {
        let offset = seq.wrapping_sub(rcv_nxt) as usize;
        let limit = limit.min(self.free());
        if offset >= limit || bytes.is_empty() {
            return Some(0);
        }
        let bytes = &bytes[..bytes.len().min(limit - offset)];
        if offset > 0 {
            self.hold(rcv_nxt, offset, bytes)?;
            return Some(0);
        }
        self.data.extend(bytes.iter().copied());
        let mut next = rcv_nxt.wrapping_add(bytes.len() as u32);
        let mut advanced = bytes.len();
        // Pull in every held range the new data reaches.
        while let Some((start, _)) = self.ranges.first() {
            if lt(next, *start) {
                break;
            }
            let (start, range) = self.ranges.remove(0);
            let skip = next.wrapping_sub(start) as usize;
            if skip < range.len() {
                let tail = &range[skip..];
                self.data.extend(tail.iter().copied());
                next = next.wrapping_add(tail.len() as u32);
                advanced += tail.len();
            }
        }
        Some(advanced)
    }

    fn hold(&mut self, rcv_nxt: u32, offset: usize, bytes: &[u8]) -> Option<()> {
        let start = offset;
        let end = offset + bytes.len();
        let relative = |seq: u32| seq.wrapping_sub(rcv_nxt) as usize;
        // Ranges overlapping or touching [start, end] merge; existing bytes win.
        let touching: Vec<usize> = (0..self.ranges.len())
            .filter(|&i| {
                let s = relative(self.ranges[i].0);
                let e = s + self.ranges[i].1.len();
                s <= end && start <= e
            })
            .collect();
        if touching.is_empty() && self.ranges.len() >= REASSEMBLY_RANGES {
            return None;
        }
        let mut lo = start;
        let mut hi = end;
        for &i in &touching {
            let s = relative(self.ranges[i].0);
            lo = lo.min(s);
            hi = hi.max(s + self.ranges[i].1.len());
        }
        let mut merged = vec![0u8; hi - lo];
        merged[start - lo..end - lo].copy_from_slice(bytes);
        for &i in &touching {
            let s = relative(self.ranges[i].0);
            let range = &self.ranges[i].1;
            merged[s - lo..s - lo + range.len()].copy_from_slice(range);
        }
        for &i in touching.iter().rev() {
            self.ranges.remove(i);
        }
        let at = self
            .ranges
            .iter()
            .position(|(s, _)| relative(*s) > lo)
            .unwrap_or(self.ranges.len());
        self.ranges
            .insert(at, (rcv_nxt.wrapping_add(lo as u32), merged));
        Some(())
    }

    /// Drops held bytes at or beyond `end` bytes past `rcv_nxt` (the
    /// peer's FIN: nothing follows it).
    fn clip(&mut self, rcv_nxt: u32, end: usize) {
        self.ranges.retain_mut(|(start, range)| {
            let s = start.wrapping_sub(rcv_nxt) as usize;
            if s >= end {
                return false;
            }
            range.truncate(end - s);
            true
        });
    }

    fn held(&self) -> usize {
        self.ranges.iter().map(|(_, r)| r.len()).sum()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    /// Not yet accepted: in a listener's backlog.
    Backlog(usize, u64),
    /// Held by the application through a handle.
    App,
    /// Closed by the application; the engine finishes or resets it.
    Orphan,
}

struct Tcb<A> {
    generation: u64,
    owner: Owner,
    state: State,
    local_port: u16,
    peer: A,
    peer_port: u16,
    error: Option<TcpError>,
    // Send sequence space (RFC 9293 3.3.1).
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    /// Highest sequence sent (retransmissions do not advance it).
    snd_max: u32,
    snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    max_snd_wnd: u32,
    syn_acked: bool,
    syn_out: bool,
    syn_wait_hop: Option<A>,
    /// Bytes from SND.UNA (or ISS+1 before the SYN is acknowledged).
    tx: VecDeque<u8>,
    tx_capacity: usize,
    fin_queued: bool,
    fin_out: bool,
    fin_acked: bool,
    local_mss: u16,
    mss: u16,
    local_win_shift: u8,
    peer_win_scale: Option<u8>,
    nagle: bool,
    // Receive sequence space.
    irs: u32,
    rcv_nxt: u32,
    /// Right edge of the window last advertised; it never moves left.
    rcv_adv: u32,
    rx: Receive,
    /// The peer's FIN, when it arrived beyond RCV.NXT.
    fin_at: Option<u32>,
    fin_received: bool,
    // Timers and estimators.
    rto: u64,
    srtt_x8: u64,
    rttvar_x4: u64,
    rtt_sample: Option<(u32, u64)>,
    retransmit_at: Option<u64>,
    /// When the oldest unacknowledged sequence was first retransmitted.
    stalled_since: Option<u64>,
    user_timeout_ms: Option<u64>,
    persist_at: Option<u64>,
    persist_backoff: u64,
    probing: bool,
    ack_now: bool,
    ack_due: Option<u64>,
    unacked_segments: u8,
    last_rx_ms: u64,
    idle_ms: Option<u64>,
    deadline: Option<u64>,
    // Congestion control (RFC 5681, RFC 6582).
    cwnd: u32,
    ssthresh: u32,
    dupacks: u32,
    recover: Option<u32>,
    /// Fast retransmit: resend the first unacknowledged segment once.
    rexmit_now: bool,
}

impl<A: Addr> Tcb<A> {
    fn flight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    /// Sequence of the first data byte.
    fn data_seq(&self) -> u32 {
        if self.syn_acked {
            self.snd_una
        } else {
            self.iss.wrapping_add(1)
        }
    }

    fn fin_seq(&self) -> u32 {
        self.data_seq().wrapping_add(self.tx.len() as u32)
    }

    fn rcv_wnd(&self) -> u32 {
        self.rcv_adv.wrapping_sub(self.rcv_nxt)
    }

    /// Receiver silly-window avoidance (RFC 9293 3.8.6.2.2): the right edge
    /// moves only by at least min(buffer/2, MSS). Returns whether it moved.
    fn update_window(&mut self) -> bool {
        let candidate = self.rcv_nxt.wrapping_add(self.rx.free().min(65_535) as u32);
        let threshold = (self.rx.capacity / 2).min(usize::from(self.mss)) as u32;
        if lt(self.rcv_adv, candidate) && candidate.wrapping_sub(self.rcv_adv) >= threshold {
            self.rcv_adv = candidate;
            return true;
        }
        false
    }

    fn offers_window_scale(&self) -> bool {
        self.rx.capacity >= 2 * usize::from(self.local_mss)
    }

    fn window_field(&self) -> u16 {
        let shift = if self.peer_win_scale.is_some() { self.local_win_shift } else { 0 };
        (self.rcv_wnd().min(65_535) >> shift) as u16
    }

    fn may_send(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait) && !self.fin_queued
    }

    fn sample_rtt(&mut self, rtt: u64) {
        if self.srtt_x8 == 0 {
            self.srtt_x8 = rtt * 8;
            self.rttvar_x4 = rtt * 2;
        } else {
            let srtt = self.srtt_x8 / 8;
            let delta = srtt.abs_diff(rtt);
            self.rttvar_x4 = self.rttvar_x4 - self.rttvar_x4 / 4 + delta;
            self.srtt_x8 = self.srtt_x8 - self.srtt_x8 / 8 + rtt;
        }
        let rto = self.srtt_x8 / 8 + self.rttvar_x4.max(1);
        self.rto = rto.clamp(MIN_RTO_MS, MAX_RTO_MS);
    }

    fn fail(&mut self, error: TcpError) {
        self.error.get_or_insert(error);
        self.state = State::Closed;
        self.tx.clear();
        self.retransmit_at = None;
        self.persist_at = None;
        self.ack_due = None;
        self.ack_now = false;
    }

    fn reply_rst(&self) -> Out<A> {
        Out {
            peer: self.peer,
            local_port: self.local_port,
            peer_port: self.peer_port,
            seq: self.snd_max,
            ack: self.rcv_nxt,
            flags: TCP_RST | TCP_ACK,
            window: 0,
            mss: None,
            window_scale: None,
            payload: Vec::new(),
            own: true,
        }
    }

    /// A pure ACK carries the next new sequence number, SND.MAX: after a
    /// timeout rewinds SND.NXT, SND.NXT lies below what the peer has
    /// received, and the peer would drop the ACK as unacceptable.
    fn ack(&self) -> Out<A> {
        Out {
            peer: self.peer,
            local_port: self.local_port,
            peer_port: self.peer_port,
            seq: self.snd_max,
            ack: self.rcv_nxt,
            flags: TCP_ACK,
            window: self.window_field(),
            mss: None,
            window_scale: None,
            payload: Vec::new(),
            own: true,
        }
    }

    fn synchronized(&self) -> bool {
        !matches!(
            self.state,
            State::SynSent | State::SynReceived | State::Closed
        )
    }

    fn earliest(&self) -> Option<u64> {
        [
            self.retransmit_at,
            self.persist_at,
            self.ack_due,
            self.deadline,
            self.idle_ms
                .map(|idle| self.last_rx_ms.saturating_add(idle)),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

struct Listener {
    generation: u64,
    port: u16,
    backlog: usize,
}

/// A port reserved for one exact peer (an inbound stream grant): every
/// segment to it from another source is dropped silently.
#[derive(Clone, Copy)]
struct Reservation<A> {
    port: u16,
    peer: A,
    peer_port: u16,
    generation: u64,
}

/// The one owner of a reservation: only it releases the reservation, at
/// most once in effect. A stale owner whose port was released and reserved
/// again by someone else names a different generation and releases nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservationHandle {
    port: u16,
    generation: u64,
}

/// Every TCP connection and listener of one engine.
pub struct Table<A = [u8; 4]> {
    local_mss: u16,
    limits: Limits,
    key: [u64; 2],
    connections: Vec<Option<Tcb<A>>>,
    listeners: Vec<Option<Listener>>,
    reservations: Vec<Reservation<A>>,
    next_generation: u64,
    pending: VecDeque<Out<A>>,
    challenge_tokens: u32,
    challenge_refilled: u64,
    counters: TcpCounters,
}

impl<A: Addr> Table<A> {
    /// `key` is the table's 128-bit RFC 6528 secret (`Secret`).
    pub fn new(limits: Limits, key: [u64; 2], now_ms: u64) -> Self {
        Self::with_local_mss(limits, key, now_ms, A::LOCAL_MSS)
    }

    pub(crate) fn with_mtu(limits: Limits, key: [u64; 2], now_ms: u64, mtu: usize) -> Option<Self> {
        let mss = u16::try_from(mtu).ok()?.checked_sub(A::HEADERS)?;
        if !(A::MIN_PMTU_MSS..=A::LOCAL_MSS).contains(&mss) {
            return None;
        }
        Some(Self::with_local_mss(limits, key, now_ms, mss))
    }

    pub fn local_mss(&self) -> u16 {
        self.local_mss
    }

    fn with_local_mss(limits: Limits, key: [u64; 2], now_ms: u64, local_mss: u16) -> Self {
        let mut connections = Vec::with_capacity(limits.tcp_connections);
        connections.resize_with(limits.tcp_connections, || None);
        let mut listeners = Vec::with_capacity(limits.tcp_listeners);
        listeners.resize_with(limits.tcp_listeners, || None);
        Self {
            limits,
            key,
            local_mss,
            connections,
            listeners,
            reservations: Vec::new(),
            next_generation: 1,
            pending: VecDeque::new(),
            challenge_tokens: CHALLENGE_BURST,
            challenge_refilled: now_ms,
            counters: TcpCounters::default(),
        }
    }

    pub fn counters(&self) -> TcpCounters {
        self.counters
    }

    fn generation(&mut self) -> Result<u64, TcpError> {
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or(TcpError::Exhausted)?;
        Ok(generation)
    }

    /// RFC 6528: ISN = M + F(4-tuple, secret), M a 4 µs clock.
    fn isn(&self, local_port: u16, peer: A, peer_port: u16, now_ms: u64) -> u32 {
        let mut tuple = [0u8; 20];
        let address = peer.as_ref();
        tuple[..address.len()].copy_from_slice(address);
        tuple[16..18].copy_from_slice(&local_port.to_be_bytes());
        tuple[18..20].copy_from_slice(&peer_port.to_be_bytes());
        (siphash(self.key, &tuple) as u32).wrapping_add((now_ms.wrapping_mul(250)) as u32)
    }

    fn find(&self, local_port: u16, peer: A, peer_port: u16) -> Option<usize> {
        self.connections.iter().position(|slot| {
            slot.as_ref().is_some_and(|tcb| {
                tcb.state != State::Closed
                    && (tcb.local_port, tcb.peer, tcb.peer_port) == (local_port, peer, peer_port)
            })
        })
    }

    /// A free slot, reclaiming the oldest TIME-WAIT connection (and any
    /// released one) when none is free.
    fn vacancy(&mut self) -> Option<usize> {
        if let Some(slot) = self.connections.iter().position(Option::is_none) {
            return Some(slot);
        }
        let reclaim = self
            .connections
            .iter()
            .enumerate()
            .filter_map(|(i, slot)| {
                let tcb = slot.as_ref()?;
                (tcb.state == State::TimeWait && tcb.owner == Owner::Orphan)
                    .then_some((tcb.deadline.unwrap_or(0), i))
            })
            .min()?
            .1;
        self.connections[reclaim] = None;
        bump(&mut self.counters.time_wait_reclaimed);
        Some(reclaim)
    }

    #[allow(clippy::too_many_arguments)]
    fn tcb(
        &self,
        generation: u64,
        owner: Owner,
        state: State,
        local_port: u16,
        peer: A,
        peer_port: u16,
        now_ms: u64,
    ) -> Tcb<A> {
        let iss = self.isn(local_port, peer, peer_port, now_ms);
        let mss = self.local_mss;
        Tcb {
            generation,
            owner,
            state,
            local_port,
            peer,
            peer_port,
            error: None,
            iss,
            snd_una: iss,
            snd_nxt: iss,
            snd_max: iss,
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            max_snd_wnd: 0,
            syn_acked: false,
            syn_out: false,
            syn_wait_hop: None,
            tx: VecDeque::with_capacity(self.limits.tcp_tx_buffer),
            tx_capacity: self.limits.tcp_tx_buffer,
            fin_queued: false,
            fin_out: false,
            fin_acked: false,
            local_mss: mss,
            mss,
            local_win_shift: u8::from(self.limits.tcp_rx_buffer >= 2 * usize::from(self.local_mss)),
            peer_win_scale: None,
            nagle: true,
            irs: 0,
            rcv_nxt: 0,
            rcv_adv: 0,
            rx: Receive::new(self.limits.tcp_rx_buffer),
            fin_at: None,
            fin_received: false,
            rto: INITIAL_RTO_MS,
            srtt_x8: 0,
            rttvar_x4: 0,
            rtt_sample: None,
            retransmit_at: None,
            stalled_since: None,
            user_timeout_ms: Some(self.limits.tcp_user_timeout_ms),
            persist_at: None,
            persist_backoff: 0,
            probing: false,
            ack_now: false,
            ack_due: None,
            unacked_segments: 0,
            last_rx_ms: now_ms,
            idle_ms: Some(self.limits.tcp_idle_ms),
            deadline: None,
            cwnd: 0,
            ssthresh: u32::MAX,
            dupacks: 0,
            recover: None,
            rexmit_now: false,
        }
    }

    // ---- Application calls ----------------------------------------------

    pub fn listen(&mut self, port: u16, backlog: usize) -> Result<ListenHandle, TcpError> {
        if port == 0 || !(1..=8).contains(&backlog) {
            return Err(TcpError::Invalid);
        }
        if self.listeners.iter().flatten().any(|l| l.port == port) {
            return Err(TcpError::InUse);
        }
        let slot = self
            .listeners
            .iter()
            .position(Option::is_none)
            .ok_or(TcpError::Exhausted)?;
        let generation = self.generation()?;
        self.listeners[slot] = Some(Listener {
            generation,
            port,
            backlog,
        });
        Ok(ListenHandle { slot, generation })
    }

    fn listener(&self, handle: ListenHandle) -> Result<&Listener, TcpError> {
        self.listeners
            .get(handle.slot)
            .and_then(Option::as_ref)
            .filter(|l| l.generation == handle.generation)
            .ok_or(TcpError::Stale)
    }

    /// Reserves `port` for one exact peer: segments to it from any other
    /// source are dropped silently, before connection lookup or listener.
    /// At most one reservation per port; bounded by the listener table.
    pub fn reserve(
        &mut self,
        port: u16,
        peer: A,
        peer_port: u16,
    ) -> Result<ReservationHandle, TcpError> {
        if port == 0 || peer_port == 0 {
            return Err(TcpError::Invalid);
        }
        if self.reservations.iter().any(|r| r.port == port) {
            return Err(TcpError::InUse);
        }
        if self.reservations.len() >= self.limits.tcp_connections {
            return Err(TcpError::Exhausted);
        }
        let generation = self.next_generation;
        self.next_generation = generation.checked_add(1).ok_or(TcpError::Exhausted)?;
        self.reservations.push(Reservation {
            port,
            peer,
            peer_port,
            generation,
        });
        Ok(ReservationHandle { port, generation })
    }

    /// Releases exactly the reservation `handle` names, if it still exists:
    /// idempotent, and never another owner's reservation of the same port.
    pub fn unreserve(&mut self, handle: ReservationHandle) {
        self.reservations
            .retain(|r| (r.port, r.generation) != (handle.port, handle.generation));
    }

    pub(crate) fn reserved_peer(&self, port: u16) -> Option<(A, u16)> {
        self.reservations.iter().find(|r| r.port == port).map(|r| (r.peer, r.peer_port))
    }

    /// Whether `port` is reserved (for tests and counters).
    pub fn reserved(&self, port: u16) -> bool {
        self.reserved_peer(port).is_some()
    }

    /// Releases a connection silently: queues are discarded and no reset
    /// is sent (the reference's software discard of an inbound grant).
    pub fn discard(&mut self, handle: TcpHandle) -> Result<(), TcpError> {
        self.get(handle)?;
        self.connections[handle.slot] = None;
        Ok(())
    }

    /// Stops listening; connections not yet accepted are reset.
    pub fn unlisten(&mut self, handle: ListenHandle) -> Result<(), TcpError> {
        self.listener(handle)?;
        self.listeners[handle.slot] = None;
        let owner = Owner::Backlog(handle.slot, handle.generation);
        for slot in 0..self.connections.len() {
            if self.connections[slot]
                .as_ref()
                .is_some_and(|t| t.owner == owner)
            {
                self.reset_and_release(slot);
            }
        }
        Ok(())
    }

    fn reset_and_release(&mut self, slot: usize) {
        if let Some(tcb) = self.connections[slot].take()
            && !matches!(tcb.state, State::Closed | State::SynSent | State::TimeWait)
        {
            let rst = tcb.reply_rst();
            self.reply(rst);
            bump(&mut self.counters.resets_out);
        }
    }

    /// The next established connection of the listener's backlog.
    pub fn accept(&mut self, handle: ListenHandle) -> Result<Option<TcpHandle>, TcpError> {
        self.listener(handle)?;
        let owner = Owner::Backlog(handle.slot, handle.generation);
        let found = self.connections.iter().position(|slot| {
            slot.as_ref().is_some_and(|t| {
                t.owner == owner && !matches!(t.state, State::SynReceived | State::Closed)
            })
        });
        Ok(found.map(|slot| {
            let tcb = self.connections[slot]
                .as_mut()
                .unwrap_or_else(|| unreachable!());
            tcb.owner = Owner::App;
            bump(&mut self.counters.accepted);
            TcpHandle {
                slot,
                generation: tcb.generation,
            }
        }))
    }

    /// Starts an active open; the SYN leaves at the next output.
    pub fn connect(
        &mut self,
        local_port: u16,
        peer: A,
        peer_port: u16,
        now_ms: u64,
    ) -> Result<TcpHandle, TcpError> {
        if local_port == 0 || peer_port == 0 {
            return Err(TcpError::Invalid);
        }
        if self
            .listeners
            .iter()
            .flatten()
            .any(|l| l.port == local_port)
            || self.find(local_port, peer, peer_port).is_some()
        {
            return Err(TcpError::InUse);
        }
        let slot = self.vacancy().ok_or(TcpError::Exhausted)?;
        let generation = self.generation()?;
        let mut tcb = self.tcb(
            generation,
            Owner::App,
            State::SynSent,
            local_port,
            peer,
            peer_port,
            now_ms,
        );
        tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_syn_timeout_ms));
        self.connections[slot] = Some(tcb);
        bump(&mut self.counters.connected);
        Ok(TcpHandle { slot, generation })
    }

    fn get(&mut self, handle: TcpHandle) -> Result<&mut Tcb<A>, TcpError> {
        self.connections
            .get_mut(handle.slot)
            .and_then(Option::as_mut)
            .filter(|t| t.generation == handle.generation && t.owner == Owner::App)
            .ok_or(TcpError::Stale)
    }

    fn peek(&self, handle: TcpHandle) -> Result<&Tcb<A>, TcpError> {
        self.connections
            .get(handle.slot)
            .and_then(Option::as_ref)
            .filter(|t| t.generation == handle.generation && t.owner == Owner::App)
            .ok_or(TcpError::Stale)
    }

    #[cfg(test)]
    pub(crate) fn debug_for_test(&self, handle: TcpHandle) -> alloc::string::String {
        let Ok(t) = self.peek(handle) else {
            return "stale".into();
        };
        alloc::format!(
            "{:?} una={} nxt={} max={} wnd={} maxwnd={} cwnd={} syn_acked={} fin_q={} fin_out={} fin_acked={} \
             tx={} probing={} persist={:?} rto_at={:?} rto={} | rcv_nxt={} adv={} rx={} ranges={:?} fin_at={:?} fin_rx={}",
            t.state,
            t.snd_una,
            t.snd_nxt,
            t.snd_max,
            t.snd_wnd,
            t.max_snd_wnd,
            t.cwnd,
            t.syn_acked,
            t.fin_queued,
            t.fin_out,
            t.fin_acked,
            t.tx.len(),
            t.probing,
            t.persist_at,
            t.retransmit_at,
            t.rto,
            t.rcv_nxt,
            t.rcv_adv,
            t.rx.data.len(),
            t.rx.ranges
                .iter()
                .map(|(s, r)| (*s, r.len()))
                .collect::<Vec<_>>(),
            t.fin_at,
            t.fin_received
        )
    }

    #[cfg(all(test, absd_reference_tests))]
    pub(crate) fn set_dupacks_for_test(&mut self, handle: TcpHandle, n: u32) {
        if let Ok(tcb) = self.get(handle) {
            tcb.dupacks = n;
        }
    }

    #[cfg(all(test, absd_reference_tests))]
    pub(crate) fn dupacks_for_test(&self, handle: TcpHandle) -> u32 {
        self.peek(handle).map_or(0, |t| t.dupacks)
    }

    pub fn state(&self, handle: TcpHandle) -> Result<State, TcpError> {
        Ok(self.peek(handle)?.state)
    }

    /// Why the connection closed, if it failed (reset, refused, timeout).
    pub fn error(&self, handle: TcpHandle) -> Result<Option<TcpError>, TcpError> {
        Ok(self.peek(handle)?.error)
    }

    pub fn remote(&self, handle: TcpHandle) -> Result<(A, u16), TcpError> {
        let tcb = self.peek(handle)?;
        Ok((tcb.peer, tcb.peer_port))
    }

    pub fn local_port(&self, handle: TcpHandle) -> Result<u16, TcpError> {
        Ok(self.peek(handle)?.local_port)
    }

    pub fn set_nagle(&mut self, handle: TcpHandle, enabled: bool) -> Result<(), TcpError> {
        self.get(handle)?.nagle = enabled;
        Ok(())
    }

    /// `None` disables the transport timeout (the caller owns deadlines).
    pub fn set_idle_timeout(&mut self, handle: TcpHandle, ms: Option<u64>) -> Result<(), TcpError> {
        self.get(handle)?.idle_ms = ms;
        Ok(())
    }

    pub fn set_user_timeout(&mut self, handle: TcpHandle, ms: Option<u64>) -> Result<(), TcpError> {
        self.get(handle)?.user_timeout_ms = ms;
        Ok(())
    }

    /// Queues as much of `bytes` as the send buffer holds: `Ok(0)` under
    /// backpressure. Success means queued locally, never peer receipt.
    pub fn send(&mut self, handle: TcpHandle, bytes: &[u8]) -> Result<usize, TcpError> {
        let tcb = self.get(handle)?;
        if !tcb.may_send() {
            if tcb.state == State::SynSent || tcb.state == State::SynReceived {
                return Ok(0);
            }
            return Err(tcb.error.unwrap_or(TcpError::Closed));
        }
        let room = tcb.tx_capacity - tcb.tx.len();
        let n = room.min(bytes.len());
        tcb.tx.extend(bytes[..n].iter().copied());
        Ok(n)
    }

    pub fn send_room(&self, handle: TcpHandle) -> Result<usize, TcpError> {
        let tcb = self.peek(handle)?;
        Ok(tcb.tx_capacity - tcb.tx.len())
    }

    /// Bytes queued and not yet acknowledged.
    pub fn send_queue(&self, handle: TcpHandle) -> Result<usize, TcpError> {
        Ok(self.peek(handle)?.tx.len())
    }

    pub fn may_recv(&self, handle: TcpHandle) -> Result<bool, TcpError> {
        let tcb = self.peek(handle)?;
        Ok(!tcb.fin_received
            && matches!(
                tcb.state,
                State::Established | State::FinWait1 | State::FinWait2
            ))
    }

    /// Bytes waiting to be read.
    pub fn recv_queue(&self, handle: TcpHandle) -> Result<usize, TcpError> {
        Ok(self.peek(handle)?.rx.data.len())
    }

    /// Copies received bytes out: `Ok(0)` when none are waiting yet,
    /// `Err(Finished)` once the peer's FIN is reached, the failure (or
    /// `Closed`) when the connection can deliver nothing more.
    pub fn recv(&mut self, handle: TcpHandle, buffer: &mut [u8]) -> Result<usize, TcpError> {
        let tcb = self.get(handle)?;
        if tcb.rx.data.is_empty() {
            // A failure after the peer's FIN (reset, timeout) is reported
            // as itself, not as a clean end of stream.
            if let Some(error) = tcb.error {
                return Err(error);
            }
            if tcb.fin_received {
                return Err(TcpError::Finished);
            }
            return match tcb.state {
                State::SynSent
                | State::SynReceived
                | State::Established
                | State::FinWait1
                | State::FinWait2 => Ok(0),
                _ => Err(tcb.error.unwrap_or(TcpError::Closed)),
            };
        }
        let n = buffer.len().min(tcb.rx.data.len());
        for (slot, byte) in buffer.iter_mut().zip(tcb.rx.data.drain(..n)) {
            *slot = byte;
        }
        // A window update goes at once only when the peer may be limited
        // by what it was last offered (under half the buffer); otherwise the
        // next ACK carries it.
        let offered = tcb.rcv_wnd() as usize;
        if tcb.update_window() && offered < tcb.rx.capacity / 2 {
            tcb.ack_now = true;
        }
        Ok(n)
    }

    /// Sends FIN after the queued data; reading continues (half-close).
    pub fn shutdown_write(&mut self, handle: TcpHandle) -> Result<(), TcpError> {
        let tcb = self.get(handle)?;
        Self::queue_fin(tcb)
    }

    fn queue_fin(tcb: &mut Tcb<A>) -> Result<(), TcpError> {
        match tcb.state {
            State::SynReceived | State::Established => {
                tcb.fin_queued = true;
                if tcb.state == State::Established {
                    tcb.state = State::FinWait1;
                }
                Ok(())
            }
            State::CloseWait => {
                tcb.fin_queued = true;
                tcb.state = State::LastAck;
                Ok(())
            }
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::LastAck
            | State::TimeWait => Ok(()),
            State::SynSent | State::Listen | State::Closed => Err(TcpError::Closed),
        }
    }

    /// Graceful close: FIN after queued data; the handle is spent and the
    /// engine finishes the close, resetting it after `linger_ms`.
    pub fn close(
        &mut self,
        handle: TcpHandle,
        linger_ms: u64,
        now_ms: u64,
    ) -> Result<(), TcpError> {
        if matches!(self.get(handle)?.state, State::SynSent | State::Closed) {
            self.connections[handle.slot] = None;
            return Ok(());
        }
        let tcb = self.get(handle)?;
        let _ = Self::queue_fin(tcb);
        // Unread data at close means the application lost bytes: RFC 9293
        // 3.6 lets the host reset; this engine finishes gracefully instead
        // but discards what was never read.
        tcb.rx.data.clear();
        tcb.owner = Owner::Orphan;
        if tcb.state != State::TimeWait {
            tcb.deadline = Some(now_ms.saturating_add(linger_ms));
        }
        Ok(())
    }

    /// Sends RST (when synchronized) and releases the connection now.
    pub fn abort(&mut self, handle: TcpHandle) -> Result<(), TcpError> {
        self.get(handle)?;
        self.reset_and_release(handle.slot);
        Ok(())
    }

    pub(crate) fn retire_connections(&mut self) {
        self.pending.clear();
        for tcb in self.connections.iter_mut().flatten() {
            tcb.fail(TcpError::Reset);
        }
    }

    /// Connections the application closed whose close has not finished
    /// (TIME-WAIT excluded, as in the reference stack).
    pub fn closing_count(&self) -> usize {
        self.connections
            .iter()
            .flatten()
            .filter(|t| t.owner == Owner::Orphan && t.state != State::TimeWait)
            .count()
    }

    pub(crate) fn transport(
        &self,
        local_port: u16,
        peer: A,
        port: u16,
    ) -> Option<absd_net::serve::TcpTransport> {
        use absd_net::serve::TcpTransport;
        self.connections.iter().flatten().find_map(|entry| {
            if entry.local_port != local_port || entry.peer != peer || entry.peer_port != port {
                return None;
            }
            match entry.state {
                State::Listen | State::SynSent | State::Closed => None,
                State::TimeWait => Some(TcpTransport::TimeWait),
                _ => Some(TcpTransport::Live),
            }
        })
    }

    /// Live connections, excluding TIME-WAIT and closed entries retained
    /// for their handles.
    pub fn live_count(&self) -> usize {
        self.connections
            .iter()
            .flatten()
            .filter(|t| !matches!(t.state, State::TimeWait | State::Closed))
            .count()
    }

    /// Every table entry except released ones (TIME-WAIT included).
    pub fn connection_count(&self) -> usize {
        self.connections.iter().flatten().count()
    }

    /// Whether a listener or a live connection (TIME-WAIT excepted) holds
    /// `port` locally.
    pub fn port_in_use(&self, port: u16) -> bool {
        self.listeners.iter().flatten().any(|l| l.port == port)
            || self
                .connections
                .iter()
                .flatten()
                .any(|t| t.local_port == port && t.state != State::TimeWait)
    }

    pub fn listener_count(&self) -> usize {
        self.listeners.iter().flatten().count()
    }

    pub fn has_listener(&self, port: u16) -> bool {
        self.listeners
            .iter()
            .flatten()
            .any(|listener| listener.port == port)
    }

    /// Bytes held across every connection's buffers (for bound checks).
    pub fn buffered(&self) -> usize {
        self.connections
            .iter()
            .flatten()
            .map(|t| t.tx.len() + t.rx.data.len() + t.rx.held())
            .sum()
    }

    // ---- Segment arrival (RFC 9293 3.10.7) --------------------------------

    fn reply(&mut self, out: Out<A>) {
        if self.pending.len() >= PENDING_REPLIES {
            bump(&mut self.counters.replies_dropped);
            return;
        }
        self.pending.push_back(out);
    }

    fn challenge(&mut self, slot: usize, now_ms: u64) {
        let period = CHALLENGE_REFILL_MS;
        let earned = now_ms.saturating_sub(self.challenge_refilled) / period;
        if earned > 0 {
            self.challenge_tokens =
                (self.challenge_tokens as u64 + earned).min(CHALLENGE_BURST as u64) as u32;
            self.challenge_refilled = self.challenge_refilled.saturating_add(earned * period);
        }
        if self.challenge_tokens == 0 {
            bump(&mut self.counters.challenge_limited);
            return;
        }
        self.challenge_tokens -= 1;
        if let Some(tcb) = self.connections[slot].as_ref() {
            let ack = tcb.ack();
            self.reply(ack);
            bump(&mut self.counters.challenge_acks);
        }
    }

    /// RFC 9293 3.10.7.1: the reset for a segment no connection owns.
    fn refuse(&mut self, segment: &Segment<'_, A>) {
        if segment.flags & TCP_RST != 0 {
            return;
        }
        let (seq, ack, flags) = if segment.flags & TCP_ACK != 0 {
            (segment.ack, 0, TCP_RST)
        } else {
            let length = segment.payload.len() as u32
                + u32::from(segment.flags & TCP_SYN != 0)
                + u32::from(segment.flags & TCP_FIN != 0);
            (0, segment.seq.wrapping_add(length), TCP_RST | TCP_ACK)
        };
        self.reply(Out {
            peer: segment.peer,
            local_port: segment.local_port,
            peer_port: segment.peer_port,
            seq,
            ack,
            flags,
            window: 0,
            mss: None,
            window_scale: None,
            payload: Vec::new(),
            own: false,
        });
        bump(&mut self.counters.resets_out);
    }

    /// Handles one segment. `Ok(true)` when it delivered new data.
    pub fn input(&mut self, segment: &Segment<'_, A>, now_ms: u64) -> Result<bool, Drop> {
        bump(&mut self.counters.segments_in);
        if segment.local_port == 0 || segment.peer_port == 0 {
            return Err(Drop::TcpMalformed);
        }
        if self.reservations.iter().any(|r| {
            r.port == segment.local_port
                && (r.peer, r.peer_port) != (segment.peer, segment.peer_port)
        }) {
            return Err(Drop::TcpPeerFilter);
        }
        if let Some(slot) = self.find(segment.local_port, segment.peer, segment.peer_port) {
            return self.arrive(slot, segment, now_ms);
        }
        let listener = self.listeners.iter().enumerate().find_map(|(i, l)| {
            l.as_ref()
                .filter(|l| l.port == segment.local_port)
                .map(|l| (i, l.generation, l.backlog))
        });
        let Some((index, generation, backlog)) = listener else {
            self.refuse(segment);
            return Err(Drop::TcpNoConnection);
        };
        // LISTEN (RFC 9293 3.10.7.2).
        if segment.flags & TCP_RST != 0 {
            return Err(Drop::TcpState);
        }
        if segment.flags & TCP_ACK != 0 {
            self.refuse(segment);
            return Err(Drop::TcpState);
        }
        if segment.flags & TCP_SYN == 0 {
            return Err(Drop::TcpState);
        }
        let owner = Owner::Backlog(index, generation);
        let queued = self
            .connections
            .iter()
            .flatten()
            .filter(|t| t.owner == owner)
            .count();
        if queued >= backlog {
            return Err(Drop::TcpBacklogFull);
        }
        let Some(slot) = self.vacancy() else {
            return Err(Drop::TcpBacklogFull);
        };
        let Ok(generation) = self.generation() else {
            return Err(Drop::TcpBacklogFull);
        };
        let mut tcb = self.tcb(
            generation,
            owner,
            State::SynReceived,
            segment.local_port,
            segment.peer,
            segment.peer_port,
            now_ms,
        );
        Self::learn_syn(&mut tcb, segment);
        // The handshake is bounded like an active open.
        tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_syn_timeout_ms));
        // SYN data is not queued (the peer retransmits it once we ACK).
        self.connections[slot] = Some(tcb);
        Ok(false)
    }

    fn learn_syn(tcb: &mut Tcb<A>, segment: &Segment<'_, A>) {
        tcb.irs = segment.seq;
        tcb.rcv_nxt = segment.seq.wrapping_add(1);
        tcb.rcv_adv = tcb.rcv_nxt.wrapping_add(tcb.rx.capacity.min(65_535) as u32);
        let peer_mss = segment.mss.unwrap_or(A::DEFAULT_MSS).max(64);
        tcb.mss = peer_mss.min(tcb.local_mss);
        tcb.peer_win_scale = if tcb.state == State::SynSent && !tcb.offers_window_scale() {
            None
        } else {
            segment.window_scale.map(|scale| scale.min(14))
        };
        tcb.snd_wnd = u32::from(segment.window);
        tcb.max_snd_wnd = tcb.snd_wnd;
        tcb.snd_wl1 = segment.seq;
        let mss = u32::from(tcb.mss);
        // RFC 5681 3.1 initial window.
        tcb.cwnd = (4 * mss).min((2 * mss).max(4380));
    }

    fn arrive(&mut self, slot: usize, segment: &Segment<'_, A>, now_ms: u64) -> Result<bool, Drop> {
        let Some(tcb) = self.connections[slot].as_mut() else {
            return Err(Drop::TcpNoConnection);
        };
        let rst = segment.flags & TCP_RST != 0;
        let syn = segment.flags & TCP_SYN != 0;
        let has_ack = segment.flags & TCP_ACK != 0;
        let fin = segment.flags & TCP_FIN != 0;

        if tcb.state == State::SynSent {
            // RFC 9293 3.10.7.3.
            // SND.MAX, not SND.NXT: a retransmission timeout may have
            // rewound SND.NXT before the SYN went out again.
            let acceptable = has_ack && lt(tcb.iss, segment.ack) && le(segment.ack, tcb.snd_max);
            if has_ack && !acceptable {
                if !rst {
                    self.refuse(segment);
                }
                return Err(Drop::TcpBadAck);
            }
            if rst {
                if acceptable {
                    tcb.fail(TcpError::Refused);
                    bump(&mut self.counters.resets_in);
                    return Ok(false);
                }
                return Err(Drop::TcpState);
            }
            if !syn {
                return Err(Drop::TcpState);
            }
            Self::learn_syn(tcb, segment);
            tcb.last_rx_ms = now_ms;
            if acceptable {
                // Through the same bookkeeping as every other advance of
                // SND.UNA (stall epoch, RTT sample, timers).
                Self::acknowledge(tcb, segment.ack, now_ms);
                tcb.state = State::Established;
                tcb.deadline = None;
                tcb.snd_wl2 = segment.ack;
                tcb.ack_now = true;
            } else {
                // Simultaneous open: SYN-ACK from SYN-RECEIVED.
                tcb.state = State::SynReceived;
                tcb.syn_out = false;
                tcb.snd_nxt = tcb.iss;
            }
            return Ok(false);
        }

        // Synchronized states and SYN-RECEIVED (RFC 9293 3.10.7.4).
        let length = segment.payload.len() as u32 + u32::from(syn) + u32::from(fin);
        let window = tcb.rcv_wnd();
        let seq = segment.seq;
        let end = seq.wrapping_add(length.max(1)).wrapping_sub(1);
        let in_window = |s: u32| le(tcb.rcv_nxt, s) && lt(s, tcb.rcv_nxt.wrapping_add(window));
        let acceptable = match (length, window) {
            (0, 0) => seq == tcb.rcv_nxt,
            (0, _) => in_window(seq),
            (_, 0) => false,
            (_, _) => in_window(seq) || in_window(end),
        };
        if !acceptable {
            if rst {
                return Err(Drop::TcpUnacceptable);
            }
            if tcb.state == State::TimeWait && fin {
                // A retransmitted FIN: acknowledge and restart 2 MSL.
                tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_time_wait_ms));
            }
            // Zero-window probes land here too: answer with our window.
            tcb.ack_now = true;
            return Err(Drop::TcpUnacceptable);
        }
        if rst && tcb.state == State::TimeWait {
            // RFC 1337: TIME-WAIT ignores RST, so a late or forged reset
            // cannot turn a completed close into a failure.
            return Err(Drop::TcpState);
        }
        if rst {
            // RFC 5961 3.2: only an exact match resets.
            if seq == tcb.rcv_nxt {
                bump(&mut self.counters.resets_in);
                let backlog = matches!(tcb.owner, Owner::Backlog(..));
                if backlog || tcb.owner == Owner::Orphan {
                    self.connections[slot] = None;
                } else {
                    tcb.fail(TcpError::Reset);
                }
                return Ok(false);
            }
            self.challenge(slot, now_ms);
            return Err(Drop::TcpChallenged);
        }
        if syn {
            // RFC 5961 4.2: a SYN in a synchronized state is challenged.
            self.challenge(slot, now_ms);
            return Err(Drop::TcpChallenged);
        }
        if !has_ack {
            return Err(Drop::TcpState);
        }
        tcb.last_rx_ms = now_ms;
        let ack = segment.ack;
        if tcb.state == State::SynReceived {
            if lt(tcb.snd_una, ack) && le(ack, tcb.snd_max) {
                tcb.state = State::Established;
                tcb.deadline = None;
                tcb.snd_wnd = u32::from(segment.window);
                tcb.max_snd_wnd = tcb.max_snd_wnd.max(tcb.snd_wnd);
                tcb.snd_wl1 = seq;
                tcb.snd_wl2 = ack;
                if tcb.fin_queued {
                    tcb.state = State::FinWait1;
                }
            } else {
                self.refuse(segment);
                return Err(Drop::TcpBadAck);
            }
        }
        // RFC 5961 5.2 ACK acceptability. SND.MAX, not SND.NXT: after a
        // retransmission timeout rewinds SND.NXT, an ACK for data sent
        // before it is still an ACK for sent data.
        if lt(tcb.snd_max, ack) {
            tcb.ack_now = true;
            return Err(Drop::TcpBadAck);
        }
        if lt(ack, tcb.snd_una.wrapping_sub(tcb.max_snd_wnd.max(1))) {
            tcb.ack_now = true;
            return Err(Drop::TcpBadAck);
        }
        let fin_before = tcb.fin_acked;
        Self::process_ack(tcb, segment, now_ms, &mut self.counters);
        let fin_now_acked = !fin_before && tcb.fin_acked;
        match tcb.state {
            State::FinWait1 if tcb.fin_acked => tcb.state = State::FinWait2,
            State::Closing if tcb.fin_acked => {
                tcb.state = State::TimeWait;
                tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_time_wait_ms));
            }
            State::LastAck if fin_now_acked || tcb.fin_acked => {
                tcb.state = State::Closed;
                if tcb.owner != Owner::App {
                    self.connections[slot] = None;
                }
                return Ok(false);
            }
            _ => {}
        }
        if fin && !tcb.fin_received {
            // The lowest consistent FIN wins, and it bounds insertion before
            // any held range is pulled in (nothing follows a FIN); a FIN
            // before data already received is bogus and ignored.
            let fin_seq = seq.wrapping_add(segment.payload.len() as u32);
            if le(tcb.rcv_nxt, fin_seq) && tcb.fin_at.is_none_or(|at| lt(fin_seq, at)) {
                tcb.fin_at = Some(fin_seq);
                tcb.rx
                    .clip(tcb.rcv_nxt, fin_seq.wrapping_sub(tcb.rcv_nxt) as usize);
            }
            tcb.ack_now = true;
        }
        let mut delivered = false;
        if !segment.payload.is_empty()
            && matches!(
                tcb.state,
                State::Established | State::FinWait1 | State::FinWait2
            )
            && !tcb.fin_received
        {
            // Trim to RCV.NXT on the left; the window clips the right.
            let skip = if lt(seq, tcb.rcv_nxt) {
                tcb.rcv_nxt.wrapping_sub(seq) as usize
            } else {
                0
            };
            let duplicate = skip >= segment.payload.len();
            if !duplicate {
                let start = seq.wrapping_add(skip as u32);
                let mut window = tcb.rcv_wnd() as usize;
                if let Some(fin) = tcb.fin_at {
                    window = window.min(fin.wrapping_sub(tcb.rcv_nxt) as usize);
                }
                match tcb
                    .rx
                    .insert(tcb.rcv_nxt, start, &segment.payload[skip..], window)
                {
                    Some(0) => tcb.ack_now = true, // out of order: duplicate ACK
                    Some(advanced) => {
                        tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(advanced as u32);
                        delivered = true;
                        if !tcb.rx.ranges.is_empty() || advanced != segment.payload.len() - skip {
                            // Filling (part of) a hole: ACK at once (RFC 5681 4.2).
                            tcb.ack_now = true;
                        }
                        tcb.unacked_segments = tcb.unacked_segments.saturating_add(1);
                        if tcb.unacked_segments >= 2 {
                            tcb.ack_now = true;
                        } else if tcb.ack_due.is_none() {
                            tcb.ack_due = Some(now_ms.saturating_add(DELAYED_ACK_MS));
                        }
                    }
                    None => {
                        tcb.ack_now = true;
                        return Err(Drop::TcpReassemblyFull);
                    }
                }
            } else {
                tcb.ack_now = true;
            }
        }
        if let Some(at) = tcb.fin_at
            && at == tcb.rcv_nxt
            && !tcb.fin_received
        {
            tcb.fin_received = true;
            tcb.fin_at = None;
            tcb.rcv_nxt = tcb.rcv_nxt.wrapping_add(1);
            tcb.ack_now = true;
            match tcb.state {
                State::SynReceived | State::Established => tcb.state = State::CloseWait,
                State::FinWait1 => {
                    if tcb.fin_acked {
                        tcb.state = State::TimeWait;
                        tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_time_wait_ms));
                    } else {
                        tcb.state = State::Closing;
                    }
                }
                State::FinWait2 => {
                    tcb.state = State::TimeWait;
                    tcb.deadline = Some(now_ms.saturating_add(self.limits.tcp_time_wait_ms));
                }
                _ => {}
            }
            delivered = true;
        }
        if tcb.state == State::TimeWait {
            tcb.retransmit_at = None;
            tcb.persist_at = None;
        }
        Ok(delivered)
    }

    /// The send side of an acceptable ACK: window update, acknowledged
    /// bytes, RTT, congestion control and fast retransmit.
    fn process_ack(
        tcb: &mut Tcb<A>,
        segment: &Segment<'_, A>,
        now_ms: u64,
        counters: &mut TcpCounters,
    ) {
        let ack = segment.ack;
        let scale = if segment.flags & TCP_SYN != 0 {
            0
        } else {
            tcb.peer_win_scale.unwrap_or(0)
        };
        let window = u32::from(segment.window) << scale;
        let window_changed = window != tcb.snd_wnd;
        // RFC 9293 3.10.7.4: update the window from newer segments only.
        if lt(tcb.snd_wl1, segment.seq) || (tcb.snd_wl1 == segment.seq && le(tcb.snd_wl2, ack)) {
            tcb.snd_wnd = window;
            tcb.max_snd_wnd = tcb.max_snd_wnd.max(window);
            tcb.snd_wl1 = segment.seq;
            tcb.snd_wl2 = ack;
        }
        if tcb.probing && tcb.snd_wnd > 0 && !lt(tcb.snd_una, ack) {
            // The window opened: resend the probe byte as ordinary data,
            // and the persist timer is done (a stale deadline would start
            // probing again with data in flight).
            tcb.probing = false;
            tcb.snd_nxt = tcb.snd_una;
            tcb.persist_at = None;
            tcb.persist_backoff = 0;
        }
        if lt(tcb.snd_una, ack) {
            let acked = Self::acknowledge(tcb, ack, now_ms);
            let mss = u32::from(tcb.mss);
            match tcb.recover {
                Some(recover) if lt(ack, recover) => {
                    // RFC 6582 partial ACK: retransmit the next hole.
                    tcb.cwnd = tcb.cwnd.saturating_sub(acked).saturating_add(mss);
                    tcb.rexmit_now = true;
                    bump(&mut counters.fast_retransmits);
                }
                Some(_) => {
                    tcb.cwnd = tcb.ssthresh.min(tcb.flight().saturating_add(mss)).max(mss);
                    tcb.recover = None;
                }
                None if tcb.cwnd < tcb.ssthresh => {
                    tcb.cwnd = tcb.cwnd.saturating_add(acked);
                }
                None => {
                    tcb.cwnd = tcb
                        .cwnd
                        .saturating_add((mss * mss / tcb.cwnd.max(1)).max(1));
                }
            }
            tcb.cwnd = tcb.cwnd.min(1 << 20);
            tcb.dupacks = 0;
        } else if ack == tcb.snd_una
            && segment.payload.is_empty()
            && segment.flags & (TCP_SYN | TCP_FIN) == 0
            && !window_changed
            && tcb.flight() > 0
            && !tcb.probing
        {
            // RFC 5681 3.2 duplicate ACK.
            tcb.dupacks = tcb.dupacks.saturating_add(1);
            let mss = u32::from(tcb.mss);
            if tcb.dupacks == 3 && tcb.recover.is_none() {
                tcb.ssthresh = (tcb.flight() / 2).max(2 * mss);
                tcb.recover = Some(tcb.snd_nxt);
                tcb.cwnd = tcb.ssthresh + 3 * mss;
                tcb.rtt_sample = None;
                tcb.rexmit_now = true;
                bump(&mut counters.fast_retransmits);
            } else if tcb.dupacks > 3 {
                tcb.cwnd = tcb.cwnd.saturating_add(mss);
            }
        }
    }

    /// The one place SND.UNA advances (an ACK of new sequence space, the
    /// SYN's included): sequence and buffer accounting, FIN coverage, the
    /// RTT sample, the retransmission stall epoch, the persist timer and
    /// the retransmission timer. Returns the acknowledged count (the SYN
    /// excluded) for congestion control.
    fn acknowledge(tcb: &mut Tcb<A>, ack: u32, now_ms: u64) -> u32 {
        let mut acked = ack.wrapping_sub(tcb.snd_una);
        tcb.snd_una = ack;
        if lt(tcb.snd_nxt, ack) {
            tcb.snd_nxt = ack;
        }
        if !tcb.syn_acked {
            tcb.syn_acked = true;
            acked -= 1;
        }
        let data = (acked as usize).min(tcb.tx.len());
        tcb.tx.drain(..data);
        // An ACK beyond the data covers our FIN (ACKs never exceed SND.MAX,
        // so the FIN was sent), whether or not a timeout has since cleared
        // `fin_out` for retransmission.
        if acked as usize > data && tcb.fin_queued {
            tcb.fin_acked = true;
        }
        if let Some((seq, sent)) = tcb.rtt_sample
            && le(seq, ack)
        {
            tcb.sample_rtt(now_ms.saturating_sub(sent).max(1));
            tcb.rtt_sample = None;
        }
        tcb.probing = false;
        tcb.persist_at = None;
        tcb.persist_backoff = 0;
        tcb.stalled_since = None;
        Self::ack_progress(tcb, now_ms);
        acked
    }

    /// After SND.UNA advanced: stop or restart the retransmission timer.
    fn ack_progress(tcb: &mut Tcb<A>, now_ms: u64) {
        if tcb.snd_una == tcb.snd_nxt && tcb.snd_una == tcb.snd_max {
            tcb.retransmit_at = None;
        } else {
            tcb.retransmit_at = Some(now_ms.saturating_add(tcb.rto));
        }
    }

    /// Applies ICMP feedback to the connection it names, if the quoted
    /// sequence number is one in flight (RFC 5927 4.1: SND.UNA <= seq <
    /// SND.MAX); otherwise it is ignored (returns false). Port and protocol
    /// unreachable abort a connection still opening (RFC 1122 4.2.3.9);
    /// in synchronized states every error is soft (RFC 5461). Fragmentation
    /// needed lowers the MSS (never below 536) and resends from SND.UNA in
    /// the smaller segments (RFC 1191).
    pub fn icmp(
        &mut self,
        peer: A,
        local_port: u16,
        peer_port: u16,
        seq: u32,
        advice: Advice,
    ) -> bool {
        let Some(slot) = self.find(local_port, peer, peer_port) else {
            return false;
        };
        let Some(tcb) = self.connections[slot].as_mut() else {
            return false;
        };
        let lowest = if tcb.syn_acked { tcb.snd_una } else { tcb.iss };
        if !(le(lowest, seq) && lt(seq, tcb.snd_max)) {
            return false;
        }
        match advice {
            Advice::FragmentationNeeded { mtu, quoted_length } => {
                let path = if mtu != 0 {
                    mtu
                } else {
                    // Legacy IPv4 routers may omit the next-hop MTU. Step
                    // down the RFC 1191 table 7-1 plateaus within our
                    // 576..=1500 profile. Base the guess on the quote so
                    // a duplicate report cannot drive successive reductions.
                    match quoted_length {
                        1493..=1500 => 1492,
                        1007..=1492 => 1006,
                        577..=1006 => 576,
                        _ => return false,
                    }
                };
                let mss = path.saturating_sub(A::HEADERS).max(A::MIN_PMTU_MSS);
                if mss >= tcb.mss {
                    return true;
                }
                tcb.mss = mss;
                tcb.cwnd = tcb.cwnd.min(u32::from(mss) * 4).max(u32::from(mss));
                // The oversize segments were dropped: send them again now.
                tcb.snd_nxt = tcb.snd_una;
                if !tcb.fin_acked {
                    tcb.fin_out = false;
                }
                tcb.rtt_sample = None;
                bump(&mut self.counters.mss_reductions);
            }
            Advice::Unreachable { code: 2 | 3 } if tcb.state == State::SynSent => {
                tcb.fail(TcpError::Refused);
            }
            _ => bump(&mut self.counters.soft_errors),
        }
        true
    }

    // ---- Timers ---------------------------------------------------------

    pub fn poll_at(&self) -> Option<u64> {
        let tcb = self
            .connections
            .iter()
            .flatten()
            .filter_map(Tcb::<A>::earliest)
            .min();
        if self.pending.is_empty() {
            tcb
        } else {
            Some(0)
        }
    }

    /// A clock that ran backwards: every armed deadline fires now.
    pub fn rewind(&mut self, now_ms: u64) {
        for tcb in self.connections.iter_mut().flatten() {
            for deadline in [
                &mut tcb.retransmit_at,
                &mut tcb.persist_at,
                &mut tcb.ack_due,
                &mut tcb.deadline,
            ] {
                if deadline.is_some() {
                    *deadline = Some(now_ms);
                }
            }
            tcb.stalled_since = tcb.stalled_since.map(|_| now_ms);
            tcb.rtt_sample = None;
            tcb.last_rx_ms = now_ms;
        }
        self.challenge_refilled = now_ms;
    }

    pub fn timers(&mut self, now_ms: u64) {
        for slot in 0..self.connections.len() {
            let Some(tcb) = self.connections[slot].as_mut() else {
                continue;
            };
            if tcb.state == State::Closed {
                if tcb.owner != Owner::App {
                    self.connections[slot] = None;
                }
                continue;
            }
            if tcb.deadline.is_some_and(|at| at <= now_ms) {
                match (tcb.state, tcb.owner) {
                    (State::TimeWait, Owner::App) => tcb.state = State::Closed,
                    (State::TimeWait, _) => self.connections[slot] = None,
                    (State::SynSent | State::SynReceived, Owner::App) => {
                        tcb.fail(TcpError::Timeout);
                        bump(&mut self.counters.timeouts);
                    }
                    (State::SynReceived, _) => self.connections[slot] = None,
                    // An orphan's linger expired.
                    _ => self.reset_and_release(slot),
                }
                continue;
            }
            if tcb
                .idle_ms
                .is_some_and(|idle| now_ms.saturating_sub(tcb.last_rx_ms) >= idle)
                && tcb.state != State::TimeWait
            {
                bump(&mut self.counters.timeouts);
                if tcb.owner == Owner::App {
                    let rst = tcb.synchronized().then(|| tcb.reply_rst());
                    tcb.fail(TcpError::Timeout);
                    if let Some(rst) = rst {
                        self.reply(rst);
                        bump(&mut self.counters.resets_out);
                    }
                } else {
                    self.reset_and_release(slot);
                }
                continue;
            }
            let tcb = self.connections[slot]
                .as_mut()
                .unwrap_or_else(|| unreachable!());
            if tcb.ack_due.is_some_and(|at| at <= now_ms) {
                tcb.ack_due = None;
                tcb.ack_now = true;
            }
            if tcb.persist_at.is_some_and(|at| at <= now_ms) {
                tcb.persist_at = None;
                tcb.probing = true;
                tcb.snd_nxt = tcb.snd_una;
                tcb.persist_backoff = (tcb.persist_backoff.max(tcb.rto) * 2).min(PERSIST_MAX_MS);
                bump(&mut self.counters.persist_probes);
            }
            if tcb.retransmit_at.is_some_and(|at| at <= now_ms) {
                let stalled = *tcb.stalled_since.get_or_insert(now_ms);
                let bound = if tcb.synchronized() {
                    tcb.user_timeout_ms
                } else {
                    Some(self.limits.tcp_syn_timeout_ms)
                };
                if bound.is_some_and(|bound| now_ms.saturating_sub(stalled) >= bound) {
                    bump(&mut self.counters.timeouts);
                    if tcb.owner == Owner::App {
                        let rst = tcb.synchronized().then(|| tcb.reply_rst());
                        tcb.fail(TcpError::Timeout);
                        if let Some(rst) = rst {
                            self.reply(rst);
                            bump(&mut self.counters.resets_out);
                        }
                    } else {
                        self.reset_and_release(slot);
                    }
                    continue;
                }
                // RFC 6298 5.4-5.7 and RFC 5681 3.1 (7).
                let mss = u32::from(tcb.mss);
                tcb.ssthresh = (tcb.flight() / 2).max(2 * mss);
                tcb.cwnd = mss;
                tcb.recover = None;
                tcb.dupacks = 0;
                tcb.rto = (tcb.rto * 2).min(MAX_RTO_MS);
                tcb.rtt_sample = None;
                tcb.rexmit_now = false;
                tcb.snd_nxt = tcb.snd_una;
                if !tcb.syn_acked {
                    tcb.syn_out = false;
                }
                if !tcb.fin_acked {
                    tcb.fin_out = false;
                }
                tcb.retransmit_at = Some(now_ms.saturating_add(tcb.rto));
                bump(&mut self.counters.retransmits);
            }
        }
    }

    // ---- Output -----------------------------------------------------------

    /// The SYN was never queued locally. Keep its timer as a fallback
    /// if resolution fails, and retain no extra packet or socket handle.
    pub(crate) fn syn_blocked(&mut self, syn: &Out<A>, hop: A) {
        if let Some(slot) = self.find(syn.local_port, syn.peer, syn.peer_port)
            && let Some(tcb) = self.connections[slot].as_mut()
            && tcb.state == State::SynSent && tcb.iss == syn.seq
        {
            tcb.syn_wait_hop = Some(hop);
            tcb.rtt_sample = None;
        }
    }

    pub(crate) fn neighbor_ready(&mut self, hop: A) -> bool {
        let mut ready = false;
        for tcb in self.connections.iter_mut().flatten() {
            if tcb.state == State::SynSent && tcb.syn_wait_hop == Some(hop) {
                tcb.syn_out = false;
                ready = true;
            }
        }
        ready
    }

    /// Up to `room` segments: pending replies first, then each connection's
    /// SYN, data, FIN or ACK.
    pub fn output(&mut self, now_ms: u64, mut room: usize, out: &mut Vec<Out<A>>) {
        while room > 0 {
            let Some(reply) = self.pending.pop_front() else {
                break;
            };
            out.push(reply);
            room -= 1;
            bump(&mut self.counters.segments_out);
        }
        for slot in 0..self.connections.len() {
            if room == 0 {
                break;
            }
            let Some(tcb) = self.connections[slot].as_mut() else {
                continue;
            };
            let before = out.len();
            Self::emit(tcb, now_ms, &mut room, out);
            let sent = (out.len() - before) as u64;
            self.counters.segments_out = self.counters.segments_out.saturating_add(sent);
        }
    }

    fn segment(tcb: &Tcb<A>, seq: u32, flags: u8, payload: Vec<u8>, mss: Option<u16>) -> Out<A> {
        Out {
            peer: tcb.peer,
            local_port: tcb.local_port,
            peer_port: tcb.peer_port,
            seq,
            ack: if flags & TCP_ACK != 0 { tcb.rcv_nxt } else { 0 },
            flags,
            window: tcb.window_field(),
            mss,
            window_scale: if flags & TCP_SYN == 0 {
                None
            } else if tcb.state == State::SynSent {
                tcb.offers_window_scale().then_some(tcb.local_win_shift)
            } else {
                tcb.peer_win_scale.map(|_| tcb.local_win_shift)
            },
            payload,
            own: true,
        }
    }

    fn sent(tcb: &mut Tcb<A>, now_ms: u64, end: u32, timed: bool) {
        if lt(tcb.snd_max, end) {
            if timed && tcb.rtt_sample.is_none() {
                tcb.rtt_sample = Some((end, now_ms));
            }
            tcb.snd_max = end;
        }
        tcb.snd_nxt = end;
        if tcb.retransmit_at.is_none() {
            tcb.retransmit_at = Some(now_ms.saturating_add(tcb.rto));
        }
    }

    fn acked_out(tcb: &mut Tcb<A>) {
        tcb.ack_now = false;
        tcb.ack_due = None;
        tcb.unacked_segments = 0;
    }

    fn emit(tcb: &mut Tcb<A>, now_ms: u64, room: &mut usize, out: &mut Vec<Out<A>>) {
        match tcb.state {
            State::SynSent => {
                if !tcb.syn_out {
                    out.push(Self::segment(
                        tcb,
                        tcb.iss,
                        TCP_SYN,
                        Vec::new(),
                        Some(tcb.local_mss),
                    ));
                    *room -= 1;
                    tcb.syn_out = true;
                    if tcb.syn_wait_hop.take().is_some() {
                        // Restart the clock when output has room for this attempt.
                        tcb.retransmit_at = None;
                    }
                    // Karn: time only the first SYN.
                    let first = tcb.snd_max == tcb.iss;
                    Self::sent(tcb, now_ms, tcb.iss.wrapping_add(1), first);
                }
                return;
            }
            State::SynReceived => {
                if !tcb.syn_out {
                    out.push(Self::segment(
                        tcb,
                        tcb.iss,
                        TCP_SYN | TCP_ACK,
                        Vec::new(),
                        Some(tcb.local_mss),
                    ));
                    *room -= 1;
                    tcb.syn_out = true;
                    Self::acked_out(tcb);
                    let first = tcb.snd_max == tcb.iss;
                    Self::sent(tcb, now_ms, tcb.iss.wrapping_add(1), first);
                } else if tcb.ack_now {
                    // Re-ACK (e.g. a retransmitted SYN): repeat the SYN-ACK.
                    out.push(Self::segment(
                        tcb,
                        tcb.iss,
                        TCP_SYN | TCP_ACK,
                        Vec::new(),
                        Some(tcb.local_mss),
                    ));
                    *room -= 1;
                    Self::acked_out(tcb);
                }
                return;
            }
            State::Closed | State::Listen => return,
            _ => {}
        }
        if tcb.state != State::TimeWait {
            Self::emit_data(tcb, now_ms, room, out);
        }
        if *room > 0 && tcb.ack_now {
            out.push(tcb.ack());
            *room -= 1;
            Self::acked_out(tcb);
        }
    }

    fn emit_data(tcb: &mut Tcb<A>, now_ms: u64, room: &mut usize, out: &mut Vec<Out<A>>) {
        let mss = usize::from(tcb.mss);
        if tcb.rexmit_now && *room > 0 {
            tcb.rexmit_now = false;
            let length = tcb.tx.len().min(mss);
            let with_fin = tcb.fin_out && !tcb.fin_acked && length == tcb.tx.len();
            if length > 0 || with_fin {
                let payload: Vec<u8> = tcb.tx.range(..length).copied().collect();
                let mut flags = TCP_ACK;
                if with_fin {
                    flags |= TCP_FIN;
                }
                let seq = tcb.data_seq();
                out.push(Self::segment(tcb, seq, flags, payload, None));
                *room -= 1;
                tcb.retransmit_at = Some(now_ms.saturating_add(tcb.rto));
            }
        }
        while *room > 0 {
            if tcb.fin_out && !lt(tcb.snd_nxt, tcb.fin_seq().wrapping_add(1)) {
                break;
            }
            let offset = tcb.snd_nxt.wrapping_sub(tcb.data_seq()) as usize;
            let unsent = tcb.tx.len().saturating_sub(offset);
            let flight = tcb.flight() as usize;
            let window = tcb.snd_wnd.min(tcb.cwnd) as usize;
            let usable = window.saturating_sub(flight);
            if tcb.probing {
                // One byte beyond the closed window (RFC 9293 3.8.6.1).
                if unsent > 0 && offset == 0 {
                    let byte = vec![tcb.tx[0]];
                    let seq = tcb.snd_nxt;
                    out.push(Self::segment(tcb, seq, TCP_ACK, byte, None));
                    *room -= 1;
                    Self::acked_out(tcb);
                    tcb.snd_nxt = seq.wrapping_add(1);
                    if lt(tcb.snd_max, tcb.snd_nxt) {
                        tcb.snd_max = tcb.snd_nxt;
                    }
                    tcb.persist_at = Some(now_ms.saturating_add(tcb.persist_backoff));
                }
                return;
            }
            let length = unsent.min(mss).min(usable);
            let all = length == unsent;
            let fin_now = tcb.fin_queued && !tcb.fin_out && !tcb.fin_acked && all;
            let send = length > 0
                && (length == mss
                    || (all && (!tcb.nagle || flight == 0 || fin_now))
                    || (tcb.max_snd_wnd > 0 && length >= tcb.max_snd_wnd as usize / 2)
                    || (flight == 0 && length == usable));
            if send || (fin_now && length == 0 && unsent == 0) {
                let start = tcb.snd_nxt;
                let payload: Vec<u8> = tcb.tx.range(offset..offset + length).copied().collect();
                let mut flags = TCP_ACK;
                if all && length > 0 {
                    flags |= TCP_PSH;
                }
                if fin_now {
                    flags |= TCP_FIN;
                    tcb.fin_out = true;
                }
                let end = start
                    .wrapping_add(length as u32)
                    .wrapping_add(u32::from(fin_now));
                let fresh = !lt(start, tcb.snd_max);
                out.push(Self::segment(tcb, start, flags, payload, None));
                *room -= 1;
                // A retransmission's ACK may be dropped with it as an old
                // duplicate; a pending ACK still goes as a pure ACK.
                if fresh {
                    Self::acked_out(tcb);
                }
                Self::sent(tcb, now_ms, end, fresh);
                continue;
            }
            // Zero window with data waiting and nothing in flight: persist.
            if unsent > 0
                && tcb.snd_wnd == 0
                && flight == 0
                && tcb.persist_at.is_none()
                && tcb.retransmit_at.is_none()
            {
                tcb.persist_backoff = tcb.persist_backoff.max(tcb.rto);
                tcb.persist_at = Some(now_ms.saturating_add(tcb.persist_backoff));
            }
            break;
        }
    }
}
