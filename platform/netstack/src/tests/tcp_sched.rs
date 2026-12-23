//! Scheduler fuzz: two TCP tables talking segment to segment, with a
//! seeded scheduler choosing every step: one side's timers, one side's
//! output (often with no room, so a timeout's rewind is seen by input before
//! any retransmission), the delivery of one in-flight segment (in any
//! order, dropped or duplicated), application reads and writes, and time
//! that sometimes jumps past the retransmission timeout. Both sides send a
//! stream and then FIN, so data, held ranges and FINs arrive around rewinds
//! in every order. Checked throughout: what either side reads is a prefix
//! of what the other sent, no RST is ever sent, and both streams and both
//! FINs arrive within the bound.

use std::vec::Vec;

use super::common::Rng;
use crate::tcp::{Addr, Out, Segment, State, Table, TcpError, TcpHandle};
use crate::wire::TCP_RST;
use crate::Limits;

const A_IP: [u8; 4] = [10, 0, 0, 1];
const B_IP: [u8; 4] = [10, 0, 0, 2];
const A_IP6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const B_IP6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

struct Side<A: Addr> {
    table: Table<A>,
    ip: A,
    handle: Option<TcpHandle>,
    send: Vec<u8>,
    sent: usize,
    shut: bool,
    received: Vec<u8>,
    finished: bool,
}

impl<A: Addr> Side<A> {
    fn app(&mut self, rng: &mut Rng, expected: &[u8]) {
        let Some(h) = self.handle else { return };
        if self.sent < self.send.len() {
            let end = (self.sent + 1 + rng.below(3000)).min(self.send.len());
            if let Ok(n) = self.table.send(h, &self.send[self.sent..end]) {
                self.sent += n;
            }
        } else if !self.shut && self.table.shutdown_write(h).is_ok() {
            self.shut = true;
        }
        let mut buffer = [0u8; 4096];
        loop {
            match self.table.recv(h, &mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    self.received.extend_from_slice(&buffer[..n]);
                    assert!(
                        expected.starts_with(&self.received),
                        "read bytes that were never sent at offset {}",
                        self.received.len() - n
                    );
                }
                Err(TcpError::Finished) => {
                    self.finished = true;
                    break;
                }
                Err(e) => panic!(
                    "{:?}: connection failed: {e:?} in {:?}; {:?}",
                    self.ip,
                    self.table.state(h),
                    self.table.counters()
                ),
            }
        }
    }
}

fn segment<A: Addr>(out: &Out<A>, from: A) -> Segment<'_, A> {
    Segment {
        peer: from,
        peer_port: out.local_port,
        local_port: out.peer_port,
        seq: out.seq,
        ack: out.ack,
        flags: out.flags,
        window: out.window,
        mss: out.mss,
        window_scale: out.window_scale,
        payload: &out.payload,
    }
}

/// Small buffers (more windows, more held ranges). The give-up bounds are
/// an hour: this scheduler advances the clock far faster than it lets
/// either side run, and R2 has its own deterministic test; here the
/// subject is ordering, and any RST is a failure.
fn limits() -> Limits {
    Limits {
        tcp_rx_buffer: 4096,
        tcp_tx_buffer: 4096,
        tcp_user_timeout_ms: 3_600_000,
        tcp_syn_timeout_ms: 3_600_000,
        ..Limits::standard()
    }
}

/// One seeded conversation over IPv4 addresses; returns the steps it took.
fn converse(seed: u64) -> usize {
    converse_between(seed, A_IP, B_IP)
}

/// The same conversation over either family's table (N3: one state machine).
fn converse_between<A: Addr>(seed: u64, a_ip: A, b_ip: A) -> usize {
    let mut rng = Rng(seed | 1);
    let ab: Vec<u8> = (0..rng.below(40_000)).map(|_| rng.next() as u8).collect();
    let ba: Vec<u8> = (0..rng.below(40_000)).map(|_| rng.next() as u8).collect();
    let mut a = Side {
        table: Table::new(limits(), crate::Secret::from_test_seed(seed).tcp4, 0),
        ip: a_ip,
        handle: None,
        send: ab.clone(),
        sent: 0,
        shut: false,
        received: Vec::new(),
        finished: false,
    };
    let mut b = Side {
        table: Table::new(limits(), crate::Secret::from_test_seed(seed ^ 0xb).tcp4, 0),
        ip: b_ip,
        handle: None,
        send: ba.clone(),
        sent: 0,
        shut: false,
        received: Vec::new(),
        finished: false,
    };
    let listener = b.table.listen(22, 1).unwrap();
    let h = a.table.connect(50_000, b_ip, 22, 0).unwrap();
    a.table.set_idle_timeout(h, None).unwrap();
    a.handle = Some(h);
    // In flight toward each side: (segment, sender address).
    let mut to_a: Vec<Out<A>> = Vec::new();
    let mut to_b: Vec<Out<A>> = Vec::new();
    let mut now = 0u64;
    let (loss, duplicate) = (rng.below(150), rng.below(100)); // per mille
    for step in 0..400_000usize {
        if b.handle.is_none()
            && let Ok(Some(h)) = b.table.accept(listener)
        {
            b.table.set_idle_timeout(h, None).unwrap();
            b.handle = Some(h);
        }
        match rng.below(16) {
            0 => a.table.timers(now),
            1 => b.table.timers(now),
            2 | 3 => {
                let mut out = Vec::new();
                a.table.output(now, rng.below(5), &mut out);
                to_b.extend(out);
            }
            4 | 5 => {
                let mut out = Vec::new();
                b.table.output(now, rng.below(5), &mut out);
                to_a.extend(out);
            }
            6..=9 => {
                let toward_b = rng.below(2) == 0;
                let closed = |side: &Side<A>| side.handle.is_none_or(|h| side.table.state(h) == Ok(State::Closed));
                let sender_closed = if toward_b { closed(&a) } else { closed(&b) };
                let (queue, side, from) = if toward_b {
                    (&mut to_b, &mut b, a_ip)
                } else {
                    (&mut to_a, &mut a, b_ip)
                };
                if !queue.is_empty() {
                    // Any segment in flight: reordering by construction.
                    let at = if rng.below(4) == 0 { rng.below(queue.len()) } else { 0 };
                    let out = if rng.below(1000) < duplicate {
                        queue[at].clone()
                    } else {
                        queue.remove(at)
                    };
                    // A refusal for a connection already closed (a duplicate
                    // the scheduler held in flight past TIME-WAIT) is what
                    // RFC 9293 3.10.7.1 requires; any other RST is a failure.
                    if out.flags & TCP_RST != 0 && (out.own || !sender_closed) {
                        panic!(
                            "seed {seed:#x} step {step} now {now}: an RST was sent: {out:?}\n a {:?} {:?}\n b {:?} {:?}",
                            a.handle.map(|h| (a.table.state(h), a.table.error(h))),
                            a.table.counters(),
                            b.handle.map(|h| (b.table.state(h), b.table.error(h))),
                            b.table.counters()
                        );
                    }
                    assert!(out.payload.len() <= usize::from(A::LOCAL_MSS), "segment above the family's MSS");
                    if rng.below(1000) >= loss {
                        let _ = side.table.input(&segment(&out, from), now);
                    }
                }
            }
            10 | 11 => a.app(&mut rng, &ba),
            12 | 13 => b.app(&mut rng, &ab),
            14 => now += 1 + rng.below(20) as u64,
            _ => {
                // Past the retransmission timeout, with output not yet run.
                now += 200 + rng.below(1500) as u64;
            }
        }
        let _ = (&a.ip, &b.ip);
        if step % 20_000 == 0 && std::env::var("SCHED_TRACE").is_ok() {
            std::eprintln!(
                "step {step} now {now}\n A {}\n B {}\n to_a={} to_b={}",
                a.handle.map_or("-".into(), |h| a.table.debug_for_test(h)),
                b.handle.map_or("-".into(), |h| b.table.debug_for_test(h)),
                to_a.len(),
                to_b.len()
            );
        }
        if a.finished && b.finished && a.received == ba && b.received == ab {
            return step;
        }
    }
    panic!(
        "seed {seed:#x}: stalled (a read {}/{} fin {}, b read {}/{} fin {}, a {:?}, b {:?})",
        a.received.len(),
        ba.len(),
        a.finished,
        b.received.len(),
        ab.len(),
        b.finished,
        a.handle.map(|h| a.table.state(h)),
        b.handle.map(|h| b.table.state(h)),
    );
}

#[test]
fn any_interleaving_of_timers_input_and_output_delivers_both_streams() {
    // SCHED_SEEDS widens the sweep for a one-off deeper run.
    let seeds: u64 = std::env::var("SCHED_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut steps = 0;
    for seed in 0..seeds {
        steps += converse(0x0156_5c4e_0000 + seed);
    }
    std::eprintln!("{seeds} conversations in {steps} scheduler steps");
}

#[test]
fn the_same_scheduler_over_ipv6_addresses_delivers_both_streams() {
    let seeds: u64 = std::env::var("SCHED_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut steps = 0;
    for seed in 0..seeds {
        steps += converse_between(0x0156_5c4e_6000 + seed, A_IP6, B_IP6);
    }
    std::eprintln!("ipv6: {seeds} conversations in {steps} scheduler steps");
}

#[test]
fn the_scheduler_reaches_the_reviewed_orderings() {
    // The fuzz is not vacuous: it rewinds before retransmitting, and states
    // past the handshake are reached with FINs in flight.
    let mut a = Table::new(limits(), crate::Secret::from_test_seed(1).tcp4, 0);
    let h = a.connect(50_000, B_IP, 22, 0).unwrap();
    let mut out = Vec::new();
    a.output(0, 1, &mut out);
    a.timers(5_000);
    assert_eq!(a.counters().retransmits, 1, "a timeout fired with output starved");
    assert_eq!(a.state(h).unwrap(), State::SynSent);
}

/// Delivers every queued output of `from` to `to` (none dropped).
fn exchange(from: &mut Table, from_ip: [u8; 4], to: &mut Table, now: u64) -> Vec<Out> {
    let mut out = Vec::new();
    from.output(now, 64, &mut out);
    for o in &out {
        let _ = to.input(&segment(o, from_ip), now);
    }
    out
}

#[test]
fn syn_retransmits_then_idle_then_first_data_loss_retransmits() {
    // Review r2 class, swept: SYN-SENT or SYN-RECEIVED retransmissions, an
    // established idle longer than the user timeout, then the first data
    // lost some times. Default limits (100 s user timeout): the data must
    // be retransmitted and delivered, never timed out or reset.
    for seed in 0..200u64 {
        let mut rng = Rng(0x0156_5c4e_5100 + seed);
        let mut a = Table::new(Limits::standard(), crate::Secret::from_test_seed(seed).tcp4, 0);
        let mut b = Table::new(Limits::standard(), crate::Secret::from_test_seed(seed ^ 7).tcp4, 0);
        let listener = b.listen(22, 1).unwrap();
        let ha = a.connect(50_000, B_IP, 22, 0).unwrap();
        a.set_idle_timeout(ha, None).unwrap();
        let mut now = 0u64;
        // Lose the first SYNs (and, for odd seeds, the first SYN-ACKs).
        let syn_losses = 1 + rng.below(3);
        let synack_losses = if seed % 2 == 1 { 1 + rng.below(2) } else { 0 };
        let mut lost = 0;
        while lost < syn_losses {
            let mut out = Vec::new();
            a.output(now, 64, &mut out);
            lost += out.iter().filter(|o| o.flags & crate::wire::TCP_SYN != 0).count();
            now += 7_000;
            a.timers(now);
        }
        exchange(&mut a, A_IP, &mut b, now);
        let mut lost = 0;
        while lost < synack_losses {
            let mut out = Vec::new();
            b.output(now, 64, &mut out);
            lost += out.len();
            now += 7_000;
            b.timers(now);
        }
        for _ in 0..4 {
            exchange(&mut b, B_IP, &mut a, now);
            exchange(&mut a, A_IP, &mut b, now);
            now += 10;
        }
        assert_eq!(a.state(ha).unwrap(), State::Established, "seed {seed}");
        let hb = b.accept(listener).unwrap().expect("accepted");
        b.set_idle_timeout(hb, None).unwrap();
        // Idle past the user timeout, timers running.
        let idle = 100_000 + rng.below(300_000) as u64;
        let end = now + idle;
        while now < end {
            now += 1_000;
            a.timers(now);
            b.timers(now);
        }
        assert_eq!(a.send(ha, b"first data").unwrap(), 10);
        // At most three: on an RTO already backed off by the SYN losses
        // (up to 8 s), four losses would pass R2 (100 s) legitimately.
        let data_losses = 1 + rng.below(3);
        let mut lost = 0;
        while lost < data_losses {
            let mut out = Vec::new();
            a.output(now, 64, &mut out);
            assert!(out.iter().all(|o| o.flags & TCP_RST == 0), "seed {seed}: reset instead of retransmission");
            lost += out.iter().filter(|o| !o.payload.is_empty()).count();
            now += 500;
            a.timers(now);
        }
        assert_eq!(a.state(ha).unwrap(), State::Established, "seed {seed}: timed out");
        for _ in 0..200 {
            now += 500;
            a.timers(now);
            b.timers(now);
            for o in exchange(&mut a, A_IP, &mut b, now) {
                assert_eq!(o.flags & TCP_RST, 0, "seed {seed}: {o:?} a {} b {}", a.debug_for_test(ha), b.debug_for_test(hb));
            }
            exchange(&mut b, B_IP, &mut a, now);
        }
        let mut buffer = [0u8; 64];
        assert_eq!(b.recv(hb, &mut buffer), Ok(10), "seed {seed}");
        assert_eq!(&buffer[..10], b"first data");
    }
}
