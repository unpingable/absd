//! Host tests of the #225 admission contract: policy parsing and evaluation,
//! the issuer's scopes, totals, quotas, fences and TTL binding, and the
//! requester's client over an in-memory pipe whose far end is a real
//! `Broker` on a fake engine. The `review_*` tests are the r1 review's
//! probes, now asserting the fixed behaviour.
use super::*;
use crate::stream::Error as S;
use alloc::format;
use alloc::rc::Rc;
use core::cell::RefCell;
use std::collections::VecDeque;

const POLICY: &[u8] = b"absd-net-access/1
# fixture
resolver 192.0.2.53
allow fixture.example 8080
allow 198.51.100.7 80 443
connections 2
opens 4
bytes 4096
lifetime-ms 5000
scope-ms 20000
lookups 2
";
const PUBLIC: [u8; 4] = [93, 184, 216, 34];
const PUBLIC2: [u8; 4] = [93, 184, 216, 35];
const LITERAL: [u8; 4] = [198, 51, 100, 7];

#[derive(Default)]
struct Fake {
    echoes: Vec<crate::serve::LocalEcho>,
    granted: Vec<(Address, u64)>,
    revoked: usize,
    refuse: Option<S>,
    pending: Vec<u8>,
    written: Vec<u8>,
}
struct Ep {
    peer: Address,
    live: bool,
}
impl Engine for Fake {
    fn local_echo(&mut self, op: crate::serve::LocalEcho) -> crate::serve::EchoStatus {
        self.echoes.push(op);
        crate::serve::EchoStatus::Pending
    }
    type Endpoint = Ep;
    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<Ep, S> {
        assert!((1000..=MAX_LIFETIME_MS).contains(&lifetime_ms));
        if let Some(e) = self.refuse {
            return Err(e);
        }
        self.granted.push((peer, lifetime_ms));
        Ok(Ep { peer, live: true })
    }
    fn request(&mut self, ep: &mut Ep, inner: &[u8], reply: &mut [u8; d::MAX_MESSAGE]) -> usize {
        reply[..12].copy_from_slice(&inner[..12]);
        reply[10..12].fill(0);
        if !ep.live {
            reply[2] = S::Stale.code();
            return 12;
        }
        assert_eq!(inner[4..8], ep.peer.ip, "the broker must check the peer first");
        let count = u16::from_be_bytes([inner[10], inner[11]]) as usize;
        match inner[1] {
            stream::CONNECT | stream::STATUS => {
                reply[10..12].copy_from_slice(&1u16.to_be_bytes());
                reply[12] = 1;
                13
            }
            stream::WRITE => {
                self.written.extend_from_slice(&inner[12..]);
                reply[10..12].copy_from_slice(&(count as u16).to_be_bytes());
                12
            }
            stream::READ => {
                if self.pending.is_empty() {
                    reply[2] = S::Eof.code();
                    return 12;
                }
                let n = count.min(self.pending.len());
                reply[12..12 + n].copy_from_slice(&self.pending[..n]);
                self.pending.drain(..n);
                reply[10..12].copy_from_slice(&(n as u16).to_be_bytes());
                12 + n
            }
            _ => 12,
        }
    }
    fn revoke(&mut self, ep: &mut Ep) {
        ep.live = false;
        self.revoked += 1;
    }
    fn now_ms(&self) -> u64 { 0 }
}

fn header(op: u8, slot: u16, generation: u32) -> Header {
    Header { op, status: 0, slot, generation }
}
fn reply_of(outcome: Outcome) -> Vec<u8> {
    match outcome {
        Outcome::Reply(bytes) => bytes,
        other => panic!("expected a reply, got {other:?}"),
    }
}
fn status(bytes: &[u8]) -> Option<Refusal> {
    Refusal::decode(decode(bytes).expect("decodable").0.status)
}
fn open_payload(name: &str, ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut p = port.to_be_bytes().to_vec();
    p.extend_from_slice(&ip);
    p.push(name.len() as u8);
    p.extend_from_slice(name.as_bytes());
    p
}
fn policy(text: &[u8]) -> Policy {
    Policy::parse(text).unwrap()
}
fn setup() -> (Broker<Ep>, ScopeKey, Fake) {
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(POLICY), 0).unwrap();
    (broker, scope, Fake::default())
}
fn resolve_at(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, name: &str, answer: &[[u8; 4]], ttl_ms: u64, now: u64) -> Vec<u8> {
    let frame = encode(header(RESOLVE, 0, 0), name.as_bytes());
    match broker.request(scope, &frame, now, true, fake) {
        Outcome::Resolve { scope, name: asked, resolver } => {
            assert_eq!(resolver, Address { ip: [192, 0, 2, 53], port: 53 });
            assert_eq!(Some(asked.clone()), normalize_name(name));
            broker.resolved(scope, &asked, Ok((answer, ttl_ms)), now, Some(([10, 0, 2, 0], 24)))
        }
        Outcome::Reply(bytes) => bytes,
    }
}
fn resolve(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, name: &str, answer: &[[u8; 4]]) -> Vec<u8> {
    resolve_at(broker, scope, fake, name, answer, 60_000, 0)
}
fn open_at(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, name: &str, ip: [u8; 4], port: u16, now: u64) -> Vec<u8> {
    let frame = encode(header(OPEN, 0, 0), &open_payload(name, ip, port));
    reply_of(broker.request(scope, &frame, now, true, fake))
}
fn open(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, name: &str, ip: [u8; 4], port: u16) -> Vec<u8> {
    open_at(broker, scope, fake, name, ip, port, 0)
}
fn opened(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake) -> Header {
    decode(&open(broker, scope, fake, "", LITERAL, 80)).unwrap().0
}
fn inner(op: u8, count: u16, data: &[u8]) -> Vec<u8> {
    let mut f = vec![stream::VERSION, op, 0, 0, 198, 51, 100, 7, 0, 80];
    f.extend_from_slice(&count.to_be_bytes());
    f.extend_from_slice(data);
    f
}
fn stream_req(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, h: Header, inner: &[u8], now: u64) -> Vec<u8> {
    let frame = encode(header(STREAM, h.slot, h.generation), inner);
    reply_of(broker.request(scope, &frame, now, true, fake))
}
fn close(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, h: Header) -> Option<Refusal> {
    let frame = encode(header(CLOSE, h.slot, h.generation), &[]);
    status(&reply_of(broker.request(scope, &frame, 0, true, fake)))
}

#[test]
fn policy_parses_the_documented_form() {
    let p = policy(POLICY);
    assert!(p.installed());
    assert_eq!(p.resolver(), Some(Address { ip: [192, 0, 2, 53], port: 53 }));
    assert_eq!((p.connections, p.opens, p.bytes, p.lifetime_ms, p.scope_ms, p.lookups), (2, 4, 4096, 5000, 20000, 2));
    assert!(!p.private_answers);
    assert_eq!(p.check_name("fixture.example", Context::Remote), Ok(()));
    assert_eq!(p.check_name("other.example", Context::Remote), Err(Refusal::HostDenied));
    assert_eq!(Policy::deny_all().check_name("fixture.example", Context::Local), Err(Refusal::NoPolicy));
    let q = policy(b"absd-net-access/1\nresolver 10.0.2.2:5353\nallow mirror.lan 80 in 10.1.0.0/16 for local\nallow mirror.lan 81 for remote\n");
    assert_eq!(q.resolver(), Some(Address { ip: [10, 0, 2, 2], port: 5353 }));
    assert_eq!(q.check_name("mirror.lan", Context::Local), Ok(()));
    assert_eq!(q.check_name("mirror.lan", Context::Service), Err(Refusal::HostDenied));
}

#[test]
fn policy_refuses_whole_file_on_any_bad_line() {
    for (bad, line) in [
        (&b"absd-net-access/2\n"[..], 1),
        (b"absd-net-access/1\nallow *.example 80\n", 2),
        (b"absd-net-access/1\nallow Fixture.example 80\n", 2),
        (b"absd-net-access/1\nallow fixture.example 0\n", 2),
        (b"absd-net-access/1\nallow fixture.example 080\n", 2),
        (b"absd-net-access/1\nallow fixture.example 80 80\n", 2),
        (b"absd-net-access/1\nallow fixture.example\n", 2),
        (b"absd-net-access/1\nallow 127.0.0.1 80\n", 2),
        (b"absd-net-access/1\nallow 224.0.0.1 80\n", 2),
        (b"absd-net-access/1\nallow 169.254.1.1 80\n", 2),
        (b"absd-net-access/1\nallow 10.0.0.0/8 80\n", 2),
        (b"absd-net-access/1\nallow a.example 80\nallow a.example 81\n", 3),
        (b"absd-net-access/1\nallow a.example 80 for local\nallow a.example 81\n", 3),
        (b"absd-net-access/1\nallow a.example 80 in 10.0.0.1/8\n", 2),
        (b"absd-net-access/1\nallow a.example 80 in 10.0.0.0/4\n", 2),
        (b"absd-net-access/1\nallow 10.0.0.1 80 in 10.0.0.0/8\n", 2),
        (b"absd-net-access/1\nallow a.example 80 for service\n", 2),
        (b"absd-net-access/1\nallow a.example 80 in\n", 2),
        (b"absd-net-access/1\nconnections 5\n", 2),
        (b"absd-net-access/1\nconnections 1\nconnections 2\n", 3),
        (b"absd-net-access/1\nopens 65\n", 2),
        (b"absd-net-access/1\nlifetime-ms 60001\n", 2),
        (b"absd-net-access/1\nscope-ms 600001\n", 2),
        (b"absd-net-access/1\nbytes 0\n", 2),
        (b"absd-net-access/1\nbytes +5\n", 2),
        (b"absd-net-access/1\nresolver 0.0.0.0\n", 2),
        (b"absd-net-access/1\nresolver 10.0.2.2:0\n", 2),
        (b"absd-net-access/1\nresolver 10.0.2.2:\n", 2),
        (b"absd-net-access/1\nprivate-answers maybe\n", 2),
        (b"absd-net-access/1\nfirewall off\n", 2),
        (b"absd-net-access/1\nallow  a.example 80\n", 2),
        (b"absd-net-access/1\nallow a.example 80\t\n", 2),
    ] {
        assert_eq!(Policy::parse(bad), Err(PolicyError { line }), "{:?}", core::str::from_utf8(bad));
    }
    assert_eq!(Policy::parse(&[b'#'; MAX_POLICY_BYTES + 1]), Err(PolicyError { line: 0 }));
    assert_eq!(Policy::parse(b"\xffabsd"), Err(PolicyError { line: 0 }));
}

#[test]
fn review_numeric_looking_names_are_bad_lines() {
    for word in ["1.2.3.04", "0x7f.0.0.1", "2130706433", "-a-.example", "a-.example", "1.2.3.4.5", "host.123"] {
        let text = format!("absd-net-access/1\nallow {word} 80\n");
        assert_eq!(Policy::parse(text.as_bytes()), Err(PolicyError { line: 2 }), "{word}");
    }
    assert!(normalize_name("a-b.example").is_some());
}

#[test]
fn address_classes_follow_the_special_purpose_registry() {
    for ip in [[0, 1, 2, 3], [127, 0, 0, 1], [169, 254, 9, 9], [224, 0, 0, 1], [240, 0, 0, 1], [255, 255, 255, 255]] {
        assert!(never(ip), "{ip:?}");
    }
    for ip in [[10, 1, 1, 1], [100, 64, 0, 1], [172, 31, 0, 1], [192, 0, 0, 9], [192, 0, 2, 1], [192, 88, 99, 1],
        [192, 168, 1, 1], [198, 18, 0, 1], [198, 19, 255, 1], [198, 51, 100, 1], [203, 0, 113, 1]] {
        assert!(restricted(ip) && !never(ip), "{ip:?}");
    }
    for ip in [PUBLIC, [8, 8, 8, 8], [172, 32, 0, 1], [198, 20, 0, 1], [100, 128, 0, 1]] {
        assert!(!restricted(ip) && !never(ip), "{ip:?}");
    }
}

#[test]
fn resolve_then_open_binds_to_the_resolved_address() {
    let (mut broker, scope, mut fake) = setup();
    let answer = resolve(&mut broker, scope, &mut fake, "Fixture.Example.", &[PUBLIC]);
    let (h, body) = decode(&answer).unwrap();
    assert_eq!((h.op, h.status, body), (RESOLVE, 0, &PUBLIC[..]));
    let reply = open(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080);
    let (h, body) = decode(&reply).unwrap();
    assert_eq!(h.status, 0);
    assert_eq!(body, &[93, 184, 216, 34, 0x1f, 0x90]);
    assert_eq!(fake.granted, [(Address { ip: PUBLIC, port: 8080 }, 5000)]);
}

#[test]
fn policy_denials_are_typed_and_mint_nothing() {
    let (mut broker, scope, mut fake) = setup();
    resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC]);
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 22)), Some(Refusal::PortDenied));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "fixture.example", PUBLIC2, 8080)), Some(Refusal::NotResolved));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "other.example", PUBLIC, 8080)), Some(Refusal::HostDenied));
    assert_eq!(status(&resolve(&mut broker, scope, &mut fake, "other.example", &[])), Some(Refusal::HostDenied));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", [198, 51, 100, 8], 80)), Some(Refusal::HostDenied));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 8080)), Some(Refusal::PortDenied));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", [127, 0, 0, 1], 80)), Some(Refusal::AddressDenied));
    assert!(fake.granted.is_empty());
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 443)), None);
}

#[test]
fn rules_can_be_limited_to_a_context() {
    let text = b"absd-net-access/1\nallow 10.0.2.2 80 for local\nallow 10.0.2.3 80\n";
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let remote = broker.open_principal(Context::Remote);
    let local = broker.open_principal(Context::Local);
    let r = broker.begin(remote, policy(text), 0).unwrap();
    let l = broker.begin(local, policy(text), 0).unwrap();
    assert_eq!(status(&open(&mut broker, r, &mut fake, "", [10, 0, 2, 2], 80)), Some(Refusal::HostDenied));
    assert_eq!(status(&open(&mut broker, l, &mut fake, "", [10, 0, 2, 2], 80)), None);
    assert_eq!(status(&open(&mut broker, r, &mut fake, "", [10, 0, 2, 3], 80)), None);
}

#[test]
fn no_policy_denies_everything() {
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Local);
    let mut fake = Fake::default();
    let scope = broker.begin(who, Policy::deny_all(), 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"fixture.example");
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::NoPolicy));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 80)), Some(Refusal::NoPolicy));
    broker.end(scope, &mut fake);
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::Stale));
}

#[test]
fn answers_are_filtered_by_class_range_and_local_network() {
    let (mut broker, scope, mut fake) = setup();
    let r = resolve(&mut broker, scope, &mut fake, "fixture.example", &[[127, 0, 0, 1], [10, 0, 2, 2], [198, 18, 0, 1]]);
    assert_eq!(status(&r), Some(Refusal::AddressDenied));
    let r = resolve(&mut broker, scope, &mut fake, "fixture.example", &[[10, 0, 2, 2], PUBLIC]);
    assert_eq!(decode(&r).unwrap().1, &PUBLIC);
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "fixture.example", [10, 0, 2, 2], 8080)), Some(Refusal::NotResolved));
    // A named range admits private answers inside it and nothing outside it
    // (a forged public answer for that name cannot bind).
    let mut fake = Fake::default();
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let text = b"absd-net-access/1\nresolver 192.0.2.53\nallow fixture.example 8080 in 10.0.2.0/24\n";
    let scope = broker.begin(who, policy(text), 0).unwrap();
    let r = resolve(&mut broker, scope, &mut fake, "fixture.example", &[[10, 0, 2, 2], PUBLIC, [10, 0, 3, 1]]);
    assert_eq!(decode(&r).unwrap().1, &[10, 0, 2, 2]);
    // The issuer's own on-link network counts as private, even if public.
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(POLICY), 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"fixture.example");
    let Outcome::Resolve { scope, name, .. } = broker.request(scope, &frame, 0, true, &mut fake) else { panic!() };
    let r = broker.resolved(scope, &name, Ok((&[PUBLIC], 60_000)), 0, Some(([93, 184, 216, 0], 24)));
    assert_eq!(status(&r), Some(Refusal::AddressDenied));
    // private-answers yes opts every name in.
    let mut text = POLICY.to_vec();
    text.extend_from_slice(b"private-answers yes\n");
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(&text), 0).unwrap();
    assert_eq!(decode(&resolve(&mut broker, scope, &mut fake, "fixture.example", &[[10, 0, 2, 2]])).unwrap().1, &[10, 0, 2, 2]);
}

#[test]
fn expired_dns_results_bind_no_new_grant() {
    let (mut broker, scope, mut fake) = setup();
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 3_000, 0);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, 2_999)), None);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, 3_000)), Some(Refusal::NotResolved));
    // TTL 0: honoured as "do not reuse" (owner DNS ruling): one OPEN, then gone.
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 0, 4_000);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, 4_000)), None);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, 4_000)), Some(Refusal::NotResolved));
    // Unused, it waits only SINGLE_USE_MS for its one OPEN, never a cache lifetime.
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 0, 5_000);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, 5_000 + SINGLE_USE_MS)), Some(Refusal::NotResolved));
}

#[test]
fn ttl_is_capped_by_the_cache_lifetime_and_lookups_are_rate_limited() {
    // A day-long TTL binds for MAX_CACHE_MS at most (and never past the scope).
    let text = b"absd-net-access/1\nresolver 192.0.2.53\nallow fixture.example 8080\nconnections 4\nopens 64\nscope-ms 600000\nlookups 32\nlookup-rate 3\n";
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(text), 0).unwrap();
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 86_400_000, 0);
    let ok = open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, MAX_CACHE_MS - 1);
    assert_eq!(status(&ok), None);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080, MAX_CACHE_MS)), Some(Refusal::NotResolved));
    // lookup-rate 3 per minute per principal: the 4th within the window is refused,
    // also from another scope of the same principal; the window then frees it.
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 60_000, 10);
    resolve_at(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC], 60_000, 20);
    let other = broker.begin(who, policy(text), 30).unwrap();
    assert_eq!(status(&resolve_at(&mut broker, other, &mut fake, "fixture.example", &[PUBLIC], 60_000, 30)), Some(Refusal::Rate));
    assert_eq!(status(&resolve_at(&mut broker, other, &mut fake, "fixture.example", &[PUBLIC], 60_000, RATE_WINDOW_MS)), None);
    // Another principal has its own window.
    let next = broker.open_principal(Context::Remote);
    let theirs = broker.begin(next, policy(text), 30).unwrap();
    assert_eq!(status(&resolve_at(&mut broker, theirs, &mut fake, "fixture.example", &[PUBLIC], 60_000, 30)), None);
    assert_eq!(Policy::parse(b"absd-net-access/1\nlookup-rate 601\n"), Err(PolicyError { line: 2 }));
}

#[test]
fn lookup_budget_and_no_resolver() {
    let (mut broker, scope, mut fake) = setup();
    resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC]);
    resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC]);
    assert_eq!(status(&resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC])), Some(Refusal::Lookups));
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(b"absd-net-access/1\nallow fixture.example 80\n"), 0).unwrap();
    assert_eq!(status(&resolve(&mut broker, scope, &mut fake, "fixture.example", &[])), Some(Refusal::NoResolver));
}

#[test]
fn a_resolution_for_an_ended_scope_is_stale() {
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let mut fake = Fake::default();
    let first = broker.begin(who, policy(POLICY), 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"fixture.example");
    let Outcome::Resolve { scope, .. } = broker.request(first, &frame, 0, true, &mut fake) else { panic!() };
    broker.end(first, &mut fake);
    let second = broker.begin(who, policy(POLICY), 0).unwrap();
    assert_eq!(status(&broker.resolved(scope, "fixture.example", Ok((&[PUBLIC], 60_000)), 0, None)), Some(Refusal::Stale));
    assert_eq!(status(&open(&mut broker, second, &mut fake, "fixture.example", PUBLIC, 8080)), Some(Refusal::NotResolved));
    let Outcome::Resolve { scope, .. } = broker.request(second, &frame, 0, true, &mut fake) else { panic!() };
    let r = broker.resolved(scope, "fixture.example", Err(Some(3)), 0, None);
    assert_eq!(decode(&r).unwrap(), (Header { op: RESOLVE, status: Refusal::Resolve as u8, slot: 0, generation: 0 }, &[3u8][..]));
}

#[test]
fn concurrent_connections_and_engine_refusal() {
    let (mut broker, scope, mut fake) = setup();
    for _ in 0..2 {
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 80)), None);
    }
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 80)), Some(Refusal::Connections));
    broker.end(scope, &mut fake);
    assert_eq!(fake.revoked, 2);
    let (mut broker, scope, mut fake) = setup();
    fake.refuse = Some(S::Exhausted);
    let r = open(&mut broker, scope, &mut fake, "", LITERAL, 80);
    assert_eq!((status(&r), decode(&r).unwrap().1), (Some(Refusal::Engine), &[S::Exhausted.code()][..]));
}

#[test]
fn review_close_and_reopen_cannot_exceed_scope_totals() {
    let (mut broker, scope, mut fake) = setup();
    // opens 4, bytes 4096 for the whole scope, whatever is closed between.
    let mut opened_count = 0;
    let mut moved = 0;
    for _ in 0..20 {
        let r = open(&mut broker, scope, &mut fake, "", LITERAL, 80);
        let (h, _) = decode(&r).unwrap();
        if h.status != 0 {
            assert!(matches!(Refusal::decode(h.status), Some(Refusal::Opens | Refusal::Bytes)), "{h:?}");
            continue;
        }
        opened_count += 1;
        for _ in 0..2 {
            if status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::WRITE, 1024, &[7; 1024]), 0)).is_none() {
                moved += 1024;
            }
        }
        assert_eq!(close(&mut broker, scope, &mut fake, h), None);
    }
    assert!(opened_count <= 4, "{opened_count}");
    assert!(moved <= 4096, "{moved}");
    assert_eq!(fake.written.len(), moved);
}

#[test]
fn review_lifetime_expiry_then_reopen_ends_with_the_scope() {
    let (mut broker, scope, mut fake) = setup();
    // lifetime-ms 5000, scope-ms 20000, opens 4.
    let mut live_until = 0;
    for t in 0..10u64 {
        broker.expire(t * 5000, &mut fake);
        if status(&open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, t * 5000)).is_none() {
            live_until = t * 5000;
        }
    }
    assert!(live_until < 20_000, "{live_until}");
    assert!(fake.granted.iter().all(|&(_, lifetime)| lifetime <= 5000));
    broker.expire(20_000, &mut fake);
    assert!(!broker.active());
    // Past the scope's end, everything is refused (grants were revoked).
    let r = open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, 20_000);
    assert_eq!(status(&r), Some(Refusal::Expired));
}

#[test]
fn a_grant_ended_by_its_lifetime_is_refused_as_expired_not_stale() {
    // test host m54fix-4: the issuer's step expires grants before it serves the
    // channel, so a READ just after the lifetime found no grant and the
    // client was told "stale grant", hiding why it ended.
    let (mut broker, scope, mut fake) = setup();
    let h = opened(&mut broker, scope, &mut fake);
    broker.expire(5000, &mut fake);
    assert!(!broker.active());
    let read = inner(stream::READ, 1024, &[]);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &read, 5000)), Some(Refusal::Expired));
    assert_eq!(close(&mut broker, scope, &mut fake, h), Some(Refusal::Expired));
    // A generation this scope never held is still stale.
    let other = Header { generation: h.generation.wrapping_add(100), ..h };
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, other, &read, 5000)), Some(Refusal::Stale));
    // So is one revoked by a fence (not a lifetime).
    let h2 = opened(&mut broker, scope, &mut fake);
    broker.fence(&mut fake);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h2, &read, 5000)), Some(Refusal::Stale));
}

#[test]
fn every_expiry_path_lapses_the_grant() {
    let read = inner(stream::READ, 1024, &[]);
    // The request itself finds the lifetime over (no expire pass first).
    let (mut broker, scope, mut fake) = setup();
    let h = opened(&mut broker, scope, &mut fake);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &read, 5000)), Some(Refusal::Expired));
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &read, 5001)), Some(Refusal::Expired));
    // The scope's end, in an expire pass (lifetime 5000 clipped to the
    // scope's last 3000 ms).
    let (mut broker, scope, mut fake) = setup();
    let h = decode(&open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, 17_000)).unwrap().0;
    broker.expire(20_000, &mut fake);
    assert_eq!(close(&mut broker, scope, &mut fake, h), Some(Refusal::Expired));
    // The scope's end, found by the request itself.
    let (mut broker, scope, mut fake) = setup();
    let h = decode(&open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, 17_000)).unwrap().0;
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &read, 20_000)), Some(Refusal::Expired));
    assert!(!broker.active());
    assert_eq!(close(&mut broker, scope, &mut fake, h), Some(Refusal::Expired));
}

#[test]
fn a_grant_never_outlives_its_scope() {
    let (mut broker, scope, mut fake) = setup();
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, 17_000)), None);
    assert_eq!(fake.granted[0].1, 3000);
    assert_eq!(status(&open_at(&mut broker, scope, &mut fake, "", LITERAL, 80, 19_500)), Some(Refusal::Expired));
}

#[test]
fn quotas_reserve_capacity_and_share_it_fairly() {
    let open_policy = b"absd-net-access/1\nallow 198.51.100.7 80\nconnections 4\nopens 64\n";
    let mut broker = Broker::new(Limits { capacity: 6, per_principal: 4, scopes: 2 });
    let mut fake = Fake::default();
    let a = broker.open_principal(Context::Remote);
    let b = broker.open_principal(Context::Remote);
    let c = broker.open_principal(Context::Local);
    let a1 = broker.begin(a, policy(open_policy), 0).unwrap();
    let a2 = broker.begin(a, policy(open_policy), 0).unwrap();
    assert!(broker.begin(a, policy(open_policy), 0).is_none(), "scope limit per principal");
    // Alone, A may take its own quota (4), never the whole capacity.
    for _ in 0..4 {
        assert_eq!(status(&open(&mut broker, a1, &mut fake, "", LITERAL, 80)), None);
    }
    assert_eq!(status(&open(&mut broker, a2, &mut fake, "", LITERAL, 80)), Some(Refusal::Quota));
    // B and C arrive: shares are 6/3 = 2; A, above its share, gets nothing new.
    let b1 = broker.begin(b, policy(open_policy), 0).unwrap();
    let c1 = broker.begin(c, policy(open_policy), 0).unwrap();
    assert_eq!(status(&open(&mut broker, b1, &mut fake, "", LITERAL, 80)), None);
    assert_eq!(status(&open(&mut broker, c1, &mut fake, "", LITERAL, 80)), None);
    // Capacity (6) is now full: nobody gets more; the reserve stays free.
    assert_eq!(status(&open(&mut broker, b1, &mut fake, "", LITERAL, 80)), Some(Refusal::Quota));
    assert_eq!(broker.total(), 6);
    // A's holdings drain (lifetime); then B can reach its share.
    broker.expire(30_000, &mut fake);
    assert_eq!(broker.total(), 0);
    for _ in 0..2 {
        assert_eq!(status(&open_at(&mut broker, b1, &mut fake, "", LITERAL, 80, 30_000)), None);
    }
    assert_eq!(status(&open_at(&mut broker, b1, &mut fake, "", LITERAL, 80, 30_000)), Some(Refusal::Quota));
}

#[test]
fn principal_totals_span_commands() {
    // Each command may open 4 and move 4 KiB; the session may open 6 and
    // move 6 KiB in all, however many commands it starts one after another.
    let text = b"absd-net-access/1\nresolver 192.0.2.53\nallow fixture.example 8080\nallow 198.51.100.7 80\nopens 4\nbytes 4096\nlookups 2\nprincipal-opens 6\nprincipal-bytes 6144\nprincipal-lookups 3\n";
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let (mut opens, mut moved, mut lookups) = (0, 0, 0);
    for _ in 0..5 {
        let scope = broker.begin(who, policy(text), 0).unwrap();
        for _ in 0..2 {
            if status(&resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC])).is_none() {
                lookups += 1;
            }
        }
        for _ in 0..4 {
            let r = open(&mut broker, scope, &mut fake, "", LITERAL, 80);
            let (h, _) = decode(&r).unwrap();
            if h.status != 0 {
                continue;
            }
            opens += 1;
            if status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::WRITE, 1024, &[1; 1024]), 0)).is_none() {
                moved += 1024;
            }
            close(&mut broker, scope, &mut fake, h);
        }
        broker.end(scope, &mut fake);
    }
    assert_eq!((opens, moved, lookups), (6, 6144, 3));
    // Another principal is unaffected.
    let other = broker.open_principal(Context::Remote);
    let scope = broker.begin(other, policy(text), 0).unwrap();
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 80)), None);
}

#[test]
fn stale_grants_after_close_end_principal_close_and_fence() {
    let (mut broker, scope, mut fake) = setup();
    let h = opened(&mut broker, scope, &mut fake);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::CONNECT, 0, &[]), 0)), None);
    assert_eq!(close(&mut broker, scope, &mut fake, h), None);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    let h = opened(&mut broker, scope, &mut fake);
    let forged = Header { generation: h.generation + 100, ..h };
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, forged, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    // Fence: grants revoked, resolutions forgotten even with no grant live.
    resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC]);
    broker.fence(&mut fake);
    assert!(!broker.active() && !broker.holds_state());
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080)), Some(Refusal::NotResolved));
    // A grant of one scope is not usable from another of the same principal.
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Remote);
    let one = broker.begin(who, policy(POLICY), 0).unwrap();
    let two = broker.begin(who, policy(POLICY), 0).unwrap();
    let h = opened(&mut broker, one, &mut fake);
    assert_eq!(status(&stream_req(&mut broker, two, &mut fake, h, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    // Logout: the principal and every scope key go stale; a reused index is fenced.
    let revoked = fake.revoked;
    broker.close_principal(who, &mut fake);
    assert_eq!(fake.revoked, revoked + 1);
    let next = broker.open_principal(Context::Remote);
    let reused = broker.begin(next, policy(POLICY), 0).unwrap();
    assert_eq!(status(&stream_req(&mut broker, one, &mut fake, h, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    assert_eq!(status(&stream_req(&mut broker, reused, &mut fake, h, &inner(stream::STATUS, 0, &[]), 0)), Some(Refusal::Stale));
    assert!(broker.begin(who, policy(POLICY), 0).is_none());
}

#[test]
fn review_resolutions_do_not_survive_a_fence_without_grants() {
    let (mut broker, scope, mut fake) = setup();
    resolve(&mut broker, scope, &mut fake, "fixture.example", &[PUBLIC]);
    assert!(!broker.active() && broker.holds_state());
    broker.fence(&mut fake);
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "fixture.example", PUBLIC, 8080)), Some(Refusal::NotResolved));
}

#[test]
fn admission_loss_refuses_new_authority() {
    let (mut broker, scope, mut fake) = setup();
    let frame = encode(header(OPEN, 0, 0), &open_payload("", LITERAL, 80));
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, false, &mut fake))), Some(Refusal::Unavailable));
}

#[test]
fn byte_total_bounds_reads_and_writes_without_effect() {
    let (mut broker, scope, mut fake) = setup();
    let h = opened(&mut broker, scope, &mut fake);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::WRITE, 1000, &[7; 1000]), 0)), None);
    fake.pending = vec![1; 4000];
    for _ in 0..3 {
        assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::READ, 1024, &[]), 0)), None);
    }
    let before = fake.written.len();
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::WRITE, 25, &[7; 25]), 0)), Some(Refusal::Bytes));
    assert_eq!(fake.written.len(), before);
    let body = decode(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::READ, 1024, &[]), 0)).unwrap().1.to_vec();
    assert_eq!(u16::from_be_bytes([body[10], body[11]]), 24);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &inner(stream::READ, 1024, &[]), 0)), Some(Refusal::Bytes));
    // The total spans grants: a fresh grant in the same scope gets nothing.
    assert_eq!(close(&mut broker, scope, &mut fake, h), None);
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "", LITERAL, 80)), Some(Refusal::Bytes));
}

#[test]
fn malformed_requests_are_refused_and_echo_the_op() {
    let (mut broker, scope, mut fake) = setup();
    let good = encode(header(OPEN, 0, 0), &open_payload("", LITERAL, 80));
    let mut cases: Vec<Vec<u8>> = vec![vec![], vec![VERSION], good[..11].to_vec()];
    for (at, value) in [(0, 1u8), (2, 1), (3, 4)] {
        let mut bad = good.clone();
        bad[at] = value;
        cases.push(bad);
    }
    let mut short_length = good.clone();
    short_length[11] -= 1;
    cases.push(short_length);
    cases.push(encode(header(9, 0, 0), &[]));
    cases.push(encode(header(OPEN, 1, 0), &open_payload("", LITERAL, 80)));
    cases.push(encode(header(OPEN, 0, 0), &open_payload("", LITERAL, 0)));
    cases.push(encode(header(OPEN, 0, 0), &[0, 80, 198, 51, 100, 7, 5, b'a']));
    cases.push(encode(header(OPEN, 0, 0), &open_payload("Fixture.example", [1, 2, 3, 4], 8080)));
    cases.push(encode(header(RESOLVE, 0, 0), b"bad name"));
    cases.push(encode(header(RESOLVE, 0, 0), &[0xff]));
    cases.push(encode(header(CLOSE, 0, 0), &[1]));
    let mut too_long = encode(header(STREAM, 0, 0), &[0; MAX_FRAME - HEADER]);
    too_long.push(0);
    cases.push(too_long);
    for case in cases {
        let r = reply_of(broker.request(scope, &case, 0, true, &mut fake));
        let (h, _) = decode(&r).unwrap();
        assert_eq!(h.status, Refusal::Malformed as u8, "{case:?}");
        assert_eq!(h.op, case.get(1).copied().unwrap_or(0));
    }
    let h = opened(&mut broker, scope, &mut fake);
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &[1, 2, 3], 0)), Some(Refusal::Malformed));
    // A frame naming another peer is refused by the broker itself (N1).
    let mut other = inner(stream::STATUS, 0, &[]);
    other[7] = 8;
    assert_eq!(status(&stream_req(&mut broker, scope, &mut fake, h, &other, 0)), Some(Refusal::HostDenied));
    assert_eq!(fake.granted.len(), 1);
}

/// A pipe whose far end is a broker: the requester's whole client path.
struct Loop {
    broker: Rc<RefCell<(Broker<Ep>, ScopeKey, Fake)>>,
    inbox: Vec<u8>,
    outbox: VecDeque<u8>,
    clock: Rc<RefCell<u64>>,
}
impl Pipe for Loop {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        let n = buffer.len().min(self.outbox.len());
        if n == 0 {
            return Ok(None);
        }
        for b in &mut buffer[..n] {
            *b = self.outbox.pop_front().unwrap();
        }
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        self.inbox.extend_from_slice(buffer);
        if self.inbox.len() >= 2 {
            let length = u16::from_be_bytes([self.inbox[0], self.inbox[1]]) as usize;
            if self.inbox.len() == 2 + length {
                let frame: Vec<u8> = self.inbox.drain(..).skip(2).collect();
                let mut state = self.broker.borrow_mut();
                let (broker, scope, fake) = &mut *state;
                let now = *self.clock.borrow();
                let reply = match broker.request(*scope, &frame, now, true, fake) {
                    Outcome::Reply(r) => r,
                    Outcome::Resolve { scope, name, .. } => broker.resolved(scope, &name, Ok((&[PUBLIC], 60_000)), now, None),
                };
                self.outbox.extend((reply.len() as u16).to_be_bytes());
                self.outbox.extend(reply);
            }
        }
        Ok(Some(buffer.len()))
    }
    fn now_ms(&self) -> u64 {
        let mut clock = self.clock.borrow_mut();
        *clock += 1;
        *clock
    }
}

#[test]
fn client_resolves_opens_exchanges_and_closes() {
    let (broker, scope, mut fake) = setup();
    fake.pending = b"HTTP/1.0 200 OK\r\n\r\nhello".to_vec();
    let state = Rc::new(RefCell::new((broker, scope, fake)));
    let pipe = Loop { broker: state.clone(), inbox: Vec::new(), outbox: VecDeque::new(), clock: Rc::new(RefCell::new(0)) };
    let mut client = Client::new(pipe, |_| {});
    assert_eq!(client.open(Some("fixture.example"), Address { ip: PUBLIC, port: 8080 }), Err(Error::Refused(Refusal::NotResolved, 0)));
    let addresses = client.resolve("fixture.example").unwrap();
    assert_eq!(addresses, [PUBLIC]);
    let c = client.open(Some("fixture.example"), Address { ip: addresses[0], port: 8080 }).unwrap();
    let deadline = client.now_ms() + 1000;
    client.connect(&c, deadline).unwrap();
    assert_eq!(client.write(&c, b"GET / HTTP/1.0\r\n\r\n").unwrap(), 18);
    let mut body = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match client.read(&c, &mut buf) {
            Ok(n) => body.extend_from_slice(&buf[..n]),
            Err(Error::Stream(S::Eof)) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert_eq!(body, b"HTTP/1.0 200 OK\r\n\r\nhello");
    client.close(&c).unwrap();
    assert_eq!(client.read(&c, &mut buf), Err(Error::Refused(Refusal::Stale, 0)));
    let (_, _, fake) = &*state.borrow();
    assert_eq!(fake.written, b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(fake.revoked, 1);
}

struct Preloaded(VecDeque<u8>, u64);
impl Pipe for Preloaded {
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64> {
        let n = buffer.len().min(self.0.len()).min(3);
        if n == 0 {
            return Ok(None);
        }
        for b in &mut buffer[..n] {
            *b = self.0.pop_front().unwrap();
        }
        Ok(Some(n))
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64> {
        Ok(Some(buffer.len()))
    }
    fn now_ms(&self) -> u64 {
        self.1
    }
}

#[test]
fn attach_skips_everything_before_the_scope_hello() {
    let framed = |f: Vec<u8>| {
        let mut v = (f.len() as u16).to_be_bytes().to_vec();
        v.extend(f);
        v
    };
    let mut bytes = Vec::new();
    // An earlier command's unread OPEN reply, and one with a nonzero status.
    bytes.extend(framed(encode(header(OPEN, 2, 7), &[10, 0, 2, 2, 0, 80])));
    bytes.extend(framed(refusal(OPEN, Refusal::Quota, None)));
    bytes.extend(framed(encode(header(HELLO, 0, 0), &[])));
    let rest = framed(encode(header(OPEN, 1, 9), &[10, 0, 2, 2, 0, 80]));
    bytes.extend(rest.clone());
    let client = Client::attach(Preloaded(bytes.into_iter().collect(), 0), |_| {}, 1000).unwrap();
    assert_eq!(client.pipe.0.iter().copied().collect::<Vec<_>>(), rest, "nothing past HELLO consumed");
    // A HELLO with a payload is not a HELLO; without one, attach times out.
    let mut bad = framed(encode(header(HELLO, 0, 0), &[1]));
    bad.extend(framed(encode(header(OPEN, 1, 9), &[])));
    struct Clock(Preloaded);
    impl Pipe for Clock {
        fn read(&mut self, b: &mut [u8]) -> Result<Option<usize>, i64> {
            self.0.1 += 10;
            self.0.read(b)
        }
        fn write(&mut self, b: &[u8]) -> Result<Option<usize>, i64> {
            self.0.write(b)
        }
        fn now_ms(&self) -> u64 {
            self.0.1
        }
    }
    assert_eq!(Client::attach(Clock(Preloaded(bad.into_iter().collect(), 0)), |_| {}, 100).err(), Some(Error::Channel(-110)));
    // An impossible length is a channel failure, not a hang.
    assert_eq!(Client::attach(Preloaded(vec![0, 3, 0, 0, 0].into_iter().collect(), 0), |_| {}, 100).err(), Some(Error::Channel(-22)));
}

/// Model the existing timed read: one call wakes for ready bytes (or EOF),
/// otherwise expires at the supplied tick budget.
struct DelayedReply {
    bytes: VecDeque<u8>,
    now: u64,
    ready: u64,
    body_ready: Option<u64>,
    read_chunks: VecDeque<usize>,
    waits: Vec<u64>,
    empty: usize,
    written: Vec<u8>,
}

impl DelayedReply {
    fn from_frame(frame: Vec<u8>, ready: u64) -> Self {
        let mut bytes = VecDeque::from((frame.len() as u16).to_be_bytes().to_vec());
        bytes.extend(frame);
        Self {
            bytes,
            now: 0,
            ready,
            body_ready: None,
            read_chunks: VecDeque::new(),
            waits: Vec::new(),
            empty: 0,
            written: Vec::new(),
        }
    }

    fn timed(&mut self, out: &mut [u8], budget: u64) -> Result<Option<usize>, i64> {
        if self.now < self.ready {
            self.now = self.ready.min(self.now + budget);
            if self.now < self.ready {
                self.empty += 1;
                return Ok(None);
            }
        }
        let n = out.len().min(self.bytes.len()).min(self.read_chunks.pop_front().unwrap_or(usize::MAX));
        for byte in &mut out[..n] {
            *byte = self.bytes.pop_front().unwrap();
        }
        if let Some(body_ready) = self.body_ready.take() {
            self.ready = body_ready;
        }
        Ok(Some(n))
    }
}

impl Pipe for DelayedReply {
    fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
        self.timed(out, 1)
    }

    fn read_reply(&mut self, out: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
        self.waits.push(remaining_ms);
        self.timed(out, remaining_ms)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<Option<usize>, i64> {
        self.written.extend_from_slice(bytes);
        Ok(Some(bytes.len()))
    }

    fn now_ms(&self) -> u64 {
        self.now
    }
}

struct RequestWrites {
    reply: DelayedReply,
    offers: Vec<Vec<u8>>,
    outcomes: VecDeque<Result<Option<usize>, i64>>,
    write_ms: u64,
}

impl RequestWrites {
    fn new(reply: Vec<u8>) -> Self {
        Self {
            reply: DelayedReply::from_frame(reply, 0),
            offers: Vec::new(),
            outcomes: VecDeque::new(),
            write_ms: 0,
        }
    }
}

impl Pipe for RequestWrites {
    fn read(&mut self, bytes: &mut [u8]) -> Result<Option<usize>, i64> {
        self.reply.read(bytes)
    }

    fn read_reply(&mut self, bytes: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
        self.reply.read_reply(bytes, remaining_ms)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<Option<usize>, i64> {
        self.offers.push(bytes.to_vec());
        self.reply.now += self.write_ms;
        let n = self.outcomes.pop_front().unwrap_or(Ok(Some(bytes.len())))?.map(|n| n.min(bytes.len()));
        if let Some(n) = n {
            self.reply.written.extend_from_slice(&bytes[..n]);
        }
        Ok(n)
    }

    fn now_ms(&self) -> u64 {
        self.reply.now
    }
}

fn with_frame_length(request: &[u8]) -> Vec<u8> {
    [(request.len() as u16).to_be_bytes().as_slice(), request].concat()
}

#[test]
fn appnet_request_small_read_uses_one_exact_wire_write() {
    let connection = Connection { slot: 2, generation: 4, peer: Address { ip: LITERAL, port: 80 } };
    let stream = header(STREAM, connection.slot, connection.generation);
    let answer = encode(stream, &inner(stream::READ, 3, b"abc"));
    let mut client = Client::new(RequestWrites::new(answer), |_| {});
    let mut output = [0; stream::MAX_IO];
    assert_eq!(client.read(&connection, &mut output), Ok(3));
    assert_eq!(&output[..3], b"abc");
    let expected = with_frame_length(&encode(stream, &inner(stream::READ, stream::MAX_IO as u16, &[])));
    assert_eq!(client.pipe.reply.written, expected);
    assert_eq!(client.pipe.offers.iter().map(Vec::len).collect::<Vec<_>>(), [expected.len()]);
}

#[test]
fn appnet_request_large_write_preserves_transfer_boundary() {
    let connection = Connection { slot: 2, generation: 4, peer: Address { ip: LITERAL, port: 80 } };
    let stream = header(STREAM, connection.slot, connection.generation);
    let boundary = CHANNEL_TRANSFER_BYTES - 2 - 2 * HEADER;
    for size in [boundary, boundary + 1, stream::MAX_IO] {
        let bytes = vec![0x6b; size];
        let answer = encode(stream, &inner(stream::WRITE, size as u16, &[]));
        let mut client = Client::new(RequestWrites::new(answer), |_| {});
        assert_eq!(client.write(&connection, &bytes), Ok(size));
        let expected = with_frame_length(&encode(stream, &inner(stream::WRITE, size as u16, &bytes)));
        assert_eq!(client.pipe.reply.written, expected);
        assert_eq!(client.pipe.offers.iter().map(Vec::len).collect::<Vec<_>>(),
                   expected.chunks(CHANNEL_TRANSFER_BYTES).map(<[u8]>::len).collect::<Vec<_>>());
    }
}

#[test]
fn appnet_request_partial_prefix_and_idle_write_keep_exact_offset() {
    let answer = encode(header(RESOLVE, 0, 0), &PUBLIC);
    let mut pipe = RequestWrites::new(answer);
    pipe.outcomes.extend([Ok(Some(1)), Ok(None), Ok(Some(2))]);
    let mut client = Client::new(pipe, |_| {});
    assert_eq!(client.resolve("fixture.example"), Ok(vec![PUBLIC]));
    let expected = with_frame_length(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
    assert_eq!(client.pipe.reply.written, expected);
    assert_eq!(client.pipe.offers, [&expected[..], &expected[1..], &expected[1..], &expected[3..]]);
}

#[test]
fn appnet_request_write_timeout_or_closed_pipe_retires_client() {
    for terminal in [Ok(None), Err(-32)] {
        let mut pipe = RequestWrites::new(encode(header(RESOLVE, 0, 0), &PUBLIC));
        pipe.outcomes.extend([Ok(Some(1)), terminal]);
        pipe.write_ms = RESOLVE_MS / 2;
        let mut client = Client::new(pipe, |_| {});
        assert_eq!(
            client.resolve("fixture.example"),
            Err(Error::Channel(terminal.err().unwrap_or(-110))),
        );
        assert_eq!(client.resolve("fixture.example"), Err(Error::Channel(-32)));
        let expected = with_frame_length(&encode(header(RESOLVE, 0, 0), b"fixture.example"));
        assert_eq!(client.pipe.reply.written, expected[..1]);
        assert_eq!(client.pipe.offers, [&expected[..], &expected[1..]]);
        assert!(client.pipe.reply.waits.is_empty());
    }
}

#[test]
fn appnet_transaction_changes_leave_legacy_datagram_framing_unchanged() {
    let mut request = vec![0x6b; 270];
    request[..4].copy_from_slice(&[d::VERSION, 1, 0, 0]);
    let mut pipe = RequestWrites::new(vec![d::VERSION, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    pipe.reply.bytes.push_back(0x31);
    let mut reply = [0; d::MAX_MESSAGE];
    assert_eq!(d::channel::transact(&mut pipe, &request, &mut reply, 10), Ok(12));
    let expected = with_frame_length(&request);
    assert_eq!(pipe.reply.written, expected);
    assert_eq!(pipe.offers, [&expected[..2], &expected[2..258], &expected[258..]]);
    assert!(pipe.reply.waits.is_empty());
    assert_eq!(pipe.reply.bytes, [0x31]);
}

#[test]
fn appnet_reply_ready_frames_save_the_prefix_read() {
    let connection = Connection { slot: 2, generation: 4, peer: Address { ip: LITERAL, port: 80 } };
    let stream = header(STREAM, connection.slot, connection.generation);
    let mut reads = [0; 2];
    for (size, count) in [3, stream::MAX_IO].into_iter().zip(&mut reads) {
        let payload = vec![0x6b; size];
        let answer = encode(stream, &inner(stream::READ, size as u16, &payload));
        let mut client = Client::new(DelayedReply::from_frame(answer, 0), |_| {});
        let mut out = [0; stream::MAX_IO];
        assert_eq!(client.read(&connection, &mut out), Ok(size));
        assert_eq!(&out[..size], payload);
        *count = client.pipe.waits.len();
        assert!(client.pipe.bytes.is_empty());
    }
    assert_eq!(reads, [1, 2]);
}

#[test]
fn appnet_reply_accepts_split_prefix_and_short_body_reads() {
    let answer = encode(header(RESOLVE, 0, 0), &PUBLIC);
    let mut pipe = DelayedReply::from_frame(answer, 0);
    pipe.read_chunks.extend([1, 4, 2]);
    let mut client = Client::new(pipe, |_| {});
    assert_eq!(client.resolve("fixture.example"), Ok(vec![PUBLIC]));
    assert_eq!(client.pipe.empty, 0);
    assert!(client.pipe.bytes.is_empty());
}

#[test]
fn appnet_reply_rejects_surplus_bytes_in_the_initial_read_and_fences() {
    let answer = encode(header(RESOLVE, 0, 0), &PUBLIC);
    let mut pipe = DelayedReply::from_frame(answer, 0);
    pipe.bytes.push_back(0x31);
    let mut client = Client::new(pipe, |_| {});
    assert_eq!(client.resolve("fixture.example"), Err(Error::Channel(-22)));
    let written = client.pipe.written.len();
    assert_eq!(client.resolve("fixture.example"), Err(Error::Channel(-32)));
    assert_eq!(client.pipe.written.len(), written);
}

#[test]
fn appnet_reply_buffered_at_expiry_is_not_accepted() {
    let answer = encode(header(RESOLVE, 0, 0), &PUBLIC);
    let mut client = Client::new(DelayedReply::from_frame(answer, RESOLVE_MS), |_| {});
    assert_eq!(client.resolve("fixture.example"), Err(Error::Channel(-110)));
    assert_eq!(client.resolve("fixture.example"), Err(Error::Channel(-32)));
}

#[test]
fn delayed_client_reply_waits_without_empty_reads() {
    let answer = encode(header(RESOLVE, 0, 0), &[10, 0, 2, 2]);
    let mut client = Client::new(DelayedReply::from_frame(answer, 9), |_| {});
    assert_eq!(client.resolve("fetch.example").unwrap(), [[10, 0, 2, 2]]);
    assert_eq!(client.pipe.empty, 0);
    assert_eq!(client.pipe.waits, [RESOLVE_MS]);
    let written = &client.pipe.written;
    assert_eq!(u16::from_be_bytes([written[0], written[1]]) as usize, written.len() - 2);
    let (sent, body) = decode(&written[2..]).unwrap();
    assert_eq!(sent.op, RESOLVE);
    assert_eq!(body, b"fetch.example");
}

#[test]
fn delayed_scope_hello_waits_without_empty_reads_and_refuses_at_deadline() {
    let hello = encode(header(HELLO, 0, 0), &[]);
    let client = Client::attach(DelayedReply::from_frame(hello.clone(), 9), |_| {}, 10).unwrap();
    assert_eq!(client.pipe.empty, 0);
    assert_eq!(client.pipe.waits, [10, 1]);
    assert_eq!(Client::attach(DelayedReply::from_frame(hello, 10), |_| {}, 10).err(), Some(Error::Channel(-110)));
}

#[test]
fn reply_at_transaction_deadline_fences_the_channel() {
    let answer = encode(header(RESOLVE, 0, 0), &[10, 0, 2, 2]);
    let mut pipe = DelayedReply::from_frame(answer, 0);
    pipe.body_ready = Some(RESOLVE_MS);
    pipe.read_chunks.push_back(2);
    let mut client = Client::new(pipe, |_| {});
    assert_eq!(client.resolve("fetch.example").err(), Some(Error::Channel(-110)));
    assert_eq!(client.pipe.waits, [RESOLVE_MS, RESOLVE_MS]);
    let sent = client.pipe.written.len();
    assert_eq!(client.resolve("fetch.example").err(), Some(Error::Channel(-32)));
    assert_eq!(client.pipe.written.len(), sent);
}

#[test]
fn stalled_client_reply_spends_one_wait_budget() {
    let answer = encode(header(RESOLVE, 0, 0), &[10, 0, 2, 2]);
    let mut client = Client::new(DelayedReply::from_frame(answer, RESOLVE_MS + 1), |_| {});
    assert_eq!(client.resolve("fetch.example").err(), Some(Error::Channel(-110)));
    assert_eq!(client.pipe.waits, [RESOLVE_MS]);
    assert_eq!(client.pipe.empty, 1);
}

#[test]
fn hello_timeout_never_sleeps_after_expiry() {
    let hello = encode(header(HELLO, 0, 0), &[]);
    let pipe = DelayedReply::from_frame(hello, 11);
    let result = Client::attach(pipe, |_| panic!("slept after the clock reached the deadline"), 10);
    assert_eq!(result.err(), Some(Error::Channel(-110)));
}

mod independent_final_bucket {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    const REQUEST_NAME: &str = "fetch.example";

    struct LastBucket {
        frame: Vec<u8>,
        offset: usize,
        now: u64,
        resolve: bool,
        written: usize,
        body_ready: Rc<Cell<bool>>,
        late_body: bool,
    }

    impl LastBucket {
        fn new(op: u8, body_ready: Rc<Cell<bool>>) -> Self {
            let body = if op == RESOLVE { &[10, 0, 2, 2][..] } else { &[][..] };
            let message = encode(header(op, 0, 0), body);
            let mut frame = (message.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&message);
            Self { frame, offset: 0, now: 99, resolve: op == RESOLVE, written: 0, body_ready, late_body: false }
        }

        fn transfer(&mut self, out: &mut [u8], pending: bool) -> Result<usize, i64> {
            if self.offset >= 2 && !self.body_ready.replace(true) && !pending {
                // The poll observed an empty pipe. The writer publishes immediately
                // after that observation, still before the next delivered PIT tick.
                return Err(-11);
            }
            if self.late_body && self.offset >= 2 {
                self.now += 1;
            }
            let available = if self.offset < 2 { 2 - self.offset } else { self.frame.len() - self.offset };
            let n = out.len().min(available);
            out[..n].copy_from_slice(&self.frame[self.offset..self.offset + n]);
            self.offset += n;
            Ok(n)
        }
    }

    impl Pipe for LastBucket {
        fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
            // The old timed operation can wait for the write in the same tick.
            self.transfer(out, true).map(Some)
        }

        fn read_reply(&mut self, out: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
            assert_eq!(remaining_ms, 1);
            crate::datagram::channel::read_reply_with_budget(out, remaining_ms, |bytes, ticks| {
                assert_eq!(ticks, 1);
                self.transfer(bytes, true)
            })
        }

        fn write(&mut self, bytes: &[u8]) -> Result<Option<usize>, i64> {
            assert!(self.resolve);
            let request_len = 2 + HEADER + REQUEST_NAME.len();
            self.written += bytes.len();
            assert!(self.written <= request_len);
            if self.written == request_len {
                self.now += RESOLVE_MS - 1;
            }
            Ok(Some(bytes.len()))
        }

        fn now_ms(&self) -> u64 {
            self.now
        }
    }

    #[test]
    fn accepts_hello_arriving_after_idle_observation_in_same_final_millisecond() {
        let ready = Rc::new(Cell::new(false));
        let result = Client::attach(LastBucket::new(HELLO, ready.clone()), |_| {}, 1);
        assert!(ready.get(), "ordinary producer published before the next tick");
        assert_eq!(result.as_ref().map(Client::now_ms).map_err(|e| *e), Ok(99));
    }

    #[test]
    fn accepts_transaction_body_arriving_after_idle_observation_in_same_final_millisecond() {
        let ready = Rc::new(Cell::new(false));
        let mut client = Client::new(LastBucket::new(RESOLVE, ready.clone()), |_| {});
        let result = client.resolve(REQUEST_NAME);
        assert!(ready.get(), "ordinary producer published before the next tick");
        assert_eq!(client.now_ms(), 99 + RESOLVE_MS - 1);
        assert_eq!(result, Ok(vec![[10, 0, 2, 2]]));
    }

    #[test]
    fn refuses_completed_frame_seen_at_expiry() {
        let ready = Rc::new(Cell::new(true));
        let mut hello = LastBucket::new(HELLO, ready.clone());
        hello.late_body = true;
        assert_eq!(Client::attach(hello, |_| {}, 1).err(), Some(Error::Channel(-110)));

        let mut pipe = LastBucket::new(RESOLVE, ready);
        pipe.late_body = true;
        let mut client = Client::new(pipe, |_| {});
        assert_eq!(client.resolve(REQUEST_NAME).err(), Some(Error::Channel(-110)));
        assert_eq!(client.now_ms(), 99 + RESOLVE_MS);
    }
}

// ---- the interactive default and the `any` rule (slice 2a) ----

/// RESOLVE answered with `answer`, whatever resolver the policy names.
fn lookup(broker: &mut Broker<Ep>, scope: ScopeKey, fake: &mut Fake, name: &str, answer: &[[u8; 4]]) -> Vec<u8> {
    let frame = encode(header(RESOLVE, 0, 0), name.as_bytes());
    match broker.request(scope, &frame, 0, true, fake) {
        Outcome::Resolve { scope, name: asked, .. } => broker.resolved(scope, &asked, Ok((answer, 60_000)), 0, Some(([10, 0, 2, 0], 24))),
        Outcome::Reply(bytes) => bytes,
    }
}

fn default_policy() -> Policy {
    policy(interactive_default(Some(QEMU_USER_RESOLVER)).as_bytes())
}

#[test]
fn interactive_default_is_ports_80_and_443_of_any_public_name_for_operator_sessions() {
    let p = default_policy();
    assert!(p.installed());
    assert_eq!(p.resolver(), Some(Address { ip: [10, 0, 2, 3], port: 53 }));
    assert_eq!(p.bytes, 64 << 20);
    for context in [Context::Remote, Context::Local] {
        let mut broker = Broker::default();
        let mut fake = Fake::default();
        let who = broker.open_principal(context);
        let scope = broker.begin(who, default_policy(), 0).unwrap();
        let r = lookup(&mut broker, scope, &mut fake, "www.example.org", &[PUBLIC]);
        assert_eq!(decode(&r).unwrap().1, &PUBLIC, "{context:?}");
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "www.example.org", PUBLIC, 443)), None, "{context:?}");
        // Port 80 too (plain HTTP, outbound), and no other port.
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "www.example.org", PUBLIC, 80)), None, "{context:?}");
        for port in [8080, 8443, 22] {
            assert_eq!(status(&open(&mut broker, scope, &mut fake, "www.example.org", PUBLIC, port)), Some(Refusal::PortDenied));
        }
        // `any` is a name: a literal address is not covered, public or not.
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "", PUBLIC, 443)), Some(Refusal::HostDenied));
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "", [10, 0, 2, 2], 443)), Some(Refusal::HostDenied));
        assert_eq!(fake.granted.len(), 2);
    }
}

#[test]
fn interactive_default_gives_services_and_boot_nothing() {
    for context in [Context::Service, Context::Boot] {
        let p = default_policy();
        assert_eq!(p.check_name("www.example.org", context), Err(Refusal::HostDenied));
        let mut broker = Broker::default();
        let mut fake = Fake::default();
        let who = broker.open_principal(context);
        let scope = broker.begin(who, p, 0).unwrap();
        let frame = encode(header(RESOLVE, 0, 0), b"www.example.org");
        assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::HostDenied), "{context:?}");
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "www.example.org", PUBLIC, 443)), Some(Refusal::HostDenied));
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "", PUBLIC, 443)), Some(Refusal::HostDenied));
        assert!(fake.granted.is_empty());
    }
}

#[test]
fn interactive_default_keeps_the_public_answers_filter() {
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, default_policy(), 0).unwrap();
    // Loopback, link-local, RFC 1918, shared and documentation space never bind.
    for private in [[127, 0, 0, 1], [169, 254, 1, 1], [10, 0, 2, 2], [172, 16, 0, 1], [192, 168, 1, 1], [100, 64, 0, 1], [198, 51, 100, 7]] {
        let r = lookup(&mut broker, scope, &mut fake, "rebind.example", &[private]);
        assert_eq!(status(&r), Some(Refusal::AddressDenied), "{private:?}");
        // Never-destinations are refused as such; the rest because nothing bound.
        let refused = if never(private) { Refusal::AddressDenied } else { Refusal::NotResolved };
        assert_eq!(status(&open(&mut broker, scope, &mut fake, "rebind.example", private, 443)), Some(refused), "{private:?}");
    }
    let r = lookup(&mut broker, scope, &mut fake, "mixed.example", &[[192, 168, 1, 1], PUBLIC]);
    assert_eq!(decode(&r).unwrap().1, &PUBLIC);
    assert!(fake.granted.is_empty());
    // The machine's own network counts as private even when its numbers are public.
    let mut broker = Broker::default();
    let who = broker.open_principal(Context::Local);
    let scope = broker.begin(who, default_policy(), 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"neighbour.example");
    let Outcome::Resolve { scope, name, .. } = broker.request(scope, &frame, 0, true, &mut fake) else { panic!() };
    let r = broker.resolved(scope, &name, Ok((&[PUBLIC], 60_000)), 0, Some(([93, 184, 216, 0], 24)));
    assert_eq!(status(&r), Some(Refusal::AddressDenied));
}

#[test]
fn interactive_default_without_a_resolver_refuses_lookups_by_name() {
    let p = policy(interactive_default(None).as_bytes());
    assert_eq!(p.resolver(), None);
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, p, 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"www.example.org");
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::NoResolver));
}

#[test]
fn resolver_dhcp_follows_the_lease_in_force_and_nothing_else_does() {
    let text = interactive_default_dhcp();
    assert_eq!(text, "absd-net-access/1\nresolver dhcp\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n");
    assert!(is_interactive_default(text.as_bytes()));
    let stored = policy(text.as_bytes());
    assert!(stored.resolver_from_lease());
    // Unbound: no lease, no resolver, and lookups are refused as such.
    assert_eq!(stored.resolver(), None);
    assert_eq!(stored.clone().bind_lease(None).resolver(), None);
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, stored.clone().bind_lease(None), 0).unwrap();
    let frame = encode(header(RESOLVE, 0, 0), b"www.example.org");
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::NoResolver));
    // Acquired, renewed with another resolver, lost: the same stored text.
    for lease in [[10, 0, 2, 3], [192, 0, 2, 53], [10, 0, 2, 3]] {
        assert_eq!(stored.clone().bind_lease(Some(lease)).resolver(), Some(Address { ip: lease, port: 53 }));
    }
    assert_eq!(stored.clone().bind_lease(None).resolver(), None);
    // A lease cannot name a resolver no policy could.
    for bad in [[0, 0, 0, 0], [127, 0, 0, 1], [224, 0, 0, 251], [169, 254, 1, 1]] {
        assert_eq!(stored.clone().bind_lease(Some(bad)).resolver(), None, "{bad:?}");
    }
    // A policy that names its resolver, or none, never takes the lease's.
    let fixed = policy(interactive_default(Some(QEMU_USER_RESOLVER)).as_bytes());
    assert_eq!(fixed.clone().bind_lease(Some([192, 0, 2, 53])), fixed);
    let none = policy(interactive_default(None).as_bytes());
    assert_eq!(none.clone().bind_lease(Some([192, 0, 2, 53])), none);
    // The word is exact, and a second resolver line is still a duplicate.
    for bad in [&b"absd-net-access/1\nresolver DHCP\n"[..], b"absd-net-access/1\nresolver dhcp:53\n",
                b"absd-net-access/1\nresolver dhcp\nresolver 10.0.2.3\n", b"absd-net-access/1\nresolver lease\n"] {
        assert!(Policy::parse(bad).is_err(), "{:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn the_default_text_is_recognised_exactly() {
    assert!(is_interactive_default(interactive_default(None).as_bytes()));
    assert!(is_interactive_default(interactive_default(Some(QEMU_USER_RESOLVER)).as_bytes()));
    assert!(is_interactive_default(interactive_default(Some([192, 0, 2, 53])).as_bytes()));
    assert_eq!(
        interactive_default(Some(QEMU_USER_RESOLVER)),
        "absd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n"
    );
    for other in [
        &b""[..],
        b"absd-net-access/1\n",
        b"absd-net-access/1\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\nallow any 22\n",
        b"absd-net-access/1\nallow any 443\nbytes 67108864\n",
        // The earlier 443-only text is an ordinary policy now, not the default.
        b"absd-net-access/1\nallow any 443 for remote\nallow any 443 for local\nbytes 67108864\n",
        b"absd-net-access/1\nresolver 10.0.2.3:5353\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n",
        b"absd-net-access/1\nresolver 010.0.2.3\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n",
    ] {
        assert!(!is_interactive_default(other), "{:?}", core::str::from_utf8(other));
    }
}

#[test]
fn a_present_file_replaces_the_default_whole() {
    // The restricted profile: a file with only the header denies everything.
    let p = policy(b"absd-net-access/1\n");
    assert!(p.installed());
    assert_eq!(p.check_name("www.example.org", Context::Remote), Err(Refusal::HostDenied));
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, p, 0).unwrap();
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "www.example.org", PUBLIC, 443)), Some(Refusal::HostDenied));
    // An exact-host file lists what it lists and nothing of the default.
    let p = policy(b"absd-net-access/1\nresolver 192.0.2.53\nallow example.org 443\n");
    assert_eq!(p.check_name("example.org", Context::Remote), Ok(()));
    assert_eq!(p.check_name("www.example.org", Context::Remote), Err(Refusal::HostDenied));
}

#[test]
fn any_rules_parse_strictly() {
    for good in [
        &b"absd-net-access/1\nallow any 443\n"[..],
        b"absd-net-access/1\nallow any 80 443 for local\n",
        b"absd-net-access/1\nallow any 443 for remote\nallow any 443 for local\n",
        b"absd-net-access/1\nallow any 443\nallow example.org 80\n",
    ] {
        assert!(Policy::parse(good).is_ok(), "{:?}", core::str::from_utf8(good));
    }
    for (bad, line) in [
        (&b"absd-net-access/1\nallow any\n"[..], 2),
        // No range for `any`: it cannot be opted into private answers by rule.
        (b"absd-net-access/1\nallow any 443 in 10.0.0.0/8\n", 2),
        (b"absd-net-access/1\nallow any 443 for service\n", 2),
        (b"absd-net-access/1\nallow any 443 for boot\n", 2),
        (b"absd-net-access/1\nallow any 443\nallow any 80\n", 3),
        (b"absd-net-access/1\nallow any 443 for local\nallow any 80\n", 3),
        (b"absd-net-access/1\nallow Any 443\n", 2),
        (b"absd-net-access/1\nallow any 0\n", 2),
        (b"absd-net-access/1\nallow * 443\n", 2),
    ] {
        assert_eq!(Policy::parse(bad), Err(PolicyError { line }), "{:?}", core::str::from_utf8(bad));
    }
}

#[test]
fn a_rule_naming_a_host_replaces_any_for_that_host() {
    let text = b"absd-net-access/1\nresolver 192.0.2.53\nallow any 443\nallow intranet.lan 8080 in 10.0.0.0/8 for remote\n";
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let scope = broker.begin(who, policy(text), 0).unwrap();
    let r = lookup(&mut broker, scope, &mut fake, "intranet.lan", &[[10, 1, 2, 3], PUBLIC]);
    assert_eq!(decode(&r).unwrap().1, &[10, 1, 2, 3]);
    // The named rule's private range does not come with the wildcard's port.
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "intranet.lan", [10, 1, 2, 3], 443)), Some(Refusal::PortDenied));
    assert_eq!(status(&open(&mut broker, scope, &mut fake, "intranet.lan", [10, 1, 2, 3], 8080)), None);
    // Any other name: the wildcard, public answers only.
    let r = lookup(&mut broker, scope, &mut fake, "other.lan", &[[10, 1, 2, 3]]);
    assert_eq!(status(&r), Some(Refusal::AddressDenied));
    // In a context the named rule does not serve, the wildcard decides.
    let local = broker.open_principal(Context::Local);
    let scope = broker.begin(local, policy(text), 0).unwrap();
    let r = lookup(&mut broker, scope, &mut fake, "intranet.lan", &[[10, 1, 2, 3]]);
    assert_eq!(status(&r), Some(Refusal::AddressDenied));
}

#[test]
fn retiring_a_policy_fences_grants_and_strips_running_scopes() {
    let mut broker = Broker::default();
    let mut fake = Fake::default();
    let who = broker.open_principal(Context::Remote);
    let running = broker.begin(who, default_policy(), 0).unwrap();
    lookup(&mut broker, running, &mut fake, "www.example.org", &[PUBLIC]);
    let granted = decode(&open(&mut broker, running, &mut fake, "www.example.org", PUBLIC, 443)).unwrap().0;
    assert_eq!((broker.total(), fake.revoked), (1, 0));
    broker.retire(&mut fake);
    assert_eq!((broker.total(), fake.revoked), (0, 1));
    // The command that was running when the policy changed gets nothing more.
    let frame = encode(header(RESOLVE, 0, 0), b"www.example.org");
    assert_eq!(status(&reply_of(broker.request(running, &frame, 1, true, &mut fake))), Some(Refusal::NoPolicy));
    assert_eq!(status(&open(&mut broker, running, &mut fake, "www.example.org", PUBLIC, 443)), Some(Refusal::NoPolicy));
    assert!(status(&stream_req(&mut broker, running, &mut fake, granted, &inner(stream::READ, 16, &[]), 1)).is_some());
    assert_eq!(fake.granted.len(), 1);
    // The next command reads the policy now in force.
    broker.end(running, &mut fake);
    let next = broker.begin(who, policy(b"absd-net-access/1\n"), 2).unwrap();
    assert_eq!(status(&reply_of(broker.request(next, &frame, 2, true, &mut fake))), Some(Refusal::HostDenied));
}

// ---- the issuer's trust statement (TRUST) ----

#[test]
fn trust_statement_has_two_exact_layouts_and_nothing_else_decodes() {
    let pinned = Trust::Pinned { profile: [7; 32], issuer: [9; 32] };
    assert_eq!(Trust::RootStore.encode(), [TRUST_STATEMENT, 1]);
    assert_eq!(pinned.encode().len(), 66);
    for trust in [Trust::RootStore, pinned] {
        assert_eq!(Trust::decode(&trust.encode()), Some(trust));
    }
    let long = pinned.encode();
    for bad in [
        &[][..],
        &[TRUST_STATEMENT],
        &[TRUST_STATEMENT, 0],
        &[TRUST_STATEMENT, 3],
        &[TRUST_STATEMENT, 1, 0],
        &[TRUST_STATEMENT + 1, 1],
        &[0, 1],
        &long[..65],
        &[TRUST_STATEMENT, 2],
        &[&long[..], &[0]].concat(),
        &[&[TRUST_STATEMENT, 1][..], &long[2..]].concat(),
    ] {
        assert_eq!(Trust::decode(bad), None, "{bad:?}");
    }
}

#[test]
fn trust_is_stated_only_for_nothing_or_for_both_files() {
    assert_eq!(Trust::of(None, None), Some(Trust::RootStore));
    assert_eq!(Trust::of(Some([1; 32]), Some([2; 32])), Some(Trust::Pinned { profile: [1; 32], issuer: [2; 32] }));
    assert_eq!(Trust::of(Some([1; 32]), None), None);
    assert_eq!(Trust::of(None, Some([2; 32])), None);
}

#[test]
fn trust_reply_refuses_other_versions_and_an_undecided_issuer() {
    let stated = Some(Trust::RootStore);
    let (h, body) = decode(&trust_reply(&[TRUST_STATEMENT], stated)).map(|(h, b)| (h, b.to_vec())).unwrap();
    assert_eq!((h.op, h.status, Trust::decode(&body)), (TRUST, 0, stated));
    for payload in [&[][..], &[TRUST_STATEMENT + 1], &[0], &[TRUST_STATEMENT, 0]] {
        assert_eq!(status(&trust_reply(payload, stated)), Some(Refusal::Malformed), "{payload:?}");
    }
    assert_eq!(status(&trust_reply(&[TRUST_STATEMENT], None)), Some(Refusal::Unavailable));
}

#[test]
fn an_issuer_that_does_not_know_trust_refuses_it_and_the_client_gets_no_default() {
    // The broker alone is what an issuer older than TRUST does with the frame.
    let (mut broker, scope, mut fake) = setup();
    let frame = encode(header(TRUST, 0, 0), &[TRUST_STATEMENT]);
    assert_eq!(status(&reply_of(broker.request(scope, &frame, 0, true, &mut fake))), Some(Refusal::Malformed));

    struct Canned(VecDeque<u8>);
    impl Pipe for Canned {
        fn now_ms(&self) -> u64 { 1 }
        fn read(&mut self, out: &mut [u8]) -> Result<Option<usize>, i64> {
            let n = out.len().min(self.0.len());
            for o in &mut out[..n] { *o = self.0.pop_front().unwrap(); }
            Ok((n != 0).then_some(n))
        }
        fn write(&mut self, data: &[u8]) -> Result<Option<usize>, i64> { Ok(Some(data.len())) }
    }
    let answer = |reply: Vec<u8>| {
        let mut bytes: VecDeque<u8> = (reply.len() as u16).to_be_bytes().into_iter().collect();
        bytes.extend(reply);
        Client::new(Canned(bytes), |_| {}).trust()
    };
    let ok = |body: &[u8]| encode(header(TRUST, 0, 0), body);
    assert_eq!(answer(ok(&Trust::RootStore.encode())), Ok(Trust::RootStore));
    assert_eq!(answer(refusal(TRUST, Refusal::Malformed, None)), Err(Error::Refused(Refusal::Malformed, 0)));
    assert_eq!(answer(refusal(TRUST, Refusal::Unavailable, None)), Err(Error::Refused(Refusal::Unavailable, 0)));
    // A success that is not exactly a statement, or that answers another
    // operation, is not one.
    assert_eq!(answer(ok(&[])), Err(Error::Channel(-22)));
    assert_eq!(answer(ok(&[TRUST_STATEMENT, 2])), Err(Error::Channel(-22)));
    assert_eq!(answer(ok(&[TRUST_STATEMENT + 1, 1])), Err(Error::Channel(-22)));
    assert_eq!(answer(encode(header(RESOLVE, 0, 0), &Trust::RootStore.encode())), Err(Error::Channel(-22)));
}

mod expiry;

#[test]
fn local_lan_only_widens_unlisted_local_literals() {
    let p = policy(b"absd-net-access/1\nlocal-lan yes\nallow any 80\nallow 10.1.1.1 22 for remote\nallow 10.1.1.2 23 for local\n");
    for ip in [[10, 0, 0, 1], [172, 16, 0, 1], [172, 31, 255, 254], [192, 168, 1, 1]] {
        for context in [Context::Local, Context::Remote, Context::Service, Context::Boot] {
            for port in [1, 443, 65535] {
                assert_eq!(p.allows_literal(ip, port, context), context == Context::Local);
            }
        }
        assert!(!p.allows_literal(ip, 0, Context::Local));
        assert!(!p.admissible_answer("example.org", ip, Context::Local, None));
        assert!(!default_policy().allows_literal(ip, 443, Context::Local));
    }
    for ip in [[172, 15, 1, 1], [172, 32, 1, 1], [100, 64, 0, 1], [192, 169, 0, 1], [127, 0, 0, 1], PUBLIC] {
        assert!(!p.allows_literal(ip, 80, Context::Local));
    }
    assert!(!p.allows_literal([10, 1, 1, 1], 22, Context::Local));
    assert!(p.allows_literal([10, 1, 1, 1], 22, Context::Remote));
    assert!(p.allows_literal([10, 1, 1, 2], 23, Context::Local));
    assert!(!p.allows_literal([10, 1, 1, 2], 22, Context::Local));
    for line in ["yes extra", "maybe", "yes\nlocal-lan yes"] {
        assert!(Policy::parse(format!("absd-net-access/1\nlocal-lan {line}\n").as_bytes()).is_err());
    }
    for context in [Context::Local, Context::Remote] {
        let mut broker = Broker::default();
        let mut fake = Fake::default();
        let who = broker.open_principal(context);
        let scope = broker.begin(who, p.clone(), 0).unwrap();
        let result = open(&mut broker, scope, &mut fake, "", [192, 168, 1, 1], 9090);
        assert_eq!(status(&result), (context != Context::Local).then_some(Refusal::HostDenied));
        assert_eq!(fake.granted.len(), usize::from(context == Context::Local));
    }
}

#[test]
fn echo_limited_to_one_local_unreserved_peer_and_retired_with_scope() {
    for context in [Context::Remote,Context::Service,Context::Boot,Context::Local] {
        let mut broker=Broker::default();
        let mut fake=Fake::default();
        let principal=broker.open_principal(context);
        let scope=broker.begin(principal,policy(b"absd-net-access/1\nlocal-lan yes\nallow 192.168.1.9 80\n"),0).unwrap();
        let start=|ip: &[u8]|encode(header(LOCAL_ECHO,0,0),ip);
        for target in [[192,168,1,9],[203,0,113,1]] {
            assert_eq!(status(&reply_of(broker.request(scope,&start(&target),1,true,&mut fake))),Some(Refusal::AddressDenied));
        }
        let one=start(&[192,168,1,1]);
        let response=reply_of(broker.request(scope,&one,2,true,&mut fake));
        if context==Context::Local {
            assert_eq!(status(&response),None);
            assert_eq!(status(&reply_of(broker.request(scope,&one,3,true,&mut fake))),Some(Refusal::Stale));
            assert!(broker.holds_state());
            broker.retire(&mut fake);
            assert!(matches!(&fake.echoes[..], [crate::serve::LocalEcho::Start{id:a,..},crate::serve::LocalEcho::Cancel(b)] if a==b));
            assert!(!broker.holds_state());
        } else {
            assert_eq!(status(&response),Some(Refusal::AddressDenied));
            assert!(fake.echoes.is_empty());
        }
    }
}
