//! The stack's entropy: smoltcp's generator seed and the RFC 6528 ISN key
//! both come from the link and from nothing else, no entropy refuses the
//! stack, and every TCP initial sequence number is the 4-microsecond clock
//! plus SipHash-2-4 of the connection's tuple under that key
//! (patches/smoltcp-0.14-absd-isn.patch). scripts/test-net-seed-mutants.py
//! runs these against altered copies of `seed`, `isn_secret` and the patch.

use core::hash::Hasher;

use smoltcp::socket::tcp as smol_tcp;

use super::*;

/// An `End` whose entropy the test chooses: successive requests take
/// successive bytes of `entropy`, and a request it cannot fill completely
/// fails (after writing what it had); `None` has no source at all.
struct Seeded {
    end: End,
    entropy: Option<Vec<u8>>,
    used: usize,
    /// Refuse the first request outright (writing nothing), then serve.
    refuse_first: bool,
}

impl Link for Seeded {
    fn mac(&self) -> [u8; 6] {
        self.end.mac()
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.end.send(frame)
    }
    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout_ms: u64,
    ) -> Result<Option<usize>, i64> {
        self.end.receive(buffer, timeout_ms)
    }
    fn now_ms(&self) -> u64 {
        self.end.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.end.pause(ms)
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        let Some(entropy) = &self.entropy else {
            return Err(ENTROPY_UNAVAILABLE);
        };
        if core::mem::take(&mut self.refuse_first) {
            return Err(-5);
        }
        let n = (entropy.len() - self.used).min(bytes.len());
        bytes[..n].copy_from_slice(&entropy[self.used..self.used + n]);
        self.used += n;
        if n == bytes.len() { Ok(()) } else { Err(-5) }
    }
}

/// A link that does not override `fill_entropy`: the trait default.
struct NoSource(End);

impl Link for NoSource {
    fn mac(&self) -> [u8; 6] {
        self.0.mac()
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.0.send(frame)
    }
    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout_ms: u64,
    ) -> Result<Option<usize>, i64> {
        self.0.receive(buffer, timeout_ms)
    }
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
    fn pause(&self, ms: u64) {
        self.0.pause(ms)
    }
}

fn wire(now_ms: u64) -> Rc<RefCell<Wire>> {
    Rc::new(RefCell::new(Wire {
        queues: [VecDeque::new(), VecDeque::new()],
        now_ms,
        drop_every: 0,
        sent: 0,
        pauses: 0,
        backend: NicBackend::E1000,
    }))
}

fn config(last: u8) -> Config {
    Config {
        address: Ipv4Address::new(10, 0, 2, last),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 1024,
        tx_buffer: 1024,
    }
}

fn end(wire: &Rc<RefCell<Wire>>, side: usize, mac_last: u8) -> End {
    End {
        wire: wire.clone(),
        side,
        mac: [2, 0, 0, 0, 0, mac_last],
    }
}

const SEED: [u8; 8] = 0x0123_4567_89ab_cdef_u64.to_le_bytes();
const SECRET: [u8; 16] = *b"\x5c\x13\xa7\x02\xe9\x44\x8b\x31\xd0\x6f\x27\xbe\x90\x15\x7a\xc8";

fn entropy(seed: [u8; 8], secret: [u8; 16]) -> Vec<u8> {
    let mut bytes = seed.to_vec();
    bytes.extend_from_slice(&secret);
    bytes
}

/// One connection's observable choice of ISN.
#[derive(Clone, Copy)]
struct Case {
    secret: [u8; 16],
    seed: [u8; 8],
    client: u8,
    mac_last: u8,
    local_port: u16,
    remote_port: u16,
    now_ms: u64,
}

const BASE: Case = Case {
    secret: SECRET,
    seed: SEED,
    client: 2,
    mac_last: 2,
    local_port: 40000,
    remote_port: 7000,
    now_ms: 1,
};

/// The client's SYN and the server's SYN-ACK sequence numbers for `case`
/// (both stacks keyed with `case.secret`), and the server clock (ms) at
/// which it answered.
fn handshake(case: &Case) -> (u32, u32, u64) {
    let wire = wire(case.now_ms);
    let seeded = |side, mac_last| Seeded {
        end: end(&wire, side, mac_last),
        entropy: Some(entropy(case.seed, case.secret)),
        used: 0,
        refuse_first: false,
    };
    let mut server = Stack::open(seeded(0, 15), config(15)).unwrap();
    let mut client = Stack::open(seeded(1, case.mac_last), config(case.client)).unwrap();
    server.listen(case.remote_port, 1).unwrap();
    client
        .connect(
            Ipv4Address::new(10, 0, 2, 15),
            case.remote_port,
            case.local_port,
        )
        .unwrap();
    let seq = |queue: usize, want: u8| {
        wire.borrow().queues[queue].iter().find_map(|frame| {
            if frame.len() < 54 || frame[12..14] != [0x08, 0x00] || frame[23] != 6 {
                return None;
            }
            let tcp = 14 + usize::from(frame[14] & 0x0f) * 4;
            (frame[tcp + 13] & 0x12 == want)
                .then(|| u32::from_be_bytes(frame[tcp + 4..tcp + 8].try_into().unwrap()))
        })
    };
    let mut syn = None;
    for _ in 0..100 {
        client.poll();
        syn = syn.or_else(|| seq(0, 0x02));
        let at = wire.borrow().now_ms;
        server.poll();
        if let (Some(syn), Some(synack)) = (syn, seq(1, 0x12)) {
            return (syn, synack, at);
        }
        wire.borrow_mut().now_ms += 1;
    }
    panic!("no SYN and SYN-ACK");
}

/// The sequence number of the first SYN the client sends for `case`.
fn first_isn(case: &Case) -> u32 {
    handshake(case).0
}

/// SipHash-2-4 (core's SipHasher; checked against the reference vector).
#[allow(deprecated)]
fn siphash(key: [u8; 16], message: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());
    let mut hasher = core::hash::SipHasher::new_with_keys(k0, k1);
    hasher.write(message);
    hasher.finish()
}

/// RFC 6528 for `case`, computed independently of the stack: the clock at
/// `connect` (the client's open time, in 4 us units) plus the low 32 bits
/// of SipHash-2-4 over local address, local port, remote address, remote
/// port (ports big-endian) under the secret.
fn expected_isn(case: &Case) -> u32 {
    rfc6528(
        case.secret,
        case.now_ms,
        ([10, 0, 2, case.client], case.local_port),
        ([10, 0, 2, 15], case.remote_port),
    )
}

fn rfc6528(secret: [u8; 16], now_ms: u64, local: ([u8; 4], u16), remote: ([u8; 4], u16)) -> u32 {
    let mut tuple = Vec::new();
    tuple.extend_from_slice(&local.0);
    tuple.extend_from_slice(&local.1.to_be_bytes());
    tuple.extend_from_slice(&remote.0);
    tuple.extend_from_slice(&remote.1.to_be_bytes());
    let clock = (now_ms * 1000 / 4) as u32;
    clock.wrapping_add(siphash(secret, &tuple) as u32)
}

#[test]
fn siphash_is_siphash_2_4() {
    // The SipHash paper's test vector: key 00..0f, message 00..0e.
    let key: [u8; 16] = core::array::from_fn(|i| i as u8);
    let message: Vec<u8> = (0..15).collect();
    assert_eq!(siphash(key, &message), 0xa129_ca61_49be_45e5);
}

#[test]
fn a_link_without_entropy_cannot_open_a_stack() {
    let wire = wire(1);
    assert_eq!(
        Stack::open(NoSource(end(&wire, 0, 2)), config(2)).err(),
        Some(NetError::Entropy)
    );
    // No source, a partial seed, and a full seed without the ISN key.
    for available in [None, Some(4), Some(8), Some(20)] {
        let link = Seeded {
            end: end(&wire, 0, 2),
            entropy: available.map(|n| entropy(SEED, SECRET)[..n].to_vec()),
            used: 0,
            refuse_first: false,
        };
        assert_eq!(
            Stack::open_with_ip_mtu(link, config(2), 1280).err(),
            Some(NetError::Entropy),
            "{available:?} bytes of entropy opened a stack"
        );
    }
    // The seed's request refused while the ISN key's would succeed.
    let link = Seeded {
        end: end(&wire, 0, 2),
        entropy: Some(entropy(SEED, SECRET)),
        used: 0,
        refuse_first: true,
    };
    assert_eq!(Stack::open(link, config(2)).err(), Some(NetError::Entropy));
    // Nothing reached the wire from any refused open.
    assert_eq!(wire.borrow().sent, 0);
}

#[test]
fn the_seed_is_the_drawn_bytes_alone() {
    for (mac_last, now_ms) in [(2, 1), (9, 77_777), (200, 123_456_789)] {
        let wire = wire(now_ms);
        let mut link = Seeded {
            end: end(&wire, 1, mac_last),
            entropy: Some(entropy(SEED, SECRET)),
            used: 0,
            refuse_first: false,
        };
        assert_eq!(seed(&mut link), Ok(u64::from_le_bytes(SEED)));
        assert_eq!(isn_secret(&mut link), Ok(SECRET));
    }
}

#[test]
fn the_isn_is_the_keyed_hash_of_the_tuple_plus_the_clock() {
    let cases = [
        BASE,
        Case {
            local_port: 40001,
            ..BASE
        },
        Case {
            remote_port: 7001,
            ..BASE
        },
        Case { client: 3, ..BASE },
        Case {
            now_ms: 5_000,
            ..BASE
        },
        Case {
            secret: [0xa5; 16],
            ..BASE
        },
    ];
    for case in &cases {
        let (syn, synack, answered_ms) = handshake(case);
        assert_eq!(syn, expected_isn(case), "active open");
        // The passive open (sshd's side) keys the reversed tuple.
        let passive = rfc6528(
            case.secret,
            answered_ms,
            ([10, 0, 2, 15], case.remote_port),
            ([10, 0, 2, case.client], case.local_port),
        );
        assert_eq!(synack, passive, "passive open");
    }
}

#[test]
fn isns_of_different_tuples_are_unrelated() {
    // Under one secret, tuples that differ in any one field get ISNs whose
    // differences change with the secret: no observed ISN, or difference
    // of ISNs, carries over to another tuple.
    let tuples = [
        BASE,
        Case {
            local_port: 40001,
            ..BASE
        },
        Case {
            remote_port: 7001,
            ..BASE
        },
        Case { client: 3, ..BASE },
    ];
    let other = [0x3c; 16];
    for tuple in &tuples[1..] {
        let here = first_isn(tuple).wrapping_sub(first_isn(&BASE));
        assert_ne!(here, 0, "two tuples share an ISN");
        let there = first_isn(&Case {
            secret: other,
            ..*tuple
        })
        .wrapping_sub(first_isn(&Case {
            secret: other,
            ..BASE
        }));
        assert_ne!(
            here, there,
            "an ISN difference did not depend on the secret"
        );
    }
}

#[test]
fn the_same_tuple_advances_with_the_clock() {
    let at = |now_ms| first_isn(&Case { now_ms, ..BASE });
    assert_eq!(at(1_001).wrapping_sub(at(1)), 250_000);
    assert_eq!(at(9).wrapping_sub(at(1)), 2_000);
}

#[test]
fn the_secret_and_not_the_seed_or_mac_chooses_the_isn() {
    let isn = first_isn(&BASE);
    assert_ne!(
        first_isn(&Case {
            secret: [0xa5; 16],
            ..BASE
        }),
        isn
    );
    assert_eq!(
        first_isn(&Case {
            seed: [0x77; 8],
            ..BASE
        }),
        isn
    );
    assert_eq!(
        first_isn(&Case {
            mac_last: 9,
            ..BASE
        }),
        isn
    );
    for bit in 0..128 {
        let mut secret = SECRET;
        secret[bit / 8] ^= 1 << (bit % 8);
        assert_ne!(
            first_isn(&Case { secret, ..BASE }),
            isn,
            "key bit {bit} did not reach the ISN"
        );
    }
}

#[test]
fn a_socket_without_a_secret_refuses_to_listen_or_connect() {
    let (_wire, mut server, _client) = pair(0);
    let bare = || {
        smol_tcp::Socket::new(
            smol_tcp::SocketBuffer::new(vec![0; 1024]),
            smol_tcp::SocketBuffer::new(vec![0; 1024]),
        )
    };
    let mut listener = bare();
    assert_eq!(
        listener.listen(7000),
        Err(smol_tcp::ListenError::InvalidState)
    );
    let mut connector = bare();
    assert_eq!(
        connector.connect(
            server.iface.context(),
            (IpAddress::Ipv4(Ipv4Address::new(10, 0, 2, 2)), 7000),
            40000
        ),
        Err(smol_tcp::ConnectError::InvalidState)
    );
    assert_eq!(connector.state(), smol_tcp::State::Closed);
    // The stack's own sockets carry the key.
    let mut keyed = server.tcp_socket(1024, 1024);
    assert_eq!(keyed.listen(7000), Ok(()));
}
