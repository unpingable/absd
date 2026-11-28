//! The engine's secrets (RFC 6528): a reachable stack's keys come from the
//! platform entropy source or the stack does not open, and every one of the
//! 128 key bits of each TCP table reaches its ISNs.

use std::vec::Vec;

use super::link::*;
use super::support::{OUR_IP, OUR_MAC, PEER_IP};
use crate::adapter::{Config, NativeStack};
use crate::tcp::{Out, Table};
use crate::{ConfigError, Limits, Secret};

/// The ISS a table with `key` picks for one fixed tuple at one instant.
fn iss<A: crate::tcp::Addr>(key: [u64; 2], peer: A) -> u32 {
    let mut table = Table::<A>::new(Limits::standard(), key, 5);
    table.connect(40_000, peer, 80, 5).unwrap();
    let mut out: Vec<Out<A>> = Vec::new();
    table.output(5, 8, &mut out);
    out[0].seq
}

const PEER6: [u8; 16] = [0xfd, 0, 0, 0x15, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[test]
fn secrets_fail_closed_without_entropy() {
    assert_eq!(Secret::draw(|_| Err(-38)), Err(ConfigError::Entropy));
    // A source that wrote some bytes and then failed is still a failure.
    assert_eq!(
        Secret::draw(|bytes| {
            bytes[..16].fill(0xa5);
            Err(-38)
        }),
        Err(ConfigError::Entropy)
    );
    // The host build has no platform source: the stack refuses to open
    // rather than key its ISNs from the MAC and the clock.
    assert_eq!(Secret::platform(), Err(ConfigError::Entropy));
    let wire = wire();
    let config = Config {
        address: OUR_IP,
        prefix_len: 24,
        gateway: None,
    };
    let end = End {
        wire: wire.clone(),
        side: 0,
        mac: OUR_MAC,
    };
    assert!(matches!(
        NativeStack::open(end, config),
        Err(ConfigError::Entropy)
    ));
    let end = End {
        wire,
        side: 0,
        mac: OUR_MAC,
    };
    let net = absd_net::Config {
        address: absd_net::Ipv4Address::from(OUR_IP),
        prefix_len: 24,
        gateway: None,
        rx_buffer: 4096,
        tx_buffer: 4096,
    };
    assert!(matches!(
        NativeStack::open_net(end, net),
        Err(ConfigError::Entropy)
    ));
    // A full draw is used whole.
    let drawn = Secret::draw(|bytes| {
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8 ^ 0x5c;
        }
        Ok::<(), i64>(())
    })
    .unwrap();
    let mut bytes = [0u8; Secret::BYTES];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = i as u8 ^ 0x5c;
    }
    assert_eq!(drawn, Secret::from_bytes(bytes));
    assert_eq!(std::format!("{drawn:?}"), "Secret(..)");
}

#[test]
fn every_key_bit_reaches_its_own_table() {
    let base = [0x3cu8; Secret::BYTES];
    let secret = Secret::from_bytes(base);
    let (v4, v6) = (iss(secret.tcp4, PEER_IP), iss(secret.tcp6, PEER6));
    for byte in 0..32 {
        for bit in 0..8 {
            let mut flipped = base;
            flipped[byte] ^= 1 << bit;
            let other = Secret::from_bytes(flipped);
            let (o4, o6) = (iss(other.tcp4, PEER_IP), iss(other.tcp6, PEER6));
            if byte < 16 {
                assert_ne!(o4, v4, "IPv4 key byte {byte} bit {bit} unused");
                assert_eq!(o6, v6, "IPv4 key byte {byte} reached the IPv6 key");
            } else {
                assert_ne!(o6, v6, "IPv6 key byte {byte} bit {bit} unused");
                assert_eq!(o4, v4, "IPv6 key byte {byte} reached the IPv4 key");
            }
        }
    }
    let mut flipped = base;
    flipped[33] ^= 0x80;
    assert_ne!(
        Secret::from_bytes(flipped).identification,
        secret.identification
    );
}
