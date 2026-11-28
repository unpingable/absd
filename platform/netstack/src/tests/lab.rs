//! The wire loop's injected frames (scripts/native-netstack-dns-matrix.py
//! writes lab-frames.txt and checks it is current), through the production
//! engine on the host: each must land on the counter the guest run expects.

use crate::{Disposition, Drop, Engine, Ipv4Config, Limits};

const FRAMES: &str = include_str!("lab-frames.txt");

fn bytes(hex: &str) -> std::vec::Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn lab_frames_land_on_their_counters() {
    let config = Ipv4Config {
        mac: [0x52, 0x54, 0x00, 0x9c, 0x01, 0x02],
        address: [198, 51, 100, 2],
        prefix_len: 24,
        gateway: None,
    };
    let mut engine = Engine::new(config, Limits::standard(), crate::Secret::from_test_seed(1), 0).unwrap();
    engine.udp_open(7005, [198, 51, 100, 1], 42011).unwrap();
    let mut rows = 0;
    for line in FRAMES.lines() {
        let (counter, hex) = line.split_once(' ').unwrap();
        let outcome = engine.ingress(&bytes(hex), 10);
        if counter == "delivered" {
            assert_eq!(outcome, Disposition::Delivered);
        } else {
            let Disposition::Dropped(reason) = outcome else {
                panic!("{counter}: {outcome:?}");
            };
            assert_eq!(reason.name(), counter);
        }
        rows += 1;
    }
    assert_eq!(rows, 14);
    let counters = engine.counters();
    assert_eq!(counters.drop_count(Drop::Ipv4Fragment), 2);
    assert_eq!(counters.drop_count(Drop::UdpPeerMismatch), 2);
    assert_eq!(counters.drop_count(Drop::ArpConflict), 1);
    assert_eq!(counters.arp_defended, 1);
}
