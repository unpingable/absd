use super::*;
use crate::{FRAME_MAX, LinkReading};
use alloc::vec::Vec;

const IP: Ipv4State = Ipv4State {
    address: [198, 51, 100, 11],
    prefix: 24,
    gateway: Some([198, 51, 100, 42]),
};
const LOCAL_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

#[derive(Default)]
struct Wire {
    now: u64,
    sent: Vec<Vec<u8>>,
    send_refused: bool,
    read_refused: bool,
    missed: u64,
    send_discarded: bool,
}

impl Wire {
    fn submit(&mut self, frame: &[u8]) -> bool {
        !self.send_discarded && self.send(frame).is_ok()
    }
}

impl Link for Wire {
    fn mac(&self) -> [u8; 6] {
        LOCAL_MAC
    }
    fn now_ms(&self) -> u64 {
        self.now
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        if self.send_refused {
            return Err(-5);
        }
        self.sent.push(frame.to_vec());
        Ok(())
    }
    fn read(&self) -> Option<LinkReading> {
        (!self.read_refused).then_some(LinkReading {
            link_up: true,
            disabled: false,
            rx_missed: self.missed,
        })
    }
    fn receive(&mut self, _: &mut [u8; FRAME_MAX], _: u64) -> Result<Option<usize>, i64> {
        Ok(None)
    }
    fn pause(&self, _: u64) {}
}

fn reply() -> [u8; 42] {
    [
        2,
        0,
        0,
        0,
        0,
        1, // Ethernet destination
        2,
        0,
        0,
        0,
        0,
        2, // Ethernet source
        8,
        6,
        0,
        1,
        8,
        0,
        6,
        4, // Ethernet/IPv4 ARP
        0,
        2, // reply
        ROUTER_MAC[0],
        0,
        0,
        0,
        0,
        ROUTER_MAC[5],
        198,
        51,
        100,
        42,
        LOCAL_MAC[0],
        0,
        0,
        0,
        0,
        LOCAL_MAC[5],
        198,
        51,
        100,
        11,
    ]
}

#[test]
fn directed_arp_reply_confirms_router_without_tcp() {
    let probe = Probe::default();
    let mut link = Wire::default();
    probe.bind(Some(IP));
    probe.received(&link, Ok(Some(&reply())), false);
    assert_eq!(probe.answer(0), Answer::NotConfirmed);
    probe.poll(&mut link, Wire::submit);
    assert_eq!(
        link.sent.as_slice(),
        &[[
            255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0,
            0, 0, 1, 198, 51, 100, 11, 0, 0, 0, 0, 0, 0, 198, 51, 100, 42,
        ]]
    );
    for byte in [5, 12, 21, 27, 31, 37, 41] {
        let mut other = reply();
        other[byte] ^= 1;
        probe.received(&link, Ok(Some(&other)), false);
        assert_eq!(probe.answer(0), Answer::NotConfirmed, "byte {byte}");
    }
    probe.received(&link, Ok(Some(&reply()[..41])), false);
    assert_eq!(probe.answer(0), Answer::NotConfirmed);

    link.now = 10;
    probe.received(&link, Ok(Some(&reply())), false);
    assert_eq!(probe.answer(10), Answer::Yes);
    assert_eq!(probe.answer(9), Answer::NotConfirmed);
    link.now += REFRESH_MS - 1;
    assert_eq!(probe.answer(link.now), Answer::Yes);
    link.now += 1;
    probe.poll(&mut link, Wire::submit);
    assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
    assert_eq!(link.sent.len(), 2);
}

fn submit_three_requests(probe: &Probe, link: &mut Wire) {
    for attempt in 0..3 {
        link.now = attempt * REPLY_MS;
        probe.poll(link, Wire::submit);
        probe.received(link, Ok(None), false);
        assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
        assert_eq!(link.sent.len(), attempt as usize + 1);
    }
    link.now = 3 * REPLY_MS;
}

#[test]
fn completed_resolution_reports_no_and_can_recover() {
    let probe = Probe::default();
    let mut link = Wire::default();
    probe.bind(Some(IP));
    submit_three_requests(&probe, &mut link);
    probe.poll(&mut link, Wire::submit);
    assert_eq!(link.sent.len(), 3);
    probe.received(&link, Ok(Some(&[0; 64])), false);
    assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
    probe.received(&link, Ok(None), false);
    assert_eq!(probe.answer(link.now), Answer::No);

    link.now += REFRESH_MS;
    probe.poll(&mut link, Wire::submit);
    assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
    probe.received(&link, Ok(Some(&reply())), false);
    assert_eq!(probe.answer(link.now), Answer::Yes);
}

#[test]
fn silence_stays_unconfirmed_until_three_requests_have_timed_out() {
    let probe = Probe::default();
    let mut link = Wire::default();
    probe.bind(Some(IP));

    for attempts in 1..=3 {
        probe.poll(&mut link, Wire::submit);
        assert_eq!(link.sent.len(), attempts);
        link.now += REPLY_MS;
        // The receive call can time out at the next send deadline, before poll.
        probe.received(&link, Ok(None), false);
        let expected = if attempts == 3 {
            Answer::No
        } else {
            Answer::NotConfirmed
        };
        assert_eq!(probe.answer(link.now), expected, "after request {attempts}");
    }
}

#[test]
fn unreliable_io_keeps_answer_unconfirmed() {
    let probe = Probe::default();
    let mut link = Wire {
        send_refused: true,
        ..Wire::default()
    };
    probe.bind(Some(IP));
    for attempt in 0..4 {
        link.now = attempt * REPLY_MS;
        probe.poll(&mut link, Wire::submit);
        probe.received(&link, Ok(None), false);
    }
    assert!(link.sent.is_empty());
    assert_eq!(probe.answer(link.now), Answer::NotConfirmed);

    let probe = Probe::default();
    let mut link = Wire {
        send_discarded: true,
        ..Wire::default()
    };
    probe.bind(Some(IP));
    for attempt in 0..4 {
        link.now = attempt * REPLY_MS;
        probe.poll(&mut link, Wire::submit);
        probe.received(&link, Ok(None), false);
    }
    assert!(link.sent.is_empty());
    assert_eq!(probe.answer(link.now), Answer::NotConfirmed);

    for fault in 0..4 {
        let probe = Probe::default();
        let mut link = Wire::default();
        probe.bind(Some(IP));
        submit_three_requests(&probe, &mut link);
        let received = match fault {
            0 => Err(-5),
            1 => {
                link.missed += 1;
                Ok(None)
            }
            2 => {
                link.read_refused = true;
                Ok(None)
            }
            _ => Ok(None),
        };
        probe.received(&link, received, fault == 3);
        probe.received(&link, Ok(None), false);
        assert_eq!(
            probe.answer(link.now),
            Answer::NotConfirmed,
            "fault {fault}"
        );
    }
}

#[test]
fn changing_or_withdrawing_the_binding_discards_router_evidence() {
    let probe = Probe::default();
    let mut link = Wire::default();
    for changed in [
        None,
        Some(Ipv4State { prefix: 25, ..IP }),
        Some(Ipv4State {
            address: [198, 51, 100, 12],
            ..IP
        }),
        Some(Ipv4State {
            gateway: Some([198, 51, 100, 43]),
            ..IP
        }),
    ] {
        probe.bind(Some(IP));
        probe.poll(&mut link, Wire::submit);
        probe.received(&link, Ok(Some(&reply())), false);
        assert_eq!(probe.answer(link.now), Answer::Yes);
        probe.bind(changed);
        probe.received(&link, Ok(Some(&reply())), false);
        assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
    }
}

#[test]
fn unavailable_and_invalid_routers_are_not_probed() {
    let probe = Probe::default();
    let mut link = Wire::default();
    for ip in [
        Ipv4State {
            address: [0; 4],
            ..IP
        },
        Ipv4State {
            gateway: None,
            ..IP
        },
        Ipv4State {
            gateway: Some([198, 51, 100, 255]),
            ..IP
        },
    ] {
        probe.bind(Some(ip));
        probe.poll(&mut link, Wire::submit);
        assert!(link.sent.is_empty());
        assert_eq!(probe.answer(link.now), Answer::NotConfirmed);
    }
}
