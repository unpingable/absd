use super::echo_guard::{Error, Gate, Guard, LOCAL};
use crate::{
    adapter::NativeStack,
    tests::{
        link::{End, wire},
        support6::{icmp6_frame, ns},
    },
    wire6::solicited_node,
};
use absd_net::ipv6::{Config, Service};
use smoltcp::wire::Icmpv6Repr;
use std::{cell::RefCell, rc::Rc, vec::Vec};

const PEER: [u8; 16] = [0xfd, 0, 0xab, 0x5d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

#[test]
fn actual_native_responder_filters_spends_and_retires() {
    for case in ["ok", "refused", "expired", "missed", "conflict"] {
        let wire = wire();
        let local = [0x52, 0x54, 0, 0xab, 0x5d, 0x15];
        let peer = [0x52, 0x55, 0, 0, 2, 2];
        let inner = End {
            wire: wire.clone(),
            side: 0,
            mac: local,
        };
        let gate = Rc::new(RefCell::new(Gate::start(&inner, 0).unwrap()));
        let mut stack = NativeStack::open_net_with(
            Guard {
                inner,
                gate: gate.clone(),
            },
            absd_net::Config::qemu_user(),
            crate::Secret::from_test_seed(12),
        )
        .unwrap();
        stack
            .configure_ipv6(Config {
                address: LOCAL,
                prefix_len: 64,
                scope: 1,
            })
            .unwrap();
        wire.borrow_mut().now_ms += crate::engine::DAD_MS;
        stack.poll();
        gate.borrow_mut().check(&stack.link().inner).unwrap();
        assert_eq!(
            stack.engine().ipv6_state(),
            Some(crate::AddressState::Preferred)
        );
        let until = gate.borrow_mut().activate().unwrap();
        let frames = include_str!("../../../fixtures/native-ipv6-echo-responder/boundary-v2.txt");
        let literal = |s: &str| {
            let h = frames
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(name, _)| *name == s)
                .unwrap()
                .1;
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        for name in [
            "warm-ns",
            "bad-checksum",
            "short-icmp",
            "wrong-code",
            "wrong-peer",
        ] {
            wire.borrow_mut().queues[0].push_back(literal(name));
            stack.poll();
            assert_eq!(gate.borrow_mut().observe(), Err(Error::Again));
            assert_eq!(gate.borrow().effects(), 0);
        }
        assert_eq!(wire.borrow().captured[1], literal("warm-na"));
        wire.borrow_mut().queues[0].push_back(ns(
            peer,
            PEER,
            solicited_node(LOCAL),
            LOCAL,
            Some(peer),
        ));
        stack.poll();
        let mut req = icmp6_frame(
            peer,
            PEER,
            LOCAL,
            64,
            &Icmpv6Repr::EchoRequest {
                ident: 7,
                seq_no: 12,
                data: b"test",
            },
        );
        req[..6].copy_from_slice(&local);
        let prior = wire.borrow().captured.len();
        {
            let mut w = wire.borrow_mut();
            w.queues[0].extend([req.clone(), req]);
            match case {
                "refused" => w.refuse_send = true,
                "expired" => w.now_ms = until,
                "missed" => w.rx_missed += 1,
                "conflict" => w.queues[0].push_front(crate::tests::support6::na(
                    peer,
                    LOCAL,
                    crate::tests::support6::ALL_NODES,
                    LOCAL,
                    false,
                    true,
                    Some(peer),
                )),
                _ => {}
            }
        }
        stack.poll();
        assert_eq!(
            gate.borrow().effects(),
            u8::from(matches!(case, "ok" | "refused"))
        );
        if case == "ok" {
            let result = gate.borrow_mut().observe().unwrap();
            assert_eq!((result.identifier, result.sequence), (7, 12));
            assert_eq!(gate.borrow_mut().observe(), Err(Error::Spent));
            assert_eq!(gate.borrow_mut().activate(), Err(Error::Exhausted));
            assert_eq!(wire.borrow().captured.len(), prior + 1);
            gate.borrow_mut().retire();
        } else {
            assert_eq!(wire.borrow().captured.len(), prior);
        }
        assert_eq!(gate.borrow_mut().observe(), Err(Error::Stale));
    }
}
