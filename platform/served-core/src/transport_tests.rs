use super::*;
use std::cell::Cell;

#[cfg(feature = "dhcpv4")]
struct Port<'a>(&'a Cell<bool>);

#[cfg(feature = "dhcpv4")]
impl absd_net::Link for Port<'_> {
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 1]
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn pause(&self, _: u64) {}
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        bytes.fill(0x5a);
        Ok(())
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.0
            .set(frame.get(278..285) == Some(&[99, 130, 83, 99, 53, 1, 1]));
        Ok(())
    }
    fn receive(&mut self, _: &mut [u8; absd_net::FRAME_MAX], _: u64) -> Result<Option<usize>, i64> {
        Ok(None)
    }
}

#[test]
fn startup_refusals_keep_the_nic_and_engine_diagnostics_distinct() {
    let touched_engine = Cell::new(false);
    let absent: Result<(_, Option<()>), _> = start_with(
        Err::<(), _>(NetError::NoNic),
        true,
        |_| panic!("no link to filter"),
        |_| {
            touched_engine.set(true);
            Ok::<(), NetError>(())
        },
    );
    assert_eq!(absent, Err("nic: NoNic".into()));
    assert!(!touched_engine.get());

    let refused = start_with(
        Ok(7_u8),
        true,
        |link| (link + 1, ()),
        |link| {
            assert_eq!(link, 8);
            Err::<(), _>(NetError::Nic(-5))
        },
    );
    assert_eq!(refused, Err("stack: Nic(-5)".into()));
}

#[test]
fn startup_installs_only_the_selected_filter_before_opening_the_engine() {
    for enabled in [false, true] {
        let installed = Cell::new(false);
        let result = start_with(
            Ok(false),
            enabled,
            |filtered| {
                assert!(!filtered);
                assert!(!installed.replace(true));
                (true, "same filter observer")
            },
            |filtered| {
                assert_eq!(filtered, enabled);
                assert_eq!(installed.get(), enabled);
                Ok::<_, NetError>("engine")
            },
        );
        assert_eq!(
            result,
            Ok(("engine", enabled.then_some("same filter observer")))
        );
    }
}

#[cfg(feature = "dhcpv4")]
#[test]
fn native_cold_dhcp_starts_without_a_static_address() {
    let discovered = Cell::new(false);
    let network = crate::etc::parse_network(b"address dhcp\n").unwrap();
    let invalid_static = crate::etc::Network {
        dhcp: false,
        ..network
    };
    assert!(open_stack(Port(&discovered), invalid_static).is_err());
    let mut stack = open_stack(Port(&discovered), network).unwrap();
    stack.enable_dhcp().unwrap();
    stack.poll();
    assert!(discovered.get(), "no DHCPDISCOVER");
    let binding = stack.ipv4_binding();
    assert!(binding.dhcp && binding.ipv4.is_none());
}

#[cfg(feature = "dhcpv4")]
#[test]
fn native_addressing_transitions_replace_the_whole_binding() {
    let discovered = Cell::new(false);
    let network = crate::etc::Network::QEMU_PRIVATE;
    let mut stack = open_stack(Port(&discovered), network).unwrap();
    assert_eq!(
        stack.ipv4_binding(),
        absd_net::serve::Ipv4Binding {
            dhcp: false,
            ipv4: Some(absd_net::serve::Ipv4State {
                address: network.address,
                prefix: network.prefix_len,
                gateway: network.gateway,
            }),
            resolver: None,
            generation: 0,
        }
    );

    stack.enable_dhcp().unwrap();
    assert_eq!(stack.ipv4_source(), absd_net::serve::Ipv4Source::Dhcp);
    assert_eq!(
        stack.ipv4_binding(),
        absd_net::serve::Ipv4Binding {
            dhcp: true,
            ipv4: None,
            resolver: None,
            generation: 1,
        }
    );

    stack
        .reconfigure_ipv4(absd_net::Config {
            address: network.address.into(),
            prefix_len: network.prefix_len,
            gateway: network.gateway.map(Into::into),
            rx_buffer: 64 * 1024,
            tx_buffer: 64 * 1024,
        })
        .unwrap();
    assert_eq!(
        stack.ipv4_binding(),
        absd_net::serve::Ipv4Binding {
            dhcp: false,
            ipv4: Some(absd_net::serve::Ipv4State {
                address: network.address,
                prefix: network.prefix_len,
                gateway: network.gateway,
            }),
            resolver: None,
            generation: 2,
        }
    );
}

#[cfg(feature = "dhcpv4")]
mod virtual_peer {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const SERVER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const SERVER: [u8; 4] = [192, 0, 2, 1];
    const ADDRESS: [u8; 4] = [192, 0, 2, 100];
    const RESOLVER: [u8; 4] = [198, 51, 100, 53];

    #[derive(Default)]
    pub struct Wire {
        pub now_ms: u64,
        pub sent: Vec<Vec<u8>>,
        received: VecDeque<Vec<u8>>,
        entropy: u8,
    }

    pub struct Port(Rc<RefCell<Wire>>);

    impl absd_net::Link for Port {
        fn mac(&self) -> [u8; 6] {
            MAC
        }
        fn now_ms(&self) -> u64 {
            self.0.borrow().now_ms
        }
        fn pause(&self, ms: u64) {
            self.0.borrow_mut().now_ms += ms;
        }
        fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
            let mut wire = self.0.borrow_mut();
            wire.entropy = wire.entropy.wrapping_add(1);
            bytes.fill(wire.entropy);
            Ok(())
        }
        fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
            self.0.borrow_mut().sent.push(frame.to_vec());
            Ok(())
        }
        fn receive(
            &mut self,
            buffer: &mut [u8; absd_net::FRAME_MAX],
            _: u64,
        ) -> Result<Option<usize>, i64> {
            Ok(self.0.borrow_mut().received.pop_front().map(|frame| {
                buffer[..frame.len()].copy_from_slice(&frame);
                frame.len()
            }))
        }
    }

    fn reply(wire: &Rc<RefCell<Wire>>, kind: u8) {
        reply_with_resolver(wire, kind, RESOLVER);
    }

    fn reply_with_resolver(wire: &Rc<RefCell<Wire>>, kind: u8, resolver: [u8; 4]) {
        let mut wire = wire.borrow_mut();
        let sent = wire.sent.last().unwrap();
        let mut options = vec![53, 1, kind, 54, 4];
        options.extend(SERVER);
        options.extend([1, 4, 255, 255, 255, 0, 3, 4]);
        options.extend(SERVER);
        options.extend([6, 4]);
        options.extend(resolver);
        options.extend([51, 4, 0, 0, 0, 120, 255]);
        let mut frame = vec![0; 42 + 240 + options.len()];
        let ip_length = (frame.len() - 14) as u16;
        let udp_length = (frame.len() - 34) as u16;
        frame[..6].copy_from_slice(&MAC);
        frame[6..12].copy_from_slice(&SERVER_MAC);
        frame[12..16].copy_from_slice(&[8, 0, 0x45, 0]);
        frame[16..18].copy_from_slice(&ip_length.to_be_bytes());
        frame[22..24].copy_from_slice(&[64, 17]);
        frame[26..30].copy_from_slice(&SERVER);
        frame[30..34].copy_from_slice(&ADDRESS);
        frame[34..38].copy_from_slice(&[0, 67, 0, 68]);
        frame[38..40].copy_from_slice(&udp_length.to_be_bytes());
        frame[42..45].copy_from_slice(&[2, 1, 6]);
        frame[46..50].copy_from_slice(&sent[46..50]);
        frame[58..62].copy_from_slice(&ADDRESS);
        frame[70..76].copy_from_slice(&MAC);
        frame[278..282].copy_from_slice(&[99, 130, 83, 99]);
        frame[282..].copy_from_slice(&options);
        let checksum = frame[14..34].chunks_exact(2).fold(0_u32, |sum, word| {
            sum + u32::from(u16::from_be_bytes([word[0], word[1]]))
        });
        let checksum = !((checksum & 0xffff) + (checksum >> 16)) as u16;
        frame[24..26].copy_from_slice(&checksum.to_be_bytes());
        wire.received.push_back(frame);
    }

    #[test]
    fn served_poll_drives_native_dhcp_acquisition_expiry_and_reacquisition() {
        let wire = Rc::new(RefCell::new(Wire::default()));
        let network = crate::etc::parse_network(b"address dhcp\n").unwrap();
        let mut stack = open_stack(Port(wire.clone()), network).unwrap();
        stack.enable_dhcp().unwrap();
        let listener = stack.listen(22, 4).unwrap();
        assert_eq!(stack.listener_address(22), None);
        for generation in [1, 3] {
            let start = wire.borrow().now_ms;
            stack.poll();
            reply(&wire, 2);
            stack.poll();
            stack.poll();
            reply(&wire, 5);
            stack.poll();
            for delta in (0..=11500).step_by(100) {
                wire.borrow_mut().now_ms = start + delta;
                stack.poll();
            }
            assert_eq!(
                stack.ipv4_binding(),
                absd_net::serve::Ipv4Binding {
                    dhcp: true,
                    ipv4: Some(absd_net::serve::Ipv4State {
                        address: ADDRESS,
                        prefix: 24,
                        gateway: Some(SERVER),
                    }),
                    resolver: Some(RESOLVER),
                    generation,
                }
            );
            assert_eq!(stack.listener_address(22), Some(ADDRESS));
            assert!(stack.dhcp_lease().is_some());
            assert_eq!(stack.listener_address(23), None);
            wire.borrow_mut().now_ms = start + 120000;
            stack.poll();
            assert_eq!(
                stack.ipv4_binding(),
                absd_net::serve::Ipv4Binding {
                    dhcp: true,
                    ipv4: None,
                    resolver: None,
                    generation: generation + 1,
                }
            );
            assert_eq!(stack.listener_address(22), None);
            wire.borrow_mut().now_ms += 1001;
        }
        stack.unlisten(listener).unwrap();
    }

    #[test]
    fn renewal_and_rebinding_preserve_listener_until_the_extended_expiry() {
        for renewed_at in [60_000, 105_000] {
            let wire = Rc::new(RefCell::new(Wire::default()));
            let network = crate::etc::parse_network(b"address dhcp\n").unwrap();
            let mut stack = open_stack(Port(wire.clone()), network).unwrap();
            stack.enable_dhcp().unwrap();
            let listener = stack.listen(22, 4).unwrap();
            stack.poll();
            reply(&wire, 2);
            stack.poll();
            stack.poll();
            reply(&wire, 5);
            stack.poll();
            for delta in (0..=11500).step_by(100) {
                wire.borrow_mut().now_ms = delta;
                stack.poll();
            }
            let binding = stack.ipv4_binding();
            assert_eq!(binding.resolver, Some(RESOLVER));
            assert_eq!(stack.listener_address(22), Some(ADDRESS));

            // A 120-second lease defaults to T1=60 and T2=105 seconds.
            // In the second run the unicast renewal gets no reply.
            let mut late_ack = None;
            for at in [60_000, 82_500, 105_000] {
                let before = wire.borrow().sent.len();
                wire.borrow_mut().now_ms = at;
                stack.poll();
                let snapshot = wire.borrow();
                assert!(snapshot.sent.len() > before);
                let request = snapshot.sent.last().unwrap();
                assert_eq!(request[282..285], [53, 1, 3]);
                assert_eq!(request[54..58], ADDRESS);
                if at < 105_000 {
                    assert_eq!(request[..6], SERVER_MAC);
                    assert_eq!(request[30..34], SERVER);
                } else {
                    assert_eq!(request[..6], [255; 6]);
                    assert_eq!(request[30..34], [255; 4]);
                }
                drop(snapshot);
                if at == renewed_at {
                    break;
                }
                if at == 60_000 {
                    // Make a stale acceptance observable even if the lease
                    // duration happens to match the eventual T2 response.
                    reply_with_resolver(&wire, 5, [198, 51, 100, 54]);
                    late_ack = Some(wire.borrow_mut().received.pop_front().unwrap());
                }
            }
            if let Some(old) = late_ack {
                // A delayed T1 reply cannot replace the T2 transaction.
                assert_ne!(old[46..50], wire.borrow().sent.last().unwrap()[46..50]);
                wire.borrow_mut().received.push_back(old);
                stack.poll();
                assert!(wire.borrow().received.is_empty());
                assert_eq!(stack.ipv4_binding(), binding);
            }
            wire.borrow_mut().now_ms = renewed_at + 100;
            reply(&wire, 5);
            stack.poll();
            for at in [120_000, renewed_at + 119_999] {
                wire.borrow_mut().now_ms = at;
                stack.poll();
                assert_eq!(stack.ipv4_binding(), binding);
                assert_eq!(stack.listener_address(22), Some(ADDRESS));
            }
            wire.borrow_mut().now_ms = renewed_at + 120_000;
            stack.poll();
            assert_eq!(stack.listener_address(22), None);
            assert_eq!(stack.ipv4_binding().resolver, None);
            assert_eq!(stack.ipv4_binding().generation, binding.generation + 1);
            stack.unlisten(listener).unwrap();
        }
    }

    #[test]
    fn invalid_static_replacement_preserves_the_native_lease() {
        let wire = Rc::new(RefCell::new(Wire::default()));
        let network = crate::etc::parse_network(b"address dhcp\n").unwrap();
        let mut stack = open_stack(Port(wire.clone()), network).unwrap();
        stack.enable_dhcp().unwrap();
        let start = wire.borrow().now_ms;
        stack.poll();
        reply(&wire, 2);
        stack.poll();
        stack.poll();
        reply(&wire, 5);
        stack.poll();
        for delta in (0..=11500).step_by(100) {
            wire.borrow_mut().now_ms = start + delta;
            stack.poll();
        }
        let before = stack.ipv4_binding();
        assert!(before.dhcp && before.ipv4.is_some() && before.resolver.is_some());
        let sent = wire.borrow().sent.len();
        for (address, gateway, prefix_len, tx_buffer) in [
            ([10, 0, 0, 1], Some([127, 0, 0, 1]), 1, 64 * 1024),
            ([192, 0, 2, 100], Some([192, 0, 2, 1]), 24, 535),
        ] {
            let error = stack.reconfigure_ipv4(absd_net::Config {
                address: address.into(),
                prefix_len,
                gateway: gateway.map(Into::into),
                rx_buffer: 64 * 1024,
                tx_buffer,
            });
            assert_eq!(error, Err(absd_net::NetError::Config));
            assert_eq!(stack.ipv4_binding(), before);
            assert_eq!(wire.borrow().sent.len(), sent, "refusal emitted RELEASE");
            stack.poll();
            assert_eq!(stack.ipv4_binding(), before);
        }
        let ipv4 = before.ipv4.unwrap();
        stack
            .reconfigure_ipv4(absd_net::Config {
                address: ipv4.address.into(),
                prefix_len: ipv4.prefix,
                gateway: ipv4.gateway.map(Into::into),
                rx_buffer: 64 * 1024,
                tx_buffer: 536,
            })
            .unwrap();
        assert_eq!(
            stack.ipv4_binding(),
            absd_net::serve::Ipv4Binding {
                dhcp: false,
                ipv4: Some(ipv4),
                resolver: None,
                generation: before.generation + 1,
            }
        );
    }
}
