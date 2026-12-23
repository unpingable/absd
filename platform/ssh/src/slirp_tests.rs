//! Replay the initial exchange over an in-memory Ethernet link.
use super::AddressOwner;
use crate::transport_wire::{Op, Packet};
use absd_fsd::net_status::Dhcp;
use absd_net::serve::Service;
use std::{cell::RefCell, rc::Rc};

const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const XID: [u8; 4] = 0x50d6a6d5u32.to_be_bytes();

// First 128 bytes of the census replies, including the original IP and UDP
// checksums. Reconstruct the truncated tail using libslirp's BOOTP layout.
// Both UDP checksums must validate in the production parser.
fn reply(ack: bool) -> Vec<u8> {
    let mut f = vec![0; 590];
    f[..6].fill(255);
    f[6..18].copy_from_slice(&[0x52, 0x55, 10, 0, 2, 2, 8, 0, 0x45, 0x10, 2, 0x40]);
    f[19] = u8::from(ack);
    f[22..30].copy_from_slice(&[64, 17, 0x6c, if ack { 0x9b } else { 0x9c }, 10, 0, 2, 2]);
    f[30..34].fill(255);
    f[34..40].copy_from_slice(&[0, 67, 0, 68, 2, 44]);
    f[40..42].copy_from_slice(if ack { &[0xc0, 0xc5] } else { &[0xc3, 0xc5] });
    f[42..46].copy_from_slice(&[2, 1, 6, 0]);
    f[46..50].copy_from_slice(&XID);
    f[58..66].copy_from_slice(&[10, 0, 2, 15, 10, 0, 2, 2]);
    f[70..76].copy_from_slice(&MAC);
    f[278..285].copy_from_slice(&[99, 130, 83, 99, 53, 1, if ack { 5 } else { 2 }]);
    f[285..291].copy_from_slice(&[54, 4, 10, 0, 2, 2]);
    f[291..297].copy_from_slice(&[1, 4, 255, 255, 255, 0]);
    f[297..303].copy_from_slice(&[3, 4, 10, 0, 2, 2]);
    f[303..309].copy_from_slice(&[6, 4, 10, 0, 2, 3]);
    f[309..316].copy_from_slice(&[51, 4, 0, 1, 0x51, 0x80, 255]);
    f
}

#[derive(Default)]
struct Wire {
    now: u64,
    rx: Option<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
pub(super) struct Port(Rc<RefCell<Wire>>);

impl absd_net::Link for Port {
    fn mac(&self) -> [u8; 6] {
        MAC
    }
    fn now_ms(&self) -> u64 {
        self.0.borrow().now
    }
    fn pause(&self, ms: u64) {
        self.0.borrow_mut().now += ms;
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        // Deterministic host test only.
        for (b, seed) in bytes.iter_mut().zip(XID.into_iter().cycle()) {
            *b = seed;
        }
        Ok(())
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.0.borrow_mut().tx.push(frame.to_vec());
        Ok(())
    }
    fn receive(
        &mut self,
        buf: &mut [u8; absd_net::FRAME_MAX],
        _: u64,
    ) -> Result<Option<usize>, i64> {
        Ok(self.0.borrow_mut().rx.take().map(|f| {
            buf[..f.len()].copy_from_slice(&f);
            f.len()
        }))
    }
}

fn acquire(port: Port, mut stack: impl AddressOwner + Service) {
    let key = sunset::SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[1; 32]));
    let mut transport = crate::split::Link::open([1; 32], 1, &key).unwrap();
    let mut init = Vec::new();
    let mut sent_at = None;
    // The second client packet arrives 588 ms after the first. The
    // captured xid selects 804 ms of jitter and 1804/1306 ms probe gaps.
    for now in [0, 588, 589, 1393, 3197, 4503, 6503, 8503, 10000, 10503] {
        port.0.borrow_mut().now = now;
        if now == 588 || now == 589 {
            port.0.borrow_mut().rx = Some(reply(now == 589));
        }
        stack.poll();
        let lease = stack.drive_address().unwrap();
        transport
            .step(
                || now,
                lease.1 != 0,
                |bytes| {
                    sent_at.get_or_insert(now);
                    init.extend_from_slice(bytes);
                    Ok(true)
                },
                &[],
                &mut [],
            )
            .unwrap();
        if sent_at == Some(now) {
            let request = absd_fsd::generation::Request::decode(&init[8..64]).unwrap();
            let ready = Packet::new(request, 0, Op::Ready, &[]).encode();
            transport
                .step(|| now, lease.1 != 0, |_| panic!(), &ready, &mut [])
                .unwrap();
            assert!(transport.ready());
        }
        if now == 0 || now == 588 {
            let f = port.0.borrow_mut().tx.pop().unwrap();
            assert_eq!(&f[46..50], &XID);
            assert_eq!(&f[282..285], &[53, 1, if now == 0 { 1 } else { 3 }]);
            if now == 588 {
                assert_eq!(&f[294..306], &[50, 4, 10, 0, 2, 15, 54, 4, 10, 0, 2, 2]);
            }
        }
        if now < 10503 {
            assert_eq!(lease, (Dhcp::Acquiring, 0));
            assert!(stack.effective_ipv4().is_none());
        } else {
            assert!(matches!(lease.0, Dhcp::BoundWithRenewal(_)));
            assert!(lease.1 > now);
        }
    }
    assert_eq!(port.0.borrow().tx.len(), 5);
    for (i, frame) in port.0.borrow().tx.iter().enumerate() {
        assert_eq!(frame[12..14], [8, 6]);
        assert_eq!(frame[28..32], if i < 3 { [0; 4] } else { [10, 0, 2, 15] });
        assert_eq!(frame[38..42], [10, 0, 2, 15]);
    }
    let ip = stack.effective_ipv4().unwrap();
    assert_eq!(ip.address, [10, 0, 2, 15]);
    assert_eq!(ip.gateway, Some([10, 0, 2, 2]));
    assert_eq!(stack.lease_dns(), Some([10, 0, 2, 3]));
    assert_eq!(sent_at, Some(10503), "DHCP consumed the SSH startup budget");
    let route = stack.listen(22, 4).unwrap();
    stack.unlisten(route).unwrap();
}

#[test]
fn slirp_lease_precedes_transport_start() {
    let port = Port::default();
    let secret = absd_netstack::Secret::from_test_seed(156);
    acquire(
        port.clone(),
        absd_netstack::adapter::NativeStack::open_managed_with(port, None, secret).unwrap(),
    );
}
