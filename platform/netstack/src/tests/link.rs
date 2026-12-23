//! An in-memory Ethernet wire implementing `absd_net::Link`, with carrier,
//! disabled and refused-read controls and a capture of side 0's sends.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::vec::Vec;

pub struct Wire {
    pub queues: [VecDeque<Vec<u8>>; 2],
    pub now_ms: u64,
    pub link_up: bool,
    pub disabled: bool,
    pub disable_on_receive: bool,
    pub refuse_read: bool,
    pub rx_missed: u64,
    pub miss_on_send: bool,
    /// Sends fail (an I/O error) while the link still reads as up.
    pub refuse_send: bool,
    pub refuse_ethertype: Option<u16>,
    /// Every send from side 0 is copied here (a capture tap).
    pub captured: Vec<Vec<u8>>,
    pub pauses: u64,
    /// What both ends report as their NIC backend (the e1000 unless a test
    /// sets another).
    pub backend: absd_net::NicBackend,
}

pub struct End {
    pub wire: Rc<RefCell<Wire>>,
    pub side: usize,
    pub mac: [u8; 6],
}

pub fn wire() -> Rc<RefCell<Wire>> {
    Rc::new(RefCell::new(Wire {
        queues: [VecDeque::new(), VecDeque::new()],
        now_ms: 1,
        link_up: true,
        disabled: false,
        disable_on_receive: false,
        refuse_read: false,
        rx_missed: 0,
        miss_on_send: false,
        refuse_send: false,
        refuse_ethertype: None,
        captured: Vec::new(),
        pauses: 0,
        backend: absd_net::NicBackend::E1000,
    }))
}

impl absd_net::Link for End {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn backend(&self) -> absd_net::NicBackend {
        self.wire.borrow().backend
    }
    /// The smoltcp reference stack refuses to open without entropy (its ISN
    /// key; patches/smoltcp-0.14-absd-isn.patch). A host link fills a fixed
    /// pattern of its own, as absd-net's test links do.
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = (at as u8).wrapping_mul(29) ^ 0xa5 ^ self.mac[5];
        }
        Ok(())
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        if !(14..=absd_net::FRAME_MAX).contains(&frame.len()) {
            return Err(-22);
        }
        let mut wire = self.wire.borrow_mut();
        if wire.disabled || wire.refuse_send
            || wire.refuse_ethertype == Some(u16::from_be_bytes([frame[12], frame[13]]))
        {
            return Err(-5);
        }
        if !wire.link_up {
            return Err(absd_net::NIC_NO_CARRIER);
        }
        if wire.miss_on_send {
            wire.rx_missed += 1;
        }
        if self.side == 0 {
            wire.captured.push(frame.to_vec());
        }
        wire.queues[1 - self.side].push_back(frame.to_vec());
        Ok(())
    }

    fn receive(
        &mut self,
        buffer: &mut [u8; absd_net::FRAME_MAX],
        _timeout_ms: u64,
    ) -> Result<Option<usize>, i64> {
        let mut wire = self.wire.borrow_mut();
        if wire.disable_on_receive {
            wire.disabled = true;
        }
        if wire.disabled {
            return Err(-5);
        }
        Ok(wire.queues[self.side].pop_front().map(|frame| {
            buffer[..frame.len()].copy_from_slice(&frame);
            frame.len()
        }))
    }

    fn now_ms(&self) -> u64 {
        self.wire.borrow().now_ms
    }

    fn pause(&self, ms: u64) {
        let mut wire = self.wire.borrow_mut();
        wire.pauses += 1;
        wire.now_ms += ms;
    }

    fn read(&self) -> Option<absd_net::LinkReading> {
        let wire = self.wire.borrow();
        (!wire.refuse_read).then_some(absd_net::LinkReading {
            link_up: wire.link_up,
            disabled: wire.disabled,
            rx_missed: wire.rx_missed,
        })
    }
}
