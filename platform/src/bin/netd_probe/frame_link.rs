//! The frame test alone intercepts its control EtherType. Raw sends use
//! the same NIC and never enter the production engine's public interface.
use absd_net::{FRAME_MAX, Link};
use std::cell::{Cell, RefCell};

pub struct FrameLink<L> {
    inner: RefCell<L>,
    control: RefCell<Option<Vec<u8>>>,
    pub received: Cell<u64>,
    pub sent: Cell<u64>,
}

impl<L: Link> FrameLink<L> {
    pub fn new(link: L) -> Self {
        Self {
            inner: RefCell::new(link),
            control: RefCell::new(None),
            received: Cell::new(0),
            sent: Cell::new(0),
        }
    }

    pub fn take(&self) -> Option<Vec<u8>> {
        self.control.take()
    }

    pub fn reply(&self, frame: &[u8]) -> Result<(), i64> {
        self.inner.borrow_mut().send(frame)?;
        self.sent.set(self.sent.get() + 1);
        Ok(())
    }
}

impl<L: Link> Link for FrameLink<L> {
    fn mac(&self) -> [u8; 6] {
        self.inner.borrow().mac()
    }
    fn send(&mut self, frame: &[u8]) -> Result<(), i64> {
        self.inner.get_mut().send(frame)
    }
    fn receive(
        &mut self,
        buffer: &mut [u8; FRAME_MAX],
        timeout: u64,
    ) -> Result<Option<usize>, i64> {
        // Stop at the control frame until its counter snapshot is consumed.
        if self.control.get_mut().is_some() {
            return Ok(None);
        }
        let next = self.inner.get_mut().receive(buffer, timeout)?;
        if let Some(n @ 14..=FRAME_MAX) = next
            && buffer[12..14] == super::CONTROL_ETHERTYPE.to_be_bytes()
        {
            self.received.set(self.received.get() + 1);
            *self.control.get_mut() = Some(buffer[..n].to_vec());
            return Ok(None);
        }
        Ok(next)
    }
    fn now_ms(&self) -> u64 {
        self.inner.borrow().now_ms()
    }
    fn pause(&self, ms: u64) {
        self.inner.borrow().pause(ms);
    }
    fn link_up(&self) -> bool {
        self.inner.borrow().link_up()
    }
    fn disabled(&self) -> bool {
        self.inner.borrow().disabled()
    }
    fn read(&self) -> Option<absd_net::LinkReading> {
        self.inner.borrow().read()
    }
    fn backend(&self) -> absd_net::NicBackend {
        self.inner.borrow().backend()
    }
    fn readiness_handle(&self) -> Option<u64> {
        self.inner.borrow().readiness_handle()
    }
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        self.inner.get_mut().fill_entropy(bytes)
    }
}
