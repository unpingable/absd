//! The same strictly bounded V2 framing loop carries a scoped stream handler.
use super::*;
#[cfg(target_os = "absd")]
pub use crate::ipv6::channel::KernelPipe;
pub use crate::ipv6::channel::{FRAME_TIMEOUT_MS, Handler, Pipe, transact};
impl<S: Service + ?Sized> Handler<S> for Session {
    fn request(&mut self, stack: &mut S, request: &[u8], reply: &mut [u8; MAX_MESSAGE]) -> usize {
        self.request(stack, request, reply)
    }
    fn revoke(&mut self, stack: &mut S) {
        self.revoke(stack)
    }
}
pub struct Channel {
    inner: crate::ipv6::channel::Channel<Session>,
}
impl Channel {
    pub fn grant<S: Service + ?Sized>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            inner: crate::ipv6::channel::Channel::new(Session::grant(stack, grant)?),
        })
    }
    pub fn live(&self) -> bool {
        self.inner.live()
    }
    pub fn poll<S: Service + crate::ipv6::Service + ?Sized, P: Pipe>(&mut self, stack: &mut S, pipe: &mut P) -> bool {
        self.inner.poll(stack, pipe)
    }
    pub fn revoke<S: Service + crate::ipv6::Service + ?Sized>(&mut self, stack: &mut S) {
        self.inner.revoke(stack)
    }
}
