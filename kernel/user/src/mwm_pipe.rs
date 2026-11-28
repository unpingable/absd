//! Thin native Pipe adapter for the shared bounded writer state machines.
use crate::mwm_input::{InputError, Writable};
use crate::{Pipe, close};
pub struct Output(pub Pipe);
impl Writable for Output {
    fn state(&mut self) -> Result<(usize, bool), InputError> {
        let info = self.0.info().map_err(|_| InputError)?;
        Ok((info.space as usize, info.readers != 0))
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, InputError> {
        self.0.write_once(bytes).map_err(|_| InputError)
    }
    fn close(&mut self) {
        let _ = close(self.0.raw());
    }
}
