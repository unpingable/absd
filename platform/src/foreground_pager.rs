//! Connect the shared pager to the phase 1 foreground endpoint.
use crate::pager::Keys;
pub use absd_runtime::foreground::DataIntent;
use absd_runtime::foreground::{Client, Error, Key};

pub fn connect() -> Result<Option<Client>, Error> {
    match Client::connect() {
        Ok(client) if client.provenance().stdout_terminal => Ok(Some(client)),
        Ok(_) => Ok(None),
        Err(Error::Unavailable) => Ok(None),
        Err(error) => Err(error),
    }
}

pub struct ForegroundKeys<'a> {
    client: &'a mut Client,
    current: Option<Key>,
}

impl<'a> ForegroundKeys<'a> {
    pub fn new(client: &'a mut Client) -> Self {
        Self {
            client,
            current: None,
        }
    }
}

impl<'a> Keys for ForegroundKeys<'a> {
    type Error = Error;

    fn next_key(&mut self) -> Result<Option<&[u8]>, Self::Error> {
        self.current = self.client.next_key()?;
        Ok(self.current.as_ref().map(Key::as_bytes))
    }

    fn release(&mut self) -> Result<(), Self::Error> {
        self.client.release()
    }
}
