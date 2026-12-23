//! Single HTTP exchange for a caller-authorized peer. No DNS or redirects.
//! The caller owns the deadline and must abort on every terminal path.
//! Returned bytes remain unauthenticated until independently verified.
use absd_net::{
    appnet::http::{Response, Url},
    datagram::Address,
    stream::{self, Endpoint, Error, Grant, Service},
};

const LIMIT: usize = 1024;

pub struct Download {
    peer: Address,
    endpoint: Option<Endpoint>,
    connected: bool,
    request: Vec<u8>,
    sent: usize,
    response: Response,
    body: Vec<u8>,
}

fn failure(error: Error) -> String {
    format!("key transfer failed: {error:?}")
}

impl Download {
    pub fn new(ip: [u8; 4], port: u16) -> Self {
        let [a, b, c, d] = ip;
        let url = Url {
            host: format!("{a}.{b}.{c}.{d}"),
            port,
            path: "/key".into(),
        };
        Self {
            peer: Address { ip, port },
            endpoint: None,
            connected: false,
            request: url.request().into_bytes(),
            sent: 0,
            response: Response::new(),
            body: Vec::new(),
        }
    }

    pub fn abort<S: Service + ?Sized>(&mut self, stack: &mut S) {
        if let Some(endpoint) = self.endpoint.take() {
            let _ = stack.stream_abort(endpoint);
        }
    }

    pub fn step<S: Service + ?Sized>(
        &mut self,
        stack: &mut S,
        cursor: &mut u16,
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(endpoint) = self.endpoint else {
            // Same local port range and collision bound as StackNic.
            for _ in 0..=stream::MAX_ENDPOINTS {
                let local_port = 32768 + *cursor % 16384;
                *cursor = cursor.wrapping_add(1);
                let grant = Grant {
                    local_port,
                    peer: self.peer,
                    connect_timeout_ms: 10_000,
                    lifetime_ms: 10_000,
                };
                match stack.stream_grant(grant) {
                    Ok(endpoint) => {
                        self.endpoint = Some(endpoint);
                        return Ok(None);
                    }
                    Err(Error::InUse) => continue,
                    Err(e) => return Err(failure(e)),
                }
            }
            return Err(failure(Error::InUse));
        };
        if !self.connected {
            match stack.stream_connect(endpoint) {
                Ok(status) => self.connected = status.connected,
                Err(Error::Again) => {}
                Err(e) => return Err(failure(e)),
            }
            return Ok(None);
        }
        if self.sent < self.request.len() {
            match stack.stream_write(endpoint, &self.request[self.sent..]) {
                Ok(n) if n <= self.request.len() - self.sent => self.sent += n,
                Ok(_) => return Err(failure(Error::Invalid)),
                Err(Error::Again) => {}
                Err(e) => return Err(failure(e)),
            }
            return Ok(None);
        }
        let mut bytes = [0; stream::MAX_IO];
        match stack.stream_read(endpoint, &mut bytes) {
            Ok(n) if n <= bytes.len() => self.consume(Some(&bytes[..n])),
            Ok(_) => Err(failure(Error::Invalid)),
            Err(Error::Again) => Ok(None),
            Err(Error::Eof) => self.consume(None),
            Err(e) => Err(failure(e)),
        }
    }

    fn consume(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, String> {
        match input {
            Some(bytes) => self
                .response
                .feed(bytes, &mut self.body)
                .map_err(|_| "invalid key response framing")?,
            None => self.response.finish()?,
        }
        if self.body.len() > LIMIT {
            return Err("key response exceeds 1024 bytes".into());
        }
        if !self.response.done() {
            return Ok(None);
        }
        if self.response.status != 200 || self.body.is_empty() {
            return Err("expected HTTP 200 with a public key".into());
        }
        Ok(Some(std::mem::take(&mut self.body)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_request_and_segmented_reply() {
        let mut d = Download::new([10, 0, 2, 100], 8080);
        assert!(
            d.request
                .starts_with(b"GET /key HTTP/1.1\r\nHost: 10.0.2.100:8080\r\n")
        );
        assert_eq!(
            d.consume(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na"))
                .unwrap(),
            None
        );
        assert_eq!(d.consume(Some(b"bc")).unwrap(), Some(b"abc".to_vec()));
    }

    #[test]
    fn reject_redirect_truncation_and_oversize() {
        let fresh = || Download::new([10, 0, 2, 100], 8080);
        assert!(
            fresh()
                .consume(Some(b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n"))
                .is_err()
        );
        let mut d = fresh();
        assert_eq!(
            d.consume(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na"))
                .unwrap(),
            None
        );
        assert!(d.consume(None).is_err());
        let mut d = fresh();
        assert_eq!(
            d.consume(Some(b"HTTP/1.1 200 OK\r\nContent-Length: 1025\r\n\r\na"))
                .unwrap(),
            None
        );
        assert!(d.consume(Some(&[b'b'; LIMIT])).is_err());
    }
}
