//! SSH byte reception over the served worker's engine-neutral transport.

use crate::conn::InputClose;
use absd_net::NetError;
#[cfg(target_os = "absd")]
use absd_net::serve::Service;

/// The transport may be live with nothing ready, may have reached the peer's
/// FIN, or may have failed. Only FIN is a clean SSH input close.
#[cfg(target_os = "absd")]
pub fn receive<S: Service>(
    stack: &mut S,
    stream: S::Connection,
    bytes: &mut [u8],
) -> Result<usize, InputClose> {
    read_result(stack.recv(stream, bytes))
}

fn read_result(result: Result<usize, NetError>) -> Result<usize, InputClose> {
    result.map_err(|error| match error {
        NetError::Finished => InputClose::Eof,
        _ => InputClose::Failure,
    })
}

#[cfg(test)]
#[path = "ssh_transport_tests.rs"]
mod tests;
