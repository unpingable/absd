//! Native pre-authentication admission, shared with host TCP-stack tests.
use absd_net::{Connection, Ipv4Address, Link, Listener, Stack};

// Accepted unauthenticated connections only; independent of the global cap.
pub const PREAUTH_PER_SOURCE: usize = 2;

/// Send a refusal without constructing a sunset runner or a session slot.
/// RFC 4253 sections 4.2, 6 and 11.1: identification, then an unencrypted
/// SSH_MSG_DISCONNECT with SSH_DISCONNECT_TOO_MANY_CONNECTIONS (12).
fn source_refusal() -> Vec<u8> {
    let description = b"Too many unauthenticated connections from this source (limit 2)";
    let mut payload = vec![1]; // SSH_MSG_DISCONNECT
    payload.extend_from_slice(&12u32.to_be_bytes());
    payload.extend_from_slice(&(description.len() as u32).to_be_bytes());
    payload.extend_from_slice(description);
    payload.extend_from_slice(&0u32.to_be_bytes()); // empty language tag
    // Cleartext packets have an eight-byte block size and >=4 padding bytes.
    let padding = 4 + (8 - (4 + 1 + payload.len() + 4) % 8) % 8;
    let mut bytes = b"SSH-2.0-ABSD\r\n".to_vec();
    bytes.extend_from_slice(&((1 + payload.len() + padding) as u32).to_be_bytes());
    bytes.push(padding as u8);
    bytes.extend_from_slice(&payload);
    bytes.resize(bytes.len() + padding, 0);
    bytes
}

/// The caller logs the admission decision. Known-source refusals get a
/// client-visible reason before FIN; unknown peers retain the abort path.
pub fn accept<L: Link>(
    stack: &mut Stack<L>,
    listener: Listener,
    mut allow: impl FnMut(Option<(Ipv4Address, u16)>) -> bool,
) -> Option<(Connection, (Ipv4Address, u16))> {
    while let Some(connection) = stack.accept(listener) {
        let peer = stack.remote(connection).ok().flatten();
        let permitted = allow(peer);
        if let (true, Some(peer)) = (permitted, peer) {
            return Some((connection, peer));
        }
        if peer.is_some() {
            let bytes = source_refusal();
            // A fresh native socket has an empty 64 KiB TX buffer. Do not
            // silently truncate if a different stack configuration cannot fit.
            match stack.send(connection, &bytes) {
                Ok(n) if n == bytes.len() => {
                    // Refusals hold no session slot, so bound their TCP
                    // buffers even when a peer never ACKs or sends FIN.
                    stack
                        .close_with_timeout(connection, 2_000)
                        .expect("refused SSH socket close");
                    continue;
                }
                result => eprintln!("SSH PREAUTH REPLY FAILED source={peer:?} queued={result:?}"),
            }
        }
        stack.abort(connection).expect("refused SSH socket abort");
    }
    None
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
