//! Native pre-authentication admission, shared with host TCP-stack tests.
//! Generic over `absd_net::serve::Service`, so it runs unchanged on the
//! smoltcp `Stack` (the default) or the ABSD engine (#156 N2).
use absd_net::Ipv4Address;
use absd_net::serve::Service;

fn peer_of<S: Service>(stack: &mut S, connection: S::Connection) -> Option<(Ipv4Address, u16)> {
    stack
        .remote(connection)
        .ok()
        .flatten()
        .map(|(ip, port)| (Ipv4Address::from(ip), port))
}

// Accepted unauthenticated connections only; independent of the global cap.
pub const PREAUTH_PER_SOURCE: usize = 2;

/// Send a refusal without constructing a sunset runner or a session slot.
/// RFC 4253 sections 4.2, 6 and 11.1: identification, then an unencrypted
/// SSH_MSG_DISCONNECT with SSH_DISCONNECT_TOO_MANY_CONNECTIONS (12).
fn source_refusal() -> Vec<u8> {
    refusal(b"Too many unauthenticated connections from this source (limit 2)")
}

fn refusal(description: &[u8]) -> Vec<u8> {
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
pub fn accept<S: Service>(
    stack: &mut S,
    listener: S::Listener,
    mut allow: impl FnMut(Option<(Ipv4Address, u16)>) -> bool,
) -> Option<(S::Connection, (Ipv4Address, u16))> {
    while let Some(connection) = stack.accept(listener) {
        let peer = peer_of(stack, connection);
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

/// Refuse one globally excess connection without creating an SSH session.
///
/// A refusal can retain its TCP buffers until the two-second close deadline.
/// While any close is outstanding, leave further connections in the existing
/// bounded listener backlog. This creates no new queue and limits this path
/// to one additional retained socket and one accept/send per event-loop pass.
pub fn refuse_global<S: Service>(
    stack: &mut S,
    listener: S::Listener,
    limit: usize,
    mut report: impl FnMut(Option<(Ipv4Address, u16)>),
) {
    if stack.closing_count() != 0 {
        return;
    }
    let Some(connection) = stack.accept(listener) else {
        return;
    };
    let peer = peer_of(stack, connection);
    report(peer);
    if peer.is_some() {
        let description = format!(
            "Too many SSH connections (limit {limit}); close an existing session and retry"
        );
        let bytes = refusal(description.as_bytes());
        match stack.send(connection, &bytes) {
            Ok(n) if n == bytes.len() => {
                stack.close_with_timeout(connection, 2_000)
                    .expect("global refusal socket close");
                return;
            }
            result => eprintln!("SSH GLOBAL REPLY FAILED source={peer:?} queued={result:?}"),
        }
    }
    // Unknown peer or a transport that cannot queue the complete packet.
    stack.abort(connection).expect("global refusal socket abort");
}
