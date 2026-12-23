//! Native service/engine boundary controls. These never poll the NIC and
//! discard every temporary socket before the independent Linux DNS proof.
//! Pipe closure and partial-frame expiry use real native kernel pipes;
//! they make no claim about stopping or reaping a consumer process.
use absd_netstack::adapter::NativeStack as Stack;
use absd_net::ipv6::Service as _;
use absd_net::{
    NicLink,
    ipv6::{self as v6, session::*},
};

fn request(op: u8, peer: v6::Address) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[0] = VERSION;
    bytes[1] = op;
    bytes[3] = FAMILY;
    if op == SEND {
        bytes[4..20].copy_from_slice(&peer.ip);
        bytes[20..24].copy_from_slice(&peer.scope.to_be_bytes());
        bytes[24..26].copy_from_slice(&peer.port.to_be_bytes());
    }
    bytes
}

fn response(
    session: &mut Session,
    stack: &mut Stack<NicLink>,
    request: &[u8],
    expected: u8,
) -> Result<(), String> {
    let mut reply = [0; MAX_MESSAGE];
    let size = session.request(stack, request, &mut reply);
    if size != HEADER
        || reply[0] != VERSION
        || reply[1] != request.get(1).copied().unwrap_or(0)
        || reply[2] != expected
        || reply[3] != FAMILY
        || reply[4..HEADER] != [0; HEADER - 4]
    {
        return Err(format!(
            "boundary reply size={size} status={} expected={expected}",
            reply[2]
        ));
    }
    Ok(())
}

pub fn run(stack: &mut Stack<NicLink>) -> Result<(), String> {
    let config = stack.ipv6_config().ok_or("boundary missing IPv6 config")?;
    if stack.ipv6_endpoint_count() != 0 {
        return Err("boundary requires no preexisting sockets".into());
    }
    let mut ip = [0; 16];
    ip[..4].copy_from_slice(&[0xfd, 0, 0xab, 0x5d]);
    ip[15] = 2;
    let peer = v6::Address {
        ip,
        port: 42010,
        scope: config.scope,
    };
    let grant = v6::Grant {
        local_port: 7100,
        peer,
    };
    let tx_before = stack.stats().tx_frames;
    let ns_before = stack.counters().nd_solicits;
    let mut session = Session::grant(stack, grant).map_err(|e| format!("boundary grant {e:?}"))?;
    let mut owned = Vec::new();
    let result = (|| {
        let send = request(SEND, peer);
        for (at, value) in [(0, 1), (1, 255), (2, 1), (3, 4), (27, 1)] {
            let mut malformed = send;
            malformed[at] = value;
            response(&mut session, stack, &malformed, v6::Error::Invalid.code())?;
        }
        response(
            &mut session,
            stack,
            &send[..HEADER - 1],
            v6::Error::Invalid.code(),
        )?;
        let mut trailing = send.to_vec();
        trailing.push(0);
        response(&mut session, stack, &trailing, v6::Error::Invalid.code())?;
        for op in [RECEIVE, CLOSE] {
            let mut malformed = request(op, peer);
            malformed[4] = 1;
            response(&mut session, stack, &malformed, v6::Error::Invalid.code())?;
        }
        for at in [19, 23, 25] {
            let mut denied = send;
            denied[at] ^= 1;
            response(&mut session, stack, &denied, v6::Error::Denied.code())?;
        }
        let mut oversize = vec![0; HEADER + v6::MAX_DATAGRAM + 1];
        oversize[..HEADER].copy_from_slice(&send);
        oversize[26..28].copy_from_slice(&((v6::MAX_DATAGRAM + 1) as u16).to_be_bytes());
        response(&mut session, stack, &oversize, v6::Error::Oversize.code())?;
        // No poll between submits. Only the first request may submit
        // neighbor discovery. Revocation must discard both held datagrams.
        if stack.stats().tx_frames != tx_before || stack.engine().nd_entries() != 0 {
            return Err("invalid request transmitted or neighbor already known".into());
        }
        for _ in 0..2 {
            response(&mut session, stack, &send, 0)?;
        }
        response(&mut session, stack, &send, v6::Error::Again.code())?;
        for index in 1..v6::MAX_ENDPOINTS {
            owned.push(
                stack
                    .ipv6_bind(v6::Grant {
                        local_port: grant.local_port + index as u16,
                        ..grant
                    })
                    .map_err(|e| format!("boundary slot {index} {e:?}"))?,
            );
        }
        match stack.ipv6_bind(v6::Grant {
            local_port: 7108,
            ..grant
        }) {
            Err(v6::Error::Exhausted) => {}
            Ok(endpoint) => {
                owned.push(endpoint);
                return Err("ninth endpoint accepted".into());
            }
            Err(error) => return Err(format!("ninth endpoint {error:?}")),
        }
        let stale = owned[0];
        stack
            .ipv6_close(stale)
            .map_err(|e| format!("boundary close {e:?}"))?;
        let replacement = stack
            .ipv6_bind(v6::Grant {
                local_port: 7101,
                ..grant
            })
            .map_err(|e| format!("boundary rebind {e:?}"))?;
        owned.push(replacement);
        if replacement == stale || stack.ipv6_send(stale, peer, b"") != Err(v6::Error::Stale) {
            return Err("old endpoint revived after port reuse".into());
        }
        session.revoke(stack);
        let replacement = stack
            .ipv6_bind(grant)
            .map_err(|e| format!("boundary session rebind {e:?}"))?;
        owned.push(replacement);
        response(&mut session, stack, &send, v6::Error::Stale.code())?;
        Ok(())
    })();
    // Clean up even after a failed predicate. The capture rejects any UDP
    // emitted by these endpoints when the peer advertisement arrives.
    session.revoke(stack);
    let mut cleanup = None;
    for endpoint in owned {
        if let Err(error) = stack.ipv6_close(endpoint) {
            if error != v6::Error::Stale {
                cleanup = Some(format!("boundary cleanup {error:?}"));
            }
        }
    }
    if stack.ipv6_endpoint_count() != 0 || stack.stats().tx_frames != tx_before + 1
        || stack.counters().nd_solicits != ns_before + 1
    {
        cleanup = Some("boundary socket residue or unexpected frame submission".into());
    }
    match (result, cleanup) {
        (Err(error), Some(cleanup)) => return Err(format!("{error}; {cleanup}")),
        (Err(error), None) | (Ok(()), Some(error)) => return Err(error),
        (Ok(()), None) => {}
    }
    println!(
        "IPV6 BOUNDARIES PASS malformed=9 denied=3 oversize=1 nd-held=2 retry=1 endpoints=8 stale=2 sockets=0 tx=1"
    );
    Ok(())
}

pub fn run_pipes(stack: &mut Stack<NicLink>) -> Result<(), String> {
    use v6::channel::{Channel, FRAME_TIMEOUT_MS, KernelPipe};
    let config = stack
        .ipv6_config()
        .ok_or("pipe boundary missing IPv6 config")?;
    if stack.ipv6_endpoint_count() != 0 {
        return Err("pipe boundary requires no preexisting sockets".into());
    }
    let mut ip = [0; 16];
    ip[..4].copy_from_slice(&[0xfd, 0, 0xab, 0x5d]);
    ip[15] = 2;
    let tx_before = stack.stats().tx_frames;
    for expiry in [false, true] {
        let grant = v6::Grant {
            local_port: if expiry { 7121 } else { 7120 },
            peer: v6::Address {
                ip,
                port: 42010,
                scope: config.scope,
            },
        };
        let (request_reader, request_writer) = super::pipe()?;
        let (reply_reader, reply_writer) = super::pipe()?;
        let mut writer = Some(request_writer);
        let mut io = KernelPipe {
            request_reader: request_reader.take(),
            reply_writer: reply_writer.take(),
        };
        let mut channel = Channel::grant(stack, grant).map_err(|e| format!("pipe grant {e:?}"))?;
        let mut fresh = None;
        let result = (|| {
            let n = absd_runtime::write_within(writer.as_ref().unwrap().0, &[0], 1000)
                .map_err(|e| format!("partial prefix write {e}"))?;
            if n != 1 || !channel.poll(stack, &mut io) || !channel.live() {
                return Err("partial prefix did not leave channel live".into());
            }
            if expiry {
                let start = absd_runtime::boot_millis();
                absd_runtime::sleep_ticks(FRAME_TIMEOUT_MS + 1);
                if absd_runtime::boot_millis().saturating_sub(start) <= FRAME_TIMEOUT_MS {
                    return Err("partial expiry wait did not reach its bound".into());
                }
            } else {
                drop(writer.take());
                if absd_runtime::read_within(io.request_reader, &mut [0], 1) != Ok(0) {
                    return Err("closed request pipe did not report EOF".into());
                }
            }
            if channel.poll(stack, &mut io) || channel.live() {
                return Err("interrupted/expired partial channel remained live".into());
            }
            fresh = Some(
                stack
                    .ipv6_bind(grant)
                    .map_err(|e| format!("pipe port reuse {e:?}"))?,
            );
            Ok(())
        })();
        channel.revoke(stack);
        let cleanup = fresh.map(|endpoint| stack.ipv6_close(endpoint)).transpose();
        drop((io, reply_reader, writer));
        if stack.ipv6_endpoint_count() != 0 || stack.stats().tx_frames != tx_before {
            return Err(format!(
                "pipe boundary residue or frame submission; result={result:?}"
            ));
        }
        match (result, cleanup) {
            (Err(error), Err(cleanup)) => return Err(format!("{error}; pipe cleanup {cleanup:?}")),
            (Err(error), _) => return Err(error),
            (_, Err(cleanup)) => return Err(format!("pipe cleanup {cleanup:?}")),
            (Ok(()), Ok(_)) => {}
        }
    }
    println!("IPV6 PIPE BOUNDARIES PASS eof=1 partial-expiry=1 port-reuse=2 sockets=0");
    Ok(())
}
