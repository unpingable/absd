use crate::transport_wire::*;
use sunset::{ChanData, ChanFail, ChanHandle, Event, PubKey, Runner, ServEvent, SignKey};
type Reply = (Op, Vec<u8>);
fn empty(op: Op) -> Reply {
    (op, Vec::new())
}
fn count(n: usize) -> Reply {
    (Op::Ok, (n as u32).to_le_bytes().to_vec())
}

pub(crate) struct Engine {
    runner: Runner<'static, sunset::Server>,
    channel: Option<ChanHandle>,
    eof: bool,
    closed: bool,
    resume: bool,
}
impl Engine {
    pub(crate) fn new() -> Self {
        Self {
            runner: Runner::new_server_owned(),
            channel: None,
            eof: false,
            closed: false,
            resume: false,
        }
    }
    pub(crate) fn turn(
        &mut self,
        op: Op,
        b: &[u8],
        host: &SignKey,
        mut ask: impl FnMut(Op, &[u8]) -> bool,
    ) -> Result<Reply, ()> {
        let r = &mut self.runner;
        match op {
            Op::Input => {
                return Ok(count(if !self.resume && r.is_input_ready() {
                    r.input(b).map_err(|_| ())?
                } else {
                    0
                }));
            }
            Op::Poll => {}
            _ => {
                let c = self.channel.as_ref().ok_or(())?;
                match op {
                    Op::Output | Op::ErrorOutput => {
                        let d = if op == Op::Output {
                            ChanData::Normal
                        } else {
                            ChanData::Stderr
                        };
                        let n = r
                            .write_channel_ready(c, d)
                            .map_err(|_| ())?
                            .ok_or(())?
                            .min(b.len());
                        return Ok(count(if n == 0 {
                            0
                        } else {
                            r.write_channel(c, d, &b[..n]).map_err(|_| ())?
                        }));
                    }
                    Op::Eof => r.send_eof(c),
                    Op::Status => {
                        r.send_exit_status(c, u32::from_le_bytes(b.try_into().map_err(|_| ())?))
                    }
                    Op::Close => r.close_channel(c),
                    _ => return Err(()),
                }
                .map_err(|_| ())?;
                return Ok(empty(Op::Ok));
            }
        }
        let mut idle = false;
        for _ in 0..32 {
            if r.is_output_pending() {
                if b[0] & 1 == 0 {
                    return Ok(empty(Op::Idle));
                }
                let out = r.output_buf();
                let output = out[..out.len().min(CHUNK)].to_vec();
                r.consume_output(output.len());
                return Ok((Op::Network, output));
            }
            if let Some(c) = self.channel.as_ref() {
                if r.read_channel_ready().is_some() {
                    if b[0] & 2 == 0 {
                        return Ok(empty(Op::Idle));
                    }
                    let mut data = vec![0; CHUNK];
                    let n = r
                        .read_channel(c, ChanData::Normal, &mut data)
                        .map_err(|_| ())?;
                    if n > 0 {
                        data.truncate(n);
                        return Ok((Op::Data, data));
                    }
                }
                if !self.eof && r.is_channel_eof(c) {
                    self.eof = true;
                    return Ok(empty(Op::End));
                }
                if !self.closed && r.is_channel_closed(c) {
                    self.closed = true;
                    return Ok(empty(Op::Closed));
                }
            }
            // A no-event progress call may itself have emitted network
            // data, a channel payload or EOF. Check those before sleeping.
            if idle {
                return Ok(empty(Op::Idle));
            }
            // Completing an event can release the previous payload on
            // the next progress call. Do not install a new packet first.
            self.resume = false;
            let event = match r.progress().map_err(|_| ())? {
                Event::None => {
                    idle = true;
                    continue;
                }
                Event::Progressed => continue,
                Event::Serv(e) => e,
                Event::Cli(_) => return Err(()),
            };
            self.resume = true;
            use ServEvent::*;
            match event {
                Hostkeys(h) => h.hostkeys(&[host]),
                FirstAuth(mut a) => a
                    .enable_password_auth(false)
                    .and_then(|_| a.enable_pubkey_auth(true))
                    .and_then(|_| a.reject()),
                PasswordAuth(a) => {
                    a.reject().map_err(|_| ())?;
                    return Ok(empty(Op::Password));
                }
                PubkeyAuth(a) => {
                    let Ok(PubKey::Ed25519(k)) = a.pubkey() else {
                        a.reject().map_err(|_| ())?;
                        return Ok(empty(Op::Password));
                    };
                    let mut key = vec![u8::from(a.signature_verified())];
                    key.extend_from_slice(&k.key.0);
                    if ask(Op::Key, &key) {
                        a.allow()
                    } else {
                        a.reject()
                    }
                }
                Authenticated => return Ok(empty(Op::Authenticated)),
                OpenSession(o) => {
                    if self.channel.is_none() && ask(Op::Open, &[]) {
                        o.accept().map(|c| self.channel = Some(c))
                    } else {
                        o.reject(ChanFail::SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
                    }
                }
                SessionPty(p) | SessionWindow(p) => {
                    let (w, h) = p.dimensions().map_err(|_| ())?;
                    let mut data = w.to_le_bytes().to_vec();
                    data.extend_from_slice(&h.to_le_bytes());
                    let op = if let Some(term) = p.terminal().map_err(|_| ())? {
                        data.extend_from_slice(term.as_bytes());
                        Op::Pty
                    } else {
                        Op::Window
                    };
                    if ask(op, &data) {
                        p.succeed()
                    } else {
                        p.fail()
                    }
                }
                SessionEnv(e) => e.fail(),
                SessionShell(q) => {
                    if ask(Op::Shell, &[]) {
                        q.succeed()
                    } else {
                        q.fail()
                    }
                }
                SessionExec(q) => {
                    if q.command().is_ok_and(|c| ask(Op::Exec, c.as_bytes())) {
                        q.succeed()
                    } else {
                        q.fail()
                    }
                }
                SessionSubsystem(q) => {
                    if q.command().is_ok_and(|c| ask(Op::Subsystem, c.as_bytes())) {
                        q.succeed()
                    } else {
                        q.fail()
                    }
                }
                Defunct => return Err(()),
                PollAgain => continue,
            }
            .map_err(|_| ())?;
            // A resumed request gets its own acknowledgement before another event.
            return Ok(empty(Op::Ok));
        }
        // More work may remain after this turn budget.
        Ok(empty(Op::Ok))
    }
}

#[cfg(target_os = "absd")]
mod native {
    use super::*;
    use absd_fsd::generation::{Counter, Generation, Request};
    use absd_runtime::fsd::{read_fsd_within, write_fsd_within};
    struct Link {
        commands: u64,
        events: u64,
        generation: Generation,
        seq: Counter,
        initialized: bool,
    }
    impl Link {
        fn read(&self, mut bytes: &mut [u8]) -> Result<(), ()> {
            while !bytes.is_empty() {
                if self.initialized && !absd_runtime::liveness_beat() {
                    return Err(());
                }
                match read_fsd_within(self.commands, bytes, 100) {
                    Err(-110) => continue,
                    Err(_) | Ok(0) => return Err(()),
                    Ok(n) => bytes = &mut bytes[n..],
                }
            }
            Ok(())
        }
        fn next(&mut self) -> Result<Packet, ()> {
            let mut bytes = vec![0; HEADER];
            self.read(&mut bytes)?;
            bytes.resize(Packet::size(&bytes).ok_or(())?, 0);
            self.read(&mut bytes[HEADER..])?;
            let slot = u64::from_le_bytes(bytes[64..72].try_into().unwrap());
            let request = Request {
                generation: self.generation,
                id: self.seq.issue().ok_or(())?,
            };
            Packet::decode(&bytes, request, slot).ok_or(())
        }
        fn reply(&self, p: &Packet, op: Op, body: &[u8]) -> Result<(), ()> {
            if body.len() > LIMIT {
                return Err(());
            }
            let bytes = Packet::new(p.request, p.slot, op, body).encode();
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                match write_fsd_within(self.events, rest, 1000) {
                    Err(_) | Ok(0) => return Err(()),
                    Ok(n) => rest = &rest[n..],
                }
            }
            Ok(())
        }
    }
    pub(super) fn run() -> Result<(), ()> {
        let (commands, events) = absd_runtime::ssh_pipes(true).ok_or(())?;
        let boot = absd_runtime::boot_id()
            .map_err(|_| ())?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut link = Link {
            commands,
            events,
            generation: generation(boot.as_bytes().try_into().map_err(|_| ())?),
            seq: Counter::default(),
            initialized: false,
        };
        let mut number = [0; 8];
        link.read(&mut number)?;
        link.generation.number = u64::from_le_bytes(number);
        let mut init = link.next()?;
        // Cell value 1 acknowledges receipt of the complete Init frame.
        // Waiting for the owner to send it has no transport deadline.
        if init.op != Op::Init || !absd_runtime::liveness_beat() {
            return Err(());
        }
        let key = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(
            init.body.as_slice().try_into().map_err(|_| ())?,
        ));
        init.body.fill(0);
        getrandom::fill(&mut [0; 32]).map_err(|_| ())?;
        let mut engines = std::collections::BTreeMap::new();
        link.reply(&init, Op::Ready, &[])?;
        // Only the initialized read loop can publish value 2 or later.
        link.initialized = true;
        loop {
            let mut p = link.next()?;
            let id = p.slot;
            let reply = match p.op {
                Op::New if !engines.contains_key(&id) => {
                    engines.insert(id, Engine::new());
                    empty(Op::Ok)
                }
                Op::Drop => {
                    engines.remove(&id);
                    empty(Op::Ok)
                }
                _ => {
                    let engine = engines.get_mut(&id).ok_or(())?;
                    let mut answer = None;
                    let result = engine.turn(p.op, &p.body, &key, |op, data| {
                        answer = Some(link.reply(&p, op, data).and_then(|_| link.next()));
                        matches!(&answer, Some(Ok(resp)) if resp.slot==id && resp.op==Op::Answer && resp.body==[1])
                    });
                    if let Some(next) = answer {
                        p = next?;
                        if p.slot != id {
                            return Err(());
                        }
                        if p.op == Op::Drop {
                            engines.remove(&id);
                            link.reply(&p, Op::Ok, &[])?;
                            continue;
                        }
                        if p.op != Op::Answer {
                            return Err(());
                        }
                    }
                    result.unwrap_or_else(|_| empty(Op::Failed))
                }
            };
            link.reply(&p, reply.0, &reply.1)?;
        }
    }
}
#[cfg(target_os = "absd")]
pub fn serve() -> Result<(), ()> {
    native::run()
}

#[cfg(test)]
#[test]
fn private_turn_drives_real_sunset_and_rejects_mismatched_boot() {
    use absd_fsd::generation::Request;
    let mut engine = Engine::new();
    let host = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
    let mut req = Request {
        generation: generation([b'a'; 32]),
        id: 1,
    };
    let mut banner = Vec::new();
    for id in 1..=8 {
        req.id = id;
        let poll = Packet::new(req, 1, Op::Poll, &[3]).encode();
        let wrong = Request {
            generation: generation([b'b'; 32]),
            id,
        };
        assert!(Packet::decode(&poll, wrong, 1).is_none());
        let p = Packet::decode(&poll, req, 1).unwrap();
        let (op, out) = engine
            .turn(p.op, &p.body, &host, |_, _| {
                panic!("unexpected authorization")
            })
            .unwrap();
        let answer = Packet::new(req, 1, op, &out).encode();
        let reply = Packet::decode(&answer, req, 1).unwrap();
        if reply.op == Op::Network {
            banner = reply.body;
            break;
        }
    }
    assert!(banner.starts_with(b"SSH-2.0-"));
}
