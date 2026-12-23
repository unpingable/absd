use super::*;
#[test]
fn client_to_engine_to_owner() {
    exchange(1)
}
#[test]
fn reconnect_after_loss_starts_with_empty_engines_and_refuses_stale_ready() {
    exchange(1);
    let mut next = Turns::attempt([b'a'; 32], 2);
    assert!(next.engines.is_empty() && next.question.is_none());
    next.send(0, Op::Init, &[0; 32]).unwrap();
    let (mut old, _, _) = next.pending.unwrap();
    old.generation.number = 1;
    assert!(
        next.receive(&Packet::new(old, 0, Op::Ready, &[]).encode(), &mut [])
            .is_err()
    );
    exchange(3);
}
fn exchange(number: u64) {
    use crate::engine::Engine;
    use sunset::{CliEvent, Event as Wire, PubKey, Runner, SignKey};
    let key = |n| SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[n; 32]));
    let host = key(7);
    let mut user = Some(key(8));
    let PubKey::Ed25519(expected) = user.as_ref().unwrap().pubkey() else {
        panic!()
    };
    let mut client = Runner::new_client_owned();
    let mut engine = Engine::new();
    let mut t = Turns::attempt([b'a'; 32], number);
    let mut s = Remote::default();
    let mut verified = false;
    let mut opened = false;
    let mut exec = false;
    let mut channel = None;
    let mut sent = false;
    for _ in 0..1000 {
        let mut auth = false;
        loop {
            match client.progress().unwrap() {
                Wire::None => break,
                Wire::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Wire::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Wire::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Wire::Cli(CliEvent::Pubkey(p)) => {
                    if let Some(k) = user.take() {
                        p.pubkey(k).unwrap()
                    } else {
                        p.skip().unwrap()
                    }
                }
                Wire::Cli(CliEvent::Authenticated) => auth = true,
                Wire::Cli(CliEvent::SessionOpened(mut o)) => o.exec("witness").unwrap(),
                Wire::Cli(CliEvent::Defunct) => panic!(),
                _ => {}
            }
        }
        if auth {
            channel = Some(client.open_client_session().unwrap())
        }
        if let Some(c) = &channel {
            let mut out = [0; 10];
            if let Ok(n) = client.read_channel(c, ChanData::Normal, &mut out)
                && n > 0
            {
                assert_eq!(&out[..n], b"done");
                assert!(exec && verified && opened);
                return;
            }
        }
        if s.is_input_ready() && !client.output_buf().is_empty() {
            let n = s.input(client.output_buf()).unwrap();
            client.consume_output(n);
        }
        if !s.output_buf().is_empty() {
            let n = client.input(s.output_buf()).unwrap();
            s.consume_output(n);
        }
        if exec && !sent {
            s.write_channel(&ChanHandle, ChanData::Normal, b"done")
                .unwrap();
            sent = true;
        }
        let Some(bytes) = t.next(&mut [(3, &mut s)]).unwrap() else {
            continue;
        };
        let read = |t: &Turns, b: &[u8]| Packet::decode(b, t.pending.unwrap().0, 3).unwrap();
        let packet = read(&t, &bytes);
        let (op, body) = if packet.op == Op::New {
            (Op::Ok, vec![])
        } else {
            engine
                .turn(packet.op, &packet.body, &host, |op, b| {
                    let frame = Packet::new(packet.request, 3, op, b).encode();
                    t.receive(&frame, &mut [(3, &mut s)]).unwrap();
                    match s.progress().unwrap() {
                        Event::Serv(ServEvent::PubkeyAuth(q)) => {
                            assert_eq!(q.key(), &expected.key.0);
                            verified = q.signature_verified();
                            q.allow().unwrap();
                        }
                        Event::Serv(ServEvent::OpenSession(q)) => {
                            assert!(verified);
                            opened = true;
                            q.accept().unwrap();
                        }
                        Event::Serv(ServEvent::SessionExec(q)) => {
                            assert!(opened);
                            assert_eq!(q.command().unwrap(), "witness");
                            exec = true;
                            q.succeed().unwrap();
                        }
                        _ => panic!("unexpected event {op:?}"),
                    }
                    let answer = t.next(&mut [(3, &mut s)]).unwrap().unwrap();
                    let reply = read(&t, &answer);
                    assert_eq!(reply.op, Op::Answer);
                    reply.body == [1]
                })
                .unwrap()
        };
        let answer = Packet::new(t.pending.unwrap().0, 3, op, &body).encode();
        t.receive(&answer, &mut [(3, &mut s)]).unwrap();
        match s.progress().unwrap() {
            Event::Serv(ServEvent::Authenticated) => assert!(verified),
            Event::None => {}
            _ => panic!("unexpected response {op:?}"),
        }
    }
    panic!("no reply: verified={verified} opened={opened} exec={exec}")
}
