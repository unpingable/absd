use super::*;

struct ExpiringFake {
    fake: Fake,
    now: u64,
    complete_at: Option<u64>,
}

impl Engine for ExpiringFake {
    type Endpoint = Ep;

    fn grant(&mut self, peer: Address, lifetime_ms: u64) -> Result<Self::Endpoint, S> {
        self.fake.grant(peer, lifetime_ms)
    }

    fn request(
        &mut self,
        ep: &mut Self::Endpoint,
        inner: &[u8],
        reply: &mut [u8; d::MAX_MESSAGE],
    ) -> usize {
        let length = self.fake.request(ep, inner, reply);
        if let Some(now) = self.complete_at.take() {
            self.now = now;
        }
        length
    }

    fn revoke(&mut self, ep: &mut Self::Endpoint) {
        self.fake.revoke(ep);
    }

    fn now_ms(&self) -> u64 {
        self.now
    }
}

fn expiring_opened(pending: &[u8]) -> (Broker<Ep>, ScopeKey, ExpiringFake, Header) {
    let mut broker = Broker::default();
    let principal = broker.open_principal(Context::Remote);
    let scope = broker
        .begin(principal, Policy::parse(POLICY).unwrap(), 1)
        .unwrap();
    let mut engine = ExpiringFake {
        fake: Fake {
            pending: pending.to_vec(),
            ..Fake::default()
        },
        now: 1,
        complete_at: None,
    };
    let open = encode(header(OPEN, 0, 0), &open_payload("", LITERAL, 80));
    let opened = reply_of(broker.request(scope, &open, 1, true, &mut engine));
    let (grant, _) = decode(&opened).unwrap();
    assert_eq!(grant.status, 0);
    (
        broker,
        scope,
        engine,
        Header {
            op: STREAM,
            ..grant
        },
    )
}

fn expiring_request(
    broker: &mut Broker<Ep>,
    scope: ScopeKey,
    engine: &mut ExpiringFake,
    grant: Header,
    inner: &[u8],
    now: u64,
) -> Vec<u8> {
    reply_of(broker.request(scope, &encode(grant, inner), now, true, engine))
}

#[test]
fn successful_write_at_grant_expiry_is_delivered() {
    let (mut broker, scope, mut engine, grant) = expiring_opened(&[]);
    let write = inner(stream::WRITE, 3, b"abc");
    engine.complete_at = Some(5002);

    let completed = expiring_request(&mut broker, scope, &mut engine, grant, &write, 5000);
    let (header, body) = decode(&completed).unwrap();
    assert_eq!(header.status, 0);
    assert_eq!(body[2], 0);
    assert_eq!(u16::from_be_bytes([body[10], body[11]]), 3);
    assert_eq!(engine.fake.written, b"abc");
    assert!(
        !broker.active(),
        "the completed operation still lapses the grant"
    );
    assert_eq!(engine.fake.revoked, 1);

    let next = expiring_request(&mut broker, scope, &mut engine, grant, &write, 5002);
    assert_eq!(status(&next), Some(Refusal::Expired));
}

#[test]
fn successful_read_at_grant_expiry_is_delivered() {
    let (mut broker, scope, mut engine, grant) = expiring_opened(b"abc");
    let read = inner(stream::READ, 3, &[]);
    engine.complete_at = Some(5002);

    let completed = expiring_request(&mut broker, scope, &mut engine, grant, &read, 5000);
    let (header, body) = decode(&completed).unwrap();
    assert_eq!(header.status, 0);
    assert_eq!(body[2], 0);
    assert_eq!(u16::from_be_bytes([body[10], body[11]]), 3);
    assert_eq!(&body[12..], b"abc");
    assert!(
        !broker.active(),
        "the completed operation still lapses the grant"
    );
    assert_eq!(engine.fake.revoked, 1);

    let next = expiring_request(&mut broker, scope, &mut engine, grant, &read, 5002);
    assert_eq!(status(&next), Some(Refusal::Expired));
}
