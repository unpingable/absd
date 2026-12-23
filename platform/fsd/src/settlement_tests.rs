use super::*;
use crate::generation::{Frame as Record, Generation, Message, Peer, Request};
use crate::lease_service::{Registry, Reserve};
use crate::session::Owner;
use crate::settlement::Outcome;

fn generation() -> Generation {
    Generation {
        boot: [1; 32],
        service: 1,
        number: 3,
    }
}
fn peer() -> Peer {
    Peer {
        endpoint: 9,
        handle: 8,
        pid: 7,
        issuer: [20, 21],
    }
}
fn remote(facts: &Rc<RefCell<LeaseServiceFacts>>) {
    let mut f = facts.borrow_mut();
    let mut w = f.observation.words();
    w[13] = 1;
    f.observation = crate::lease_status::LeaseStatus::from_words(w).unwrap();
}
fn scoped(start: Request) -> Vec<u8> {
    crate::lease_request::ReserveRequest::decode(body(&lease_service_request(None)))
        .unwrap()
        .0
        .scoped_frame(Some(start))
        .unwrap()
        .finish()
}
fn terminal(facts: &Rc<RefCell<LeaseServiceFacts>>) {
    let mut f = facts.borrow_mut();
    let mut w = f.observation.words();
    w[21] = 1;
    w[22] = 4;
    f.observation = crate::lease_status::LeaseStatus::from_words(w).unwrap();
}
#[test]
fn explicit_empty_is_required_even_when_a_start_has_no_lease() {
    let mut owner = Owner::new(Some(generation()));
    let pending = owner.remote().unwrap();
    let mut ledger = owner.seal(peer()).unwrap();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let mut registry = Registry::new(lease_service_kernel().0);
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    registry.seal(&mut server, ledger.fence()).unwrap();
    let seal = server.seal().unwrap();
    assert!(ledger.inventory(seal));
    let empty = seal.receipt(0).unwrap();
    assert_eq!(Record::decode(&empty).unwrap().message, Message::Sealed(0));
    assert!(ledger.accept(&empty));
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    let foreign = Owner::new(Some(generation())).remote().unwrap();
    assert_eq!(foreign.request(), pending.request());
    assert!(!ledger.process(&foreign));
    foreign.process_ended();
    ledger.collect_processes();
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    pending.process_ended();
    ledger.collect_processes();
    assert!(!ledger.process(&pending));
    assert_eq!(ledger.outcome(), Outcome::Complete);
    assert!(!ledger.accept(&empty));
    assert_eq!(
        registry.reserve(
            &mut server,
            CONTROL,
            body(&scoped(pending.request().unwrap()))
        ),
        Err(status::DENIED)
    );
    assert!(server.active(CONTROL));
}
#[test]
fn pending_reserve_and_reply_cannot_escape_the_seal() {
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap().request().unwrap();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    assert!(matches!(
        registry.reserve_deferred(&mut server, CONTROL, 7, body(&scoped(start)), 1),
        Reserve::Held
    ));
    let mut ledger = owner.seal(peer()).unwrap();
    registry.seal(&mut server, ledger.fence()).unwrap();
    assert!(ledger.inventory(server.seal().unwrap()));
    assert_eq!(server.seal().unwrap().len(), 1);
    assert_eq!(registry.advance(&mut server), 0);
    while server.commit_due(1) {
        server.commit_step(1).unwrap();
    }
    assert_eq!(registry.advance(&mut server), 1);
    assert_eq!(facts.borrow().pipes, 0);
    terminal(&facts); // Only the deferred answer still prevents confirmation.
    for _ in 0..98 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert!(server.seal().unwrap().receipt(0).is_none());
    let reply = server.take_released();
    assert_eq!(Reader(body(&reply[0].frame)).i64(), Some(status::DENIED));
    for _ in 0..98 {
        manage(&mut registry, &mut server).unwrap();
    }
    let seal = server.seal().unwrap();
    assert!(ledger.accept(&seal.receipt(0).unwrap()));
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    assert!(ledger.accept(&seal.receipt(1).unwrap()));
    assert_eq!(ledger.outcome(), Outcome::Complete);
}
#[test]
fn accounted_waits_for_commit_process_and_exact_ack_even_after_row_reuse() {
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    let ready = registry
        .reserve(
            &mut server,
            CONTROL,
            body(&scoped(start.request().unwrap())),
        )
        .unwrap();
    start.materialize(ready).unwrap();
    start.commit().unwrap();
    facts.borrow_mut().observation = lease_committed(ready);
    registry.management(&mut server).unwrap();
    assert!(server.active(1));
    let mut ledger = owner.seal(peer()).unwrap();
    let mut stale = ledger.fence();
    stale.request.generation.number += 1;
    assert!(registry.seal(&mut server, stale).is_err());
    assert!(server.active(1));
    registry.seal(&mut server, ledger.fence()).unwrap();
    assert!(!server.active(1));
    assert!(server.active(CONTROL));
    assert!(ledger.inventory(server.seal().unwrap()));
    let derive = crate::lease_request::ReserveRequest {
        constructor: 12,
        token: 113,
        serial: 2,
        policy: crate::lease_request::Policy::Same,
        cwd: None,
    }
    .frame()
    .unwrap();
    assert_eq!(
        registry.reserve(&mut server, 1, body(&derive)),
        Err(status::DENIED)
    );
    for _ in 0..100 {
        registry.management(&mut server).unwrap();
    }
    assert!(!facts.borrow().events.contains(&"retire"));
    for _ in 0..100 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert!(server.seal().unwrap().receipt(0).is_none());
    terminal(&facts);
    for _ in 0..100 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert_eq!(registry.pending(), 0);
    let receipt = server.seal().unwrap().receipt(0).unwrap();
    let complete = server.seal().unwrap().receipt(1).unwrap();
    // A fresh local root takes the very same row before the answer arrives.
    {
        let mut f = facts.borrow_mut();
        f.prepared = false;
        f.observation = lease_observation(0, 101, 11, 12, None);
    }
    let local = registry
        .reserve(&mut server, CONTROL, body(&lease_service_request(None)))
        .unwrap();
    assert_eq!(local.reference().words(), [0, 101]);
    assert!(!ledger.accept(&complete));
    for at in [
        8, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168,
    ] {
        let mut wrong = receipt;
        wrong[at] ^= 1;
        assert!(!ledger.accept(&wrong));
    }
    assert!(ledger.accept(&receipt));
    assert!(!ledger.accept(&receipt));
    assert!(ledger.accept(&complete));
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    assert!(ledger.process(&start));
    assert_eq!(ledger.outcome(), Outcome::Complete);
    assert!(registry.endpoints(0).is_some());
}
#[test]
fn legacy_drain_tracks_each_holder_and_preserves_independent_open() {
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let request = start.request().unwrap();
    let mut h = Harness::new(&image());
    h.server = h.server.with_generation(generation());
    let bind = Frame::request(op::BIND)
        .u8(1)
        .u8(1)
        .u8(2)
        .mounts(&session_mounts(b"remote"))
        .bytes(&request.encode())
        .finish();
    assert_eq!(h.status(CONTROL, bind.clone()), 0);
    start.legacy(&[1, 2]).unwrap();
    assert_eq!(h.bind(4, &[], &session_mounts(b"local")), 0);
    let file = h.open(4, 2 | 8, b"/home/operator/local");
    assert!(file > 0);
    let release = |id| {
        Frame::request(op::RELEASE)
            .u8(1)
            .bytes(&Request { id, ..request }.encode())
            .finish()
    };
    assert!(h.status(CONTROL, release(9)) < 0);
    assert!(h.status(CONTROL, release(request.id)) >= 0);
    let mut ledger = owner.seal(peer()).unwrap();
    h.server.seal_legacy(ledger.fence()).unwrap();
    assert!(ledger.inventory(h.server.seal().unwrap()));
    assert!(ledger.process(&start));
    assert_eq!(h.status(CONTROL, bind), status::DENIED);
    assert!(!h.server.settle(
        1,
        Some(PipeState {
            request_writers: 2,
            ..quiet(1).unwrap()
        })
    ));
    assert!(h.server.seal().unwrap().receipt(0).is_none());
    assert!(h.server.settle(1, quiet(1)));
    assert!(ledger.accept(&h.server.seal().unwrap().receipt(0).unwrap()));
    assert!(!ledger.accept(&h.server.seal().unwrap().receipt(0).unwrap()));
    assert!(h.server.seal().unwrap().receipt(2).is_none());
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    assert!(!h.server.settle(2, None));
    assert!(h.server.settle(2, quiet(2)));
    assert!(ledger.accept(&h.server.seal().unwrap().receipt(1).unwrap()));
    assert!(ledger.accept(&h.server.seal().unwrap().receipt(2).unwrap()));
    assert_eq!(ledger.outcome(), Outcome::Complete);
    assert_eq!(
        h.status(
            4,
            Frame::request(op::WRITE_AT)
                .u64(file as u64)
                .u64(0)
                .bytes(b"ok")
                .finish()
        ),
        2
    );
    assert!(h.server.active(CONTROL));
}

// Reuse the one-row kernel adapter with disjoint handles to exercise real
// simultaneous parent, descendant, and unrelated local leases.
use crate::lease_service::Kernel;
use crate::lease_status::{LeaseStatus, Reservation};
struct Rows([LeaseServiceKernel; 3]);
impl Rows {
    fn row(&mut self, r: Reservation) -> &mut LeaseServiceKernel {
        &mut self.0[r.words()[0] as usize]
    }
}
impl Kernel for Rows {
    fn prepare(
        &mut self,
        c: u64,
        t: u64,
        s: Option<Reservation>,
        serial: u64,
        d: &[u8; 32],
    ) -> Result<(Reservation, bool), i64> {
        self.0[(t - 112) as usize].prepare(c, t, s, serial, d)
    }
    fn status(&mut self, row: u64) -> Result<Option<LeaseStatus>, i64> {
        self.0[row as usize].status(row)
    }
    fn pipe(&mut self, r: Reservation) -> Result<[u64; 2], i64> {
        self.row(r).pipe(r)
    }
    fn finish(&mut self, r: Reservation, c: u64, t: u64, ends: [u64; 4]) -> Result<(), i64> {
        self.row(r).finish(r, c, t, ends)
    }
    fn cancel(&mut self, r: Reservation) -> Result<(), i64> {
        self.row(r).cancel(r)
    }
    fn fence(&mut self, r: Reservation) -> Result<(), i64> {
        self.row(r).fence(r)
    }
    fn retire(&mut self, r: Reservation, e: bool) -> Result<(), i64> {
        self.row(r).retire(r, e)
    }
    fn close(&mut self, h: u64) -> Result<(), i64> {
        self.0[((h - 100) / 20) as usize].close(h)
    }
}
#[test]
fn lease_seal_covers_derived_rows_and_preserves_the_local_open() {
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let (root, a) = lease_service_kernel();
    remote(&a);
    let (child, b) = lease_service_kernel();
    b.borrow_mut().pipes = 10;
    let (local, c) = lease_service_kernel();
    c.borrow_mut().pipes = 20;
    let mut registry = Registry::new(Rows([root, child, local]));
    let ready = registry
        .reserve(
            &mut server,
            CONTROL,
            body(&scoped(start.request().unwrap())),
        )
        .unwrap();
    start.materialize(ready).unwrap();
    a.borrow_mut().observation = lease_committed(ready);
    registry.management(&mut server).unwrap();
    b.borrow_mut().observation = lease_observation(1, 101, 12, 13, Some(ready.reference()));
    c.borrow_mut().observation = lease_observation(2, 102, 11, 14, None);
    for (channel, constructor, token, policy, facts) in [
        (1, 12, 113, crate::lease_request::Policy::Same, &b),
        (
            CONTROL,
            11,
            114,
            crate::lease_request::Policy::Root(session_mounts(b"local")),
            &c,
        ),
    ] {
        let frame = crate::lease_request::ReserveRequest {
            constructor,
            token,
            serial: token,
            policy,
            cwd: None,
        }
        .frame()
        .unwrap();
        let ready = registry
            .reserve(&mut server, channel, body(&frame))
            .unwrap();
        facts.borrow_mut().observation = lease_committed(ready);
        registry.management(&mut server).unwrap();
    }
    assert!(server.active(1) && server.active(2) && server.active(3));
    let open = Frame::request(op::OPEN)
        .u32(2 | 8)
        .bytes(b"/home/operator/live")
        .finish();
    let file = Reader(body(&server.dispatch(3, body(&open), &quiet, 1)))
        .i64()
        .unwrap();
    assert!(file > 0);
    let mut ledger = owner.seal(peer()).unwrap();
    registry.seal(&mut server, ledger.fence()).unwrap();
    assert!(!server.active(1) && !server.active(2) && server.active(3));
    assert!(ledger.inventory(server.seal().unwrap()));
    assert_eq!(server.seal().unwrap().len(), 2);
    terminal(&a);
    for _ in 0..192 {
        manage(&mut registry, &mut server).unwrap();
    }
    let seal = server.seal().unwrap();
    assert!(ledger.accept(&seal.receipt(0).unwrap()));
    assert!(seal.receipt(1).is_none() && seal.receipt(2).is_none());
    assert!(ledger.process(&start));
    assert_eq!(ledger.outcome(), Outcome::Unknown);
    terminal(&b);
    for _ in 0..96 {
        manage(&mut registry, &mut server).unwrap();
    }
    let seal = server.seal().unwrap();
    let derived = seal.receipt(1).unwrap();
    let Message::Retired(member) = Record::decode(&derived).unwrap().message else {
        panic!()
    };
    assert_eq!(member.reference.words(), [1, 101]);
    assert_eq!(member.constructor, [11, 22]);
    assert_eq!(member.process, 13);
    assert_eq!(member.root, 12);
    assert!(ledger.accept(&derived));
    assert!(ledger.accept(&seal.receipt(2).unwrap()));
    assert_eq!(ledger.outcome(), Outcome::Complete);
    let write = Frame::request(op::WRITE_AT)
        .u64(file as u64)
        .u64(0)
        .bytes(b"still here")
        .finish();
    assert_eq!(
        Reader(body(&server.dispatch(3, body(&write), &quiet, 2))).i64(),
        Some(10)
    );
    assert_eq!(registry.pending(), 1);
}
#[test]
fn lease_seal_never_confirms_a_failed_effect_commit() {
    let fail = Rc::new(Cell::new(false));
    let device = LeaseFlushFailureDisk {
        disk: image(),
        fail: fail.clone(),
    };
    let mut server = Server::new(
        Fs::mount(device, true).unwrap(),
        48,
        vec![Mount::new(b"/bin", false)],
    )
    .with_generation(generation());
    server.enable_lease_mode().unwrap();
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    let ready = registry
        .reserve(
            &mut server,
            CONTROL,
            body(&scoped(start.request().unwrap())),
        )
        .unwrap();
    facts.borrow_mut().observation = lease_committed(ready);
    terminal(&facts);
    let mut ledger = owner.seal(peer()).unwrap();
    registry.seal(&mut server, ledger.fence()).unwrap();
    assert!(ledger.inventory(server.seal().unwrap()));
    assert!(ledger.process(&start));
    fail.set(true);
    for _ in 0..96 {
        let _ = manage(&mut registry, &mut server);
    }
    assert!(server.fs.poisoned());
    assert!(server.seal().unwrap().receipt(0).is_none());
    assert_eq!(ledger.outcome(), Outcome::Unknown);
}

#[test]
fn legacy_live_binding_seals_before_quiet_and_commit_and_rejects_old_release() {
    let mut h = Harness::new(&image());
    let mut owner = Owner::new(Some(generation()));
    h.server = h.server.with_generation(generation());
    let first = owner.remote().unwrap();
    let second = owner.remote().unwrap();
    let bind = |start: Request| {
        Frame::request(op::BIND)
            .u8(1)
            .u8(0)
            .mounts(&session_mounts(b"legacy"))
            .bytes(&start.encode())
            .finish()
    };
    let old = first.request().unwrap();
    assert_eq!(h.status(CONTROL, bind(old)), 0);
    let release = Frame::request(op::RELEASE)
        .u8(1)
        .bytes(&old.encode())
        .finish();
    assert!(h.status(CONTROL, release.clone()) >= 0);
    assert!(h.server.settle(1, quiet(1)));
    drop(first);
    assert_eq!(h.status(CONTROL, bind(old)), status::DENIED);
    assert_eq!(h.status(CONTROL, bind(second.request().unwrap())), 0);
    assert_eq!(h.status(CONTROL, release), status::DENIED);
    assert!(h.server.active(1));
    second.legacy(&[1]).unwrap();
    let mut ledger = owner.seal(peer()).unwrap();
    h.server.seal_legacy(ledger.fence()).unwrap();
    assert!(ledger.inventory(h.server.seal().unwrap()));
    assert!(h.server.settle(1, quiet(1)));
    let repeated = Frame::request(op::RELEASE)
        .u8(1)
        .bytes(&second.request().unwrap().encode())
        .finish();
    assert_eq!(h.status(CONTROL, repeated), 0);
    assert!(h.server.seal().unwrap().receipt(0).is_none());
    while h.server.commit_due(1) {
        h.server.commit_step(1).unwrap();
    }
    h.server.take_released();
    assert!(ledger.accept(&h.server.seal().unwrap().receipt(0).unwrap()));
    assert!(ledger.accept(&h.server.seal().unwrap().receipt(1).unwrap()));
    assert!(ledger.process(&second));
    assert_eq!(ledger.outcome(), Outcome::Complete);
}
#[test]
fn lease_retirement_before_the_cut_cannot_erase_unsettled_process_custody() {
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    let ready = registry
        .reserve(
            &mut server,
            CONTROL,
            body(&scoped(start.request().unwrap())),
        )
        .unwrap();
    facts.borrow_mut().observation = lease_committed(ready);
    registry.mark_dead(&mut server, 0);
    for _ in 0..100 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert_eq!(registry.pending(), 0);
    let mut ledger = owner.seal(peer()).unwrap();
    registry.seal(&mut server, ledger.fence()).unwrap();
    let seal = server.seal().unwrap();
    assert_eq!(seal.len(), 1);
    assert!(ledger.inventory(seal));
    assert!(seal.receipt(0).is_none());
    terminal(&facts);
    for _ in 0..49 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert!(ledger.accept(&server.seal().unwrap().receipt(0).unwrap()));
    assert!(ledger.accept(&server.seal().unwrap().receipt(1).unwrap()));
    assert!(ledger.process(&start));
    assert_eq!(ledger.outcome(), Outcome::Complete);
}

#[test]
fn control_batches_retry_lost_answers_without_resealing_or_accepting_an_inventory_as_retirement() {
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let mut owner = Owner::new(Some(generation()));
    let start = owner.remote().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    let ready = registry
        .reserve(
            &mut server,
            CONTROL,
            body(&scoped(start.request().unwrap())),
        )
        .unwrap();
    start.materialize(ready).unwrap();
    facts.borrow_mut().observation = lease_committed(ready);
    let mut ledger = owner.seal(peer()).unwrap();
    let mut exchange = |frame: Frame| {
        let frame = frame.finish();
        assert!(
            crate::settlement::control(&mut server, Some(&mut registry), 1, body(&frame)).is_err()
        );
        let reply =
            crate::settlement::control(&mut server, Some(&mut registry), CONTROL, body(&frame))?
                .finish();
        let mut r = Reader(body(&reply));
        Ok((r.i64().unwrap(), r.rest().to_vec()))
    };
    let mut lost = None;
    assert_eq!(
        ledger.step(|query| {
            lost = Some(exchange(query)?);
            Err(status::IO)
        }),
        Err(status::IO)
    );
    let inventory = lost.unwrap();
    assert_eq!(ledger.step(&mut exchange), Ok(Outcome::Unknown));
    assert_eq!(ledger.step(&mut exchange), Ok(Outcome::Unknown));
    assert_eq!(ledger.step(|_| Ok(inventory)), Err(status::DENIED));
    assert_eq!(ledger.step(&mut exchange), Err(status::AGAIN));
    terminal(&facts);
    for _ in 0..100 {
        manage(&mut registry, &mut server).unwrap();
    }
    assert!(ledger.process(&start));
    for expected in [Outcome::Unknown, Outcome::Complete] {
        let got = ledger.step(|frame| {
            let reply = crate::settlement::control(
                &mut server,
                Some(&mut registry),
                CONTROL,
                body(&frame.finish()),
            )?
            .finish();
            let mut r = Reader(body(&reply));
            Ok((r.i64().unwrap(), r.rest().to_vec()))
        });
        assert_eq!(got, Ok(expected));
    }
    assert!(server.active(CONTROL));
}

#[test]
fn successor_requires_previous_process_and_exact_seal_but_keeps_local_owner() {
    let mut owner = Owner::new(Some(generation()));
    let local = owner.local();
    let start = owner.remote().unwrap();
    let mut ledger = owner.seal(peer()).unwrap();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let mut registry = Registry::new(lease_service_kernel().0);
    registry.seal(&mut server, ledger.fence()).unwrap();
    let cut = server.seal().unwrap();
    assert!(ledger.inventory(cut));
    assert!(ledger.accept(&cut.receipt(0).unwrap()));
    let exchange = |request: proto::Frame| {
        let reply = crate::settlement::control(
            &mut server,
            Some(&mut registry),
            CONTROL,
            body(&request.finish()),
        )?
        .finish();
        let mut r = proto::Reader(body(&reply));
        Ok((r.i64().unwrap(), r.rest().to_vec()))
    };
    let mut exchange = exchange;
    assert!(owner.successor(&ledger, 5, &mut exchange).is_err());
    start.process_ended();
    ledger.collect_processes();
    assert!(owner.successor(&ledger, 3, &mut exchange).is_err());
    owner.successor(&ledger, 5, &mut exchange).unwrap();
    assert!(start.commit().is_err());
    let next = owner.remote().unwrap().request().unwrap();
    assert_eq!(next.generation.number, 5);
    assert!(server.admit_start(next));
    assert!(!server.admit_start(start.request().unwrap()));
    assert!(local.live() && server.active(CONTROL));
    let second = owner.seal(peer()).unwrap();
    registry.seal(&mut server, second.fence()).unwrap();
    assert!(server.seal().unwrap().receipt(0).is_some());
}

#[test]
fn a_declined_non_control_reserve_cannot_consume_a_provisional_offer() {
    let mut owner = Owner::new(Some(generation()));
    let cut = owner.seal(peer()).unwrap().fence();
    let mut server = lease_server(&image()).with_generation(generation());
    server.enable_lease_mode().unwrap();
    let (kernel, facts) = lease_service_kernel();
    remote(&facts);
    let mut registry = Registry::new(kernel);
    registry.seal(&mut server, cut).unwrap();
    server.successor(cut, 4).unwrap();
    let mut request = cut.request;
    request.generation.number = 4;
    request.id += 1;
    assert_eq!(
        registry.reserve(&mut server, 1, body(&scoped(request))),
        Err(status::DENIED)
    );
    server.successor(cut, 5).unwrap();
    request.generation.number = 5;
    registry
        .reserve(&mut server, CONTROL, body(&scoped(request)))
        .unwrap();
    assert!(server.successor(cut, 6).is_err());
}

#[test]
fn lost_successor_reply_allows_exact_retry_and_repair_only_before_use() {
    let mut owner = Owner::new(Some(generation()));
    let ledger = owner.seal(peer()).unwrap();
    let cut = ledger.fence();
    let mut h = Harness::new(&image());
    h.server = h.server.with_generation(generation());
    h.server.seal_legacy(cut).unwrap();
    h.server.successor(cut, 4).unwrap(); // reply lost
    h.server.successor(cut, 4).unwrap();
    let mut wrong = cut;
    wrong.peer.pid += 1;
    assert!(h.server.successor(wrong, 5).is_err());

    // A local login and actual file use do not consume the offer.
    assert_eq!(h.bind(4, &[], &session_mounts(b"local")), 0);
    let path = b"/home/operator/local";
    assert_eq!(h.write_file(4, path, b"still here"), 0);
    h.server.successor(cut, 5).unwrap(); // later local repair
    assert!(h.server.successor(cut, 4).is_err());
    let bind = |number| {
        let start = Request {
            id: 2,
            generation: Generation {
                number,
                ..generation()
            },
        };
        Frame::request(op::BIND)
            .u8(1)
            .u8(0)
            .mounts(&session_mounts(b"remote"))
            .bytes(&start.encode())
            .finish()
    };
    assert_eq!(h.status(CONTROL, bind(4)), status::DENIED);
    assert_eq!(h.status(CONTROL, bind(5)), 0);
    assert!(h.server.successor(cut, 6).is_err());
    assert_eq!(h.read_all(4, path).unwrap(), b"still here");
    assert!(h.server.active(CONTROL));
}
