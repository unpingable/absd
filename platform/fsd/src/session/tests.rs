use super::*;
use crate::lease_status::LeaseStatus;
fn root(remote: bool) -> LeaseStatus {
    let mut w = [0; 32];
    w[..16].copy_from_slice(&[
        3,
        99,
        11,
        12,
        13,
        0,
        17,
        12,
        20,
        21,
        0,
        11,
        22,
        remote as u64,
        1,
        5000,
    ]);
    LeaseStatus::from_words(w).unwrap()
}
fn child() -> LeaseStatus {
    let mut w = root(true).words();
    w[..5].copy_from_slice(&[4, 100, 12, 14, 15]);
    w[10..14].copy_from_slice(&[1, 3, 99, 0]);
    LeaseStatus::from_words(w).unwrap()
}
#[test]
fn reservation_precedes_materialization_and_fence_wins_either_order() {
    let g = Generation {
        boot: [1; 32],
        service: 1,
        number: 3,
    };
    for first in [true, false] {
        let mut owner = Owner::new(Some(g));
        let start = owner.remote().unwrap();
        assert_eq!(
            start.request(),
            Some(Request {
                generation: g,
                id: 1
            })
        );
        assert_eq!(start.grant(), None);
        assert!(start.materialize(root(true)).is_ok());
        if first {
            assert!(start.commit().is_ok());
        }
        assert!(!owner.fence(Generation { number: 4, ..g }));
        assert!(owner.fence(g));
        assert!(!start.live());
        assert!(start.commit().is_err());
        assert!(owner.remote().is_err());
        assert_eq!(start.grant().unwrap().member.constructor, [11, 22]);
        assert!(owner.local().commit().is_ok());
    }
}
#[test]
fn cancellation_retains_exact_materialization_and_derived_provenance() {
    let mut owner = Owner::new(Some(Generation {
        boot: [1; 32],
        service: 1,
        number: 3,
    }));
    for before in [true, false] {
        let start = owner.remote().unwrap();
        if before {
            start.cancel();
        }
        assert_eq!(start.materialize(root(true)).is_err(), before);
        if !before {
            let parent = start.grant().unwrap();
            let derived = parent.derive(child()).unwrap();
            assert_eq!(derived.member.reference.words(), [4, 100]);
            assert_eq!(derived.member.account, [0, 17]);
            assert_eq!(derived.member.root, 12);
            assert_eq!(derived.request, parent.request);
            for i in [2, 6, 7, 8, 9, 11, 12] {
                let mut w = child().words();
                w[i] += 1;
                assert!(parent.derive(LeaseStatus::from_words(w).unwrap()).is_err());
            }
            start.cancel();
        }
        assert_eq!(start.grant().is_some(), !before);
        assert!(start.commit().is_err());
    }
    let local = owner.local();
    assert!(local.materialize(root(true)).is_err());
    assert!(local.materialize(root(false)).is_ok());
    assert!(owner.fence(Generation {
        boot: [1; 32],
        service: 1,
        number: 3
    }));
    assert!(
        local
            .grant()
            .unwrap()
            .derive(child())
            .unwrap()
            .request
            .is_none()
    );
}
#[test]
fn root_scope_is_in_the_prepare_digest_and_only_legal_on_a_root() {
    use crate::lease_request::{Policy, ReserveRequest};
    use crate::proto::{HEADER, TRAILER};
    let mut owner = Owner::new(Some(Generation {
        boot: [1; 32],
        service: 1,
        number: 3,
    }));
    let mut r = ReserveRequest {
        constructor: 11,
        token: 13,
        serial: 13,
        policy: Policy::Root(alloc::vec![]),
        cwd: None,
    };
    let mut last = None;
    for _ in 0..2 {
        let scope = owner.remote().unwrap().request();
        let frame = r.scoped_frame(scope).unwrap().finish();
        let body = &frame[HEADER..frame.len() - TRAILER];
        let (decoded, digest, actual) = ReserveRequest::decode_scoped(body).unwrap();
        assert_eq!((decoded, actual), (r.clone(), scope));
        assert_ne!(last, Some(digest));
        last = Some(digest);
        assert!(ReserveRequest::decode_scoped(&body[..body.len() - 1]).is_err());
    }
    r.policy = Policy::Same;
    assert!(r.scoped_frame(owner.remote().unwrap().request()).is_err());
}
