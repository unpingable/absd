extern crate self as absd_fsd;
#[path="../fsd/src/lease_status.rs"] pub mod lease_status;
const STATUS_SAMPLE:[u64;32]=[7,72623859790382856,11,12,13,0,17,12,20,21,0,11,22,0,17,5000,0,0,0,0,0,0,1,0,289360691352306692,289360691352306692,289360691352306692,289360691352306692,0,0,0,0];
use std::cell::{Cell, RefCell};
thread_local! {
    static MUTATION_REPLY: Cell<i64> = const {Cell::new(0)};
    static EXPECT_SETTLED: Cell<u64> = const {Cell::new(0)};
    static STATUS_REPLY: Cell<i64> = const {Cell::new(0x465344530001)};
    static STATUS_WORDS: Cell<[u64;32]> = const {Cell::new(STATUS_SAMPLE)};
    static COMMIT_REPLY: Cell<i64> = const {Cell::new(91)};
    static FINISHED_REPLY: Cell<i64> = const {Cell::new(0x465344460001)};
    static REQUEST_SOURCE: Cell<[u64;3]> = const {Cell::new([0,0,0])};
    static PREPARED_REPLY: Cell<i64> = const {Cell::new(0x465344500001)};
    static PREPARED_WORDS: Cell<[u64;4]> = const {Cell::new([7,0x0102030405060708,5000,1u64<<63])};
    static TARGET_REPLY: Cell<i64> = const { Cell::new(0x465344540001) };
    static TARGET_WORDS: Cell<[u64;6]> = const { Cell::new([11,12,13,0,17,12]) };
    static PIPE_REPLY: Cell<i64> = const { Cell::new(91) };
    static REPLY: Cell<i64> = const { Cell::new(0x465344490001) };
    static CALLS: RefCell<Vec<(u64,u64,u64,u64)>> = const { RefCell::new(Vec::new()) };
}
unsafe fn syscall3(number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    CALLS.with(|calls| calls.borrow_mut().push((number, a0, a1, a2)));
    if number==65 || number==66 {
        assert_eq!((a0,a1,a2),(71,7,0x0102030405060708));MUTATION_REPLY.with(Cell::get)
    } else if number==67 {
        assert_eq!((a0,a2),(71,0));let request=unsafe{std::slice::from_raw_parts(a1 as *const u64,3)};
        assert_eq!(&request[..2],&[7,0x0102030405060708]);EXPECT_SETTLED.with(|value|assert_eq!(request[2],value.get()));MUTATION_REPLY.with(Cell::get)
    } else if number == 64 {
        assert_eq!((a0,a1),(71,7));
        let output=unsafe{std::slice::from_raw_parts_mut(a2 as *mut u64,32)};
        STATUS_WORDS.with(|words|output.copy_from_slice(&words.get()));
        STATUS_REPLY.with(Cell::get)
    } else if number == 63 {
        assert_eq!((a0,a1,a2),(13,7,0x0102030405060708));
        COMMIT_REPLY.with(Cell::get)
    } else if number == 62 {
        assert_eq!((a0,a2),(71,0));
        let request=unsafe{std::slice::from_raw_parts(a1 as *const u64,8)};
        assert_eq!(request,&[7,0x0102030405060708,11,13,101,102,103,104]);
        let raw=unsafe{std::slice::from_raw_parts(a1 as *const u8,64)};
        let expected:Vec<u8>=include_str!("fixtures/fsd-finish-v1.hex").split_whitespace().map(|b|u8::from_str_radix(b,16).unwrap()).collect();
        assert_eq!(raw,expected.as_slice());
        FINISHED_REPLY.with(Cell::get)
    } else if number == 60 {
        assert_eq!((a0,a2),(71,0));
        let request=unsafe{std::slice::from_raw_parts(a1 as *const u64,8)};
        assert_eq!(&request[..2],&[11,13]);assert_eq!(request[5],17);
        REQUEST_SOURCE.with(|source|assert_eq!(&request[2..5],source.get().as_slice()));
        assert_eq!(unsafe{std::slice::from_raw_parts(request[6] as *const u8,32)},&[4u8;32]);
        let output=unsafe{std::slice::from_raw_parts_mut(request[7] as *mut u64,4)};
        PREPARED_WORDS.with(|words|output.copy_from_slice(&words.get()));
        PREPARED_REPLY.with(Cell::get)
    } else if number == 57 {
        assert_eq!(a0, 71); assert_eq!(a2, 0);
        let request = unsafe { std::slice::from_raw_parts(a1 as *const u64, 3) };
        assert_eq!(&request[..2], &[11,13]);
        let output = unsafe { std::slice::from_raw_parts_mut(request[2] as *mut u64, 6) };
        TARGET_WORDS.with(|words| output.copy_from_slice(&words.get()));
        TARGET_REPLY.with(Cell::get)
    } else if number == 61 {
        assert_eq!((a0,a1,a2),(71,7,0x0102030405060708));
        PIPE_REPLY.with(Cell::get)
    } else if number == 9 {
        0
    } else {
        REPLY.with(Cell::get)
    }
}
#[path = "../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;
#[test]
fn exact_hello_owns_one_capability_until_drop() {
    let issuer = fsd_escrow::Issuer::open(71).unwrap();
    assert_eq!(
        CALLS.with(|calls| calls.borrow().clone()),
        vec![(55, 71, 0, 0)]
    );
    drop(issuer);
    assert_eq!(
        CALLS.with(|calls| calls.borrow().clone()),
        vec![(55, 71, 0, 0), (9, 71, 0, 0)]
    );
}
#[test]
fn unsupported_wrong_positive_and_refused_hello_do_not_close_an_unowned_handle() {
    for reply in [-38, -9, 0, 1, 0x465344490002] {
        REPLY.with(|value| value.set(reply));
        assert!(fsd_escrow::Issuer::open(72).is_err());
    }
    assert!(fsd_escrow::Issuer::open(0).is_err());
    assert!(CALLS.with(|calls| calls.borrow().iter().all(|call| call.0 == 55)));
}
#[test]
fn private_startup_argument_is_optional_but_malformed_or_duplicated_refuses() {
    assert_eq!(
        fsd_escrow::startup_issuer(["fsd", "--storage-fence=none"]),
        Ok(None)
    );
    assert_eq!(
        fsd_escrow::startup_issuer(["fsd", "--escrow-issuer=71"]),
        Ok(Some(71))
    );
    for args in [
        vec!["--escrow-issuer=0"],
        vec!["--escrow-issuer=oops"],
        vec!["--escrow-issuer=71", "--escrow-issuer=72"],
    ] {
        assert!(fsd_escrow::startup_issuer(args).is_err());
    }
}

#[test]
fn issuer_target_checks_exact_query_reply_and_full_identity() {
    let issuer = fsd_escrow::Issuer::open(71).unwrap();
    let target = issuer.target(11,13).unwrap();
    assert_eq!(target.words(), [11,12,13,0,17,12]);
    let expected: Vec<u8> = include_str!("fixtures/fsd-target-v1.hex")
        .split_whitespace().flat_map(|word| (0..word.len()).step_by(2)
            .map(|index| u8::from_str_radix(&word[index..index+2],16).unwrap()))
        .collect();
    let actual: Vec<u8> = target.words().into_iter().flat_map(u64::to_le_bytes).collect();
    assert_eq!(actual, expected);
    for words in [
        [10,12,13,0,17,12], [11,12,14,0,17,12], [11,0,13,0,17,12],
        [11,12,13,6,17,12], [11,12,13,0,0,12], [11,12,13,0,17,0],
    ] {
        TARGET_WORDS.with(|value| value.set(words));
        assert!(issuer.target(11,13).is_err());
    }
    TARGET_WORDS.with(|value| value.set([11,12,13,0,17,12]));
    for reply in [-22,-116,0,1,0x465344540002] {
        TARGET_REPLY.with(|value| value.set(reply));
        assert!(issuer.target(11,13).is_err());
    }
}

#[test]
fn issuer_pipe_uses_exact_reference_and_never_falls_back_to_anonymous_allocation() {
    let issuer = fsd_escrow::Issuer::open(71).unwrap();
    let reference = fsd_escrow::Reservation::from_words([7,0x0102030405060708]).unwrap();
    assert_eq!(issuer.pipe(reference),Ok(91));
    for error in [-38,-9,-12,-24,-110,-116] {
        PIPE_REPLY.with(|reply|reply.set(error));
        assert_eq!(issuer.pipe(reference),Err(error));
    }
    PIPE_REPLY.with(|reply|reply.set(0));assert!(issuer.pipe(reference).is_err());
    assert!(CALLS.with(|calls|calls.borrow().iter().all(|call|matches!(call.0,55|61))));
}
#[test]
fn reservation_codec_matches_kernel_reference_vector_without_claiming_authority() {
    let bytes:Vec<u8>=include_str!("fixtures/fsd-reservation-v1.hex").split_whitespace().map(|byte|u8::from_str_radix(byte,16).unwrap()).collect();
    let reference=fsd_escrow::Reservation::from_bytes(&bytes).unwrap();
    assert_eq!(reference.words(),[7,0x0102030405060708]);
    assert_eq!(reference.to_bytes().as_slice(),bytes.as_slice());
    for words in [[48,1],[u64::MAX,1],[7,0]] {assert!(fsd_escrow::Reservation::from_words(words).is_err());}
    assert!(fsd_escrow::Reservation::from_bytes(&bytes[..15]).is_err());
    let mut long=bytes;long.push(0);assert!(fsd_escrow::Reservation::from_bytes(&long).is_err());
}

#[test]
fn preparation_reports_recorded_outcome_without_legacy_fallback() {
    let issuer=fsd_escrow::Issuer::open(71).unwrap();
    let prepared=issuer.prepare(11,13,None,17,&[4;32]).unwrap();
    assert_eq!(prepared.reference().words(),[7,0x0102030405060708]);
    assert_eq!(prepared.deadline(),5000);assert!(prepared.fresh());assert_eq!(prepared.phase(),0);
    for phase in 0..5 {PREPARED_WORDS.with(|words|words.set([7,1,5000,phase]));let p=issuer.prepare(11,13,None,17,&[4;32]).unwrap();assert_eq!(p.phase(),phase as u8);assert!(!p.fresh());}
    for words in [[48,1,5000,0],[7,0,5000,0],[7,1,0,0],[7,1,5000,5],[7,1,5000,1u64<<32]] {
        PREPARED_WORDS.with(|value|value.set(words));assert!(issuer.prepare(11,13,None,17,&[4;32]).is_err());
    }
    for rc in [-38,-22,-116,-14,0,1] {PREPARED_REPLY.with(|reply|reply.set(rc));assert!(issuer.prepare(11,13,None,17,&[4;32]).is_err());}
    assert!(CALLS.with(|calls|calls.borrow().iter().all(|call|matches!(call.0,55|60))));
}

#[test]
fn preparation_response_uses_shared_kernel_golden() {
    let bytes:Vec<u8>=include_str!("fixtures/fsd-prepared-v1.hex").split_whitespace().map(|b|u8::from_str_radix(b,16).unwrap()).collect();
    let p=fsd_escrow::Prepared::from_bytes(&bytes).unwrap();
    assert_eq!(p.reference().words(),[7,0x0102030405060708]);assert_eq!(p.deadline(),5000);assert_eq!(p.phase(),0);assert!(p.fresh());
    assert!(fsd_escrow::Prepared::from_bytes(&bytes[..31]).is_err());
    let mut long=bytes;long.push(0);assert!(fsd_escrow::Prepared::from_bytes(&long).is_err());
}

#[test]
fn preparation_encodes_the_exact_parent_reservation() {
    let issuer=fsd_escrow::Issuer::open(71).unwrap();
    let parent=fsd_escrow::Reservation::from_words([7,0x0102030405060708]).unwrap();
    REQUEST_SOURCE.with(|source|source.set([1,7,0x0102030405060708]));
    assert!(issuer.prepare(11,13,Some(parent),17,&[4;32]).is_ok());
}

#[test]
fn finish_passes_exact_pair_once_and_propagates_all_refusals() {
    let issuer=fsd_escrow::Issuer::open(71).unwrap();
    let reference=fsd_escrow::Reservation::from_words([7,0x0102030405060708]).unwrap();
    assert_eq!(issuer.finish(reference,11,13,[101,102,103,104]),Ok(()));
    for rc in [-38,-9,-22,-110,-116] {FINISHED_REPLY.with(|reply|reply.set(rc));assert_eq!(issuer.finish(reference,11,13,[101,102,103,104]),Err(rc));}
    for rc in [0,1,0x465344460002] {FINISHED_REPLY.with(|reply|reply.set(rc));assert!(issuer.finish(reference,11,13,[101,102,103,104]).is_err());}
    assert!(CALLS.with(|calls|calls.borrow().iter().all(|call|matches!(call.0,55|62))));
}

#[test]
fn constructor_commit_recovers_owned_handle_or_recorded_closed_outcome() {
    let reference=fsd_escrow::Reservation::from_words([7,0x0102030405060708]).unwrap();
    assert_eq!(fsd_escrow::commit_constructor(13,reference),Ok(Some(91)));
    COMMIT_REPLY.with(|reply|reply.set(0));assert_eq!(fsd_escrow::commit_constructor(13,reference),Ok(None));
    for rc in [-38,-9,-22,-14,-24,-110,-116] {COMMIT_REPLY.with(|reply|reply.set(rc));assert_eq!(fsd_escrow::commit_constructor(13,reference),Err(rc));}
    assert!(fsd_escrow::commit_constructor(0,reference).is_err());
    assert!(CALLS.with(|calls|calls.borrow().iter().all(|call|call.0==63)));
}

#[test]
fn scoped_status_checks_version_identity_and_independent_settlement_facts() {
    let issuer=fsd_escrow::Issuer::open(71).unwrap();
    let s=issuer.status(7).unwrap().unwrap();assert_eq!(s.reference().words(),[7,0x0102030405060708]);
    assert_eq!(s.target().words(),[11,12,13,0,17,12]);assert_eq!(s.phase(),0);assert_eq!(s.deadline(),5000);
    assert_eq!(s.physical_objects(),0);assert!(!s.process_settled());assert_eq!(s.prepare_digest(),[4;32]);assert_eq!(s.finish_digest(),None);
    let raw:Vec<u8>=include_str!("fixtures/fsd-status-v1.hex").split_whitespace().map(|b|u8::from_str_radix(b,16).unwrap()).collect();
    assert_eq!(fsd_escrow::LeaseStatus::from_bytes(&raw).unwrap().words(),s.words());
    assert!(fsd_escrow::LeaseStatus::from_bytes(&raw[..255]).is_err());
    let mut retired=STATUS_SAMPLE;retired[16]=4;retired[19]=1;
    STATUS_WORDS.with(|words|words.set(retired));assert_eq!(issuer.status(7).unwrap().unwrap().phase(),4);
    assert!(!issuer.status(7).unwrap().unwrap().process_settled(),"retired transport never claims process settlement");
    for (index,bad) in [(0,48),(1,0),(2,0),(3,0),(4,0),(5,6),(6,0),(7,0),(8,0),(9,0),(10,2),(12,0),(13,2),(15,0),(16,5),(17,8),(18,2),(19,2),(20,3),(21,2),(22,5),(23,4),(28,1)] {
        let mut words=STATUS_SAMPLE;words[index]=bad;STATUS_WORDS.with(|value|value.set(words));assert!(issuer.status(7).is_err(),"index={index}");
    }
    // diag-231 H1a: a fenced pre-commit row is the distinct contract violation, not -22.
    let mut fenced=STATUS_SAMPLE;fenced[19]=1;STATUS_WORDS.with(|value|value.set(fenced));
    assert_eq!(issuer.status(7),Err(absd_fsd::lease_status::PRE_COMMIT_FENCED));
    // The same violation naming another row is a mismatch, never this row's.
    let mut other=fenced;other[0]=8;STATUS_WORDS.with(|value|value.set(other));
    assert_eq!(issuer.status(7),Err(-22));
    let mut malformed=fenced;malformed[2]=0;STATUS_WORDS.with(|value|value.set(malformed));assert_eq!(issuer.status(7),Err(-22));
    STATUS_WORDS.with(|words|words.set(STATUS_SAMPLE));
    for rc in [-38,-9,-22,-14,-116,1,0x465344530002] {STATUS_REPLY.with(|reply|reply.set(rc));assert!(issuer.status(7).is_err());}
    STATUS_REPLY.with(|reply|reply.set(0));assert_eq!(issuer.status(7).unwrap(),None);
    assert!(issuer.status(48).is_err());
}

#[test]
fn retirement_mutations_preserve_commit_winner_and_explicit_effect_truth() {
    let issuer=fsd_escrow::Issuer::open(71).unwrap();let r=fsd_escrow::Reservation::from_words([7,0x0102030405060708]).unwrap();
    MUTATION_REPLY.with(|reply|reply.set(0x465344580001));assert_eq!(issuer.cancel(r),Ok(fsd_escrow::CancelOutcome::Cancelled));
    MUTATION_REPLY.with(|reply|reply.set(0x465344580101));assert_eq!(issuer.cancel(r),Ok(fsd_escrow::CancelOutcome::Committed));
    MUTATION_REPLY.with(|reply|reply.set(0x465344450001));assert_eq!(issuer.fence(r),Ok(()));
    MUTATION_REPLY.with(|reply|reply.set(0x465344520101));assert_eq!(issuer.retire(r,false),Ok(()));
    EXPECT_SETTLED.with(|value|value.set(1));assert_eq!(issuer.retire(r,true),Ok(()));
    for error in [-38,-9,-22,-11,-110,-116,0,1] {
        MUTATION_REPLY.with(|reply|reply.set(error));assert!(issuer.cancel(r).is_err());assert!(issuer.fence(r).is_err());assert!(issuer.retire(r,true).is_err());
    }
    assert!(CALLS.with(|calls|calls.borrow().iter().all(|call|matches!(call.0,55|65|66|67))));
}
