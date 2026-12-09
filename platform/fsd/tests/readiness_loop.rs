//! Exercise the serving-loop quiet decision with the actual protocol parser.
use absd_fsd::readiness::Quiet;
use absd_fsd::{Inbox, Taken, proto};

#[test]
fn shutdown_grace_never_converts_pending_leases_to_clean_stop(){
    use absd_fsd::readiness::stop_ready;
    assert_eq!(stop_ready(true,1,0),Ok(false));
    assert_eq!(stop_ready(true,1,1999),Ok(false));
    assert_eq!(stop_ready(true,1,2000),Err(-110));
    assert_eq!(stop_ready(false,1,u64::MAX),Err(-110));
    assert_eq!(stop_ready(true,0,0),Ok(true));
    assert_eq!(stop_ready(false,0,1999),Ok(false));
    assert_eq!(stop_ready(false,0,2000),Ok(true));
}

fn nested_frames() -> (Vec<u8>, Vec<u8>, usize) {
    let inner = proto::Frame::request(proto::op::COMMIT).finish_seq(9);
    let outer = proto::Frame::request(proto::op::WRITE_AT)
        .bytes(&inner)
        .bytes(&[0x55; 64])
        .finish_seq(7);
    let prefix = proto::HEADER + 1 + inner.len();
    (outer, inner, prefix)
}

#[test]
fn an_empty_poll_does_not_resynchronize_a_live_partial_frame() {
    let (outer, _, prefix) = nested_frames();
    let mut inbox = Inbox::new();
    let mut quiet = Quiet::default();
    inbox.push(&outer[..prefix]);
    assert_eq!(inbox.take(), Taken::Nothing);
    if quiet.empty(100) {
        inbox.idle();
    }
    assert_eq!(inbox.take(), Taken::Nothing);
    if quiet.empty(101) {
        inbox.idle();
    }
    assert_eq!(inbox.take(), Taken::Nothing);
    quiet.reset();
    inbox.push(&outer[prefix..]);
    assert_eq!(
        inbox.take(),
        Taken::Frame {
            seq: 7,
            body: outer[proto::HEADER..outer.len() - proto::TRAILER].to_vec()
        }
    );
}

#[test]
fn a_full_quiet_period_still_recovers_the_next_holders_frame() {
    let (outer, inner, prefix) = nested_frames();
    let mut inbox = Inbox::new();
    let mut quiet = Quiet::default();
    inbox.push(&outer[..prefix]);
    assert!(!quiet.empty(100));
    assert!(quiet.empty(102));
    inbox.idle();
    assert_eq!(
        inbox.take(),
        Taken::Frame {
            seq: 9,
            body: inner[proto::HEADER..inner.len() - proto::TRAILER].to_vec()
        }
    );
}

#[test]
fn a_full_reply_returns_immediately_and_another_channel_can_advance() {
    use absd_fsd::readiness::reply_turn;
    let a=vec![0x41;4096];let b=vec![0x42;1024];
    let mut sent=[0usize;2];let mut visits=Vec::new();
    for channel in absd_fsd::readiness::round_robin(0,2) {
        let mut transfers=0;
        let output=if channel==0{&a}else{&b};
        let progress=reply_turn(output,&mut sent[channel],&mut transfers,||true,|chunk|{
            assert!(chunk.len()<=absd_fsd::readiness::TRANSFER_BYTES);visits.push(channel);
            if channel==0{Err(-11)}else{Ok(chunk.len())}
        }).unwrap();
        assert_eq!(progress,channel==1);
        if channel==0{assert_eq!(transfers,1);}
    }
    assert_eq!(sent,[0,1024]);assert_eq!(visits,[0,1]);
    let mut transfers=0;
    assert!(reply_turn(&a,&mut sent[0],&mut transfers,||true,|chunk|Ok(chunk.len())).unwrap());
    assert_eq!(sent[0],a.len());
}
#[test]
fn reply_turn_caps_work_even_when_a_reader_drains_continuously() {
    use absd_fsd::readiness::reply_turn;
    let output=vec![0x33;100_000];let mut sent=0;let mut transfers=0;
    assert!(reply_turn(&output,&mut sent,&mut transfers,||true,|chunk|Ok(chunk.len())).unwrap());
    assert_eq!((transfers,sent),(16,16*1024));
    let before=sent;
    assert!(!reply_turn(&output,&mut sent,&mut transfers,||true,|_|panic!("work limit")).unwrap());
    assert_eq!(sent,before);
    transfers=0;
    assert!(!reply_turn(&output,&mut sent,&mut transfers,||false,|_|panic!("time limit")).unwrap());
    assert_eq!((transfers,sent),(0,before));
}
#[test]
fn refused_or_invalid_reply_attempts_do_not_advance_the_unsent_offset() {
    use absd_fsd::readiness::reply_turn;
    let output=[0x44;256];
    for result in [Ok(0),Ok(257),Err(-11),Err(-32)] {
        let mut sent=0;let mut transfers=0;
        let actual=reply_turn(&output,&mut sent,&mut transfers,||true,|_|result);
        assert_eq!(sent,0);assert_eq!(transfers,1);
        assert_eq!(actual,match result{Ok(0)|Err(-11)=>Ok(false),Ok(_)=>Err(-5),Err(code)=>Err(code)});
    }
}
#[test]
fn a_draining_reply_takes_the_idle_wait_and_a_stalled_one_gives_it_back() {
    use absd_fsd::readiness::{DRAIN_BYTES, drain_wait, reply_turn};
    let output=vec![0x55;3000];let (mut sent,mut stalled)=(1024,false);
    // The client reads during the wait: the next pipe-full of bytes moves.
    assert!(drain_wait(&output,&mut sent,&mut stalled,|chunk|{assert_eq!(chunk.len(),DRAIN_BYTES);Ok(chunk.len())}));
    assert_eq!((sent,stalled),(2048,false));
    // A short final wait moves only what is left.
    assert!(drain_wait(&output,&mut sent,&mut stalled,|chunk|{assert_eq!(chunk.len(),952);Ok(500)}));
    assert_eq!((sent,stalled),(2548,false));
    // No room within the wait, a vanished reader, or an impossible count:
    // nothing moves, and no later idle wait is spent on this reply.
    for result in [Err(-110),Err(-32),Ok(0),Ok(453)] {
        let (mut sent,mut stalled)=(2548,false);
        assert!(!drain_wait(&output,&mut sent,&mut stalled,|_|result));
        assert_eq!((sent,stalled),(2548,true));
        assert!(!drain_wait(&output,&mut sent,&mut stalled,|_|panic!("a stalled reply waits on requests")));
        // The ready-only turn still owns the judgment and the offset.
        let mut transfers=0;
        assert_eq!(reply_turn(&output,&mut sent,&mut transfers,||true,|_|Err(-32)),Err(-32));
        assert_eq!(sent,2548);
    }
    // A reply already sent whole never writes.
    let (mut sent,mut stalled)=(3000,false);
    assert!(!drain_wait(&output,&mut sent,&mut stalled,|_|panic!("nothing is pending")));
    assert!(!stalled);
}
