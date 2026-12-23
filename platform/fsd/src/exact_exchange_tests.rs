use crate as absd_fsd;
use alloc::{vec,vec::Vec};
use absd_fsd::exact_exchange::{Client,Transport};
use absd_fsd::proto::{self,Frame,op};
use std::collections::VecDeque;
struct Wire{tick:u64,clock_reads:usize,written:Vec<u8>,reply:VecDeque<u8>,stop_write:usize,stall_read:bool,empty_result:Option<Result<usize,i64>>,reply_delay:u64,read_max:usize}
impl Transport for Wire{
    fn ticks(&mut self)->u64{self.clock_reads+=1;self.tick}
    fn write(&mut self,bytes:&[u8],ticks:u64)->Result<usize,i64>{
        if self.written.len()>=self.stop_write{self.tick+=ticks;return Err(-110);}let n=bytes.len().min(7).min(self.stop_write-self.written.len());self.written.extend_from_slice(&bytes[..n]);Ok(n)
    }
    fn read(&mut self,bytes:&mut[u8],ticks:u64)->Result<usize,i64>{
        if self.stall_read||self.reply.is_empty(){if let Some(result)=self.empty_result{return result;}self.tick+=ticks;return Err(-110);}let n=bytes.len().min(self.read_max).min(self.reply.len());for out in &mut bytes[..n]{*out=self.reply.pop_front().unwrap();}self.tick+=self.reply_delay;self.reply_delay=0;Ok(n)
    }
}
fn wire()->Wire{Wire{tick:100,clock_reads:0,written:vec![],reply:VecDeque::new(),stop_write:usize::MAX,stall_read:false,empty_result:None,reply_delay:0,read_max:9}}
fn reply(seq:u64,payload:&[u8])->Vec<u8>{let mut reply=Frame::reply(0).bytes(payload).finish();proto::stamp_seq(&mut reply,seq);reply}
#[test]
fn lease_exact_client_partial_request_timeout_retains_exact_offset_and_refuses_new_work(){
    let mut client=Client::new();let mut wire=wire();wire.stop_write=13;let mut request=Frame::request(op::STAT).bytes(b"/bin").finish();proto::stamp_seq(&mut request,71);
    assert_eq!(client.request(&mut wire,request.clone(),71,50),Err(-110));assert_eq!(client.pending(),Some((71,13,150)));
    assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),72,50),Err(-116));assert_eq!(wire.written,request[..13]);
    wire.stop_write=usize::MAX;wire.reply=reply(71,b"done").into();assert_eq!(client.reconcile(&mut wire,50),Ok((0,b"done".to_vec())));assert_eq!(wire.written,request);assert_eq!(client.pending(),None);
}
#[test]
fn lease_exact_client_partial_reply_preserves_embedded_header_until_exact_continuation(){
    let mut client=Client::new();let mut wire=wire();let embedded=reply(88,b"stray");let mut payload=vec![b'x';200];payload.extend_from_slice(&embedded);let complete=reply(77,&payload);let cut=complete.len()-7;wire.reply=complete[..cut].to_vec().into();
    assert_eq!(client.request(&mut wire,Frame::request(op::READ_AT).finish(),77,50),Err(-110));let sent=wire.written.clone();assert_eq!(client.pending().unwrap().2,150);
    wire.reply=complete[cut..].to_vec().into();assert_eq!(client.reconcile(&mut wire,50),Ok((0,payload)));assert_eq!(wire.written,sent);
}
#[test]
fn lease_exact_client_wrong_sequence_and_bad_frame_permanently_refuse_channel_reuse(){
    for mut response in [reply(99,b"wrong"),reply(77,b"bad")] {
        if response==reply(77,b"bad"){*response.last_mut().unwrap()^=1;}
        let mut client=Client::new();let mut wire=wire();wire.reply=response.into();assert_eq!(client.request(&mut wire,Frame::request(op::STAT).finish(),77,50),Err(-74));
        wire.reply=reply(77,b"later").into();assert_eq!(client.reconcile(&mut wire,50),Err(-116));assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),78,50),Err(-116));
    }
}

fn partial_conversation()->(Client,Wire,Vec<u8>){
 let mut client=Client::new();let mut wire=wire();let complete=reply(77,b"unfinished original reply");let cut=complete.len()-7;wire.reply=complete[..cut].to_vec().into();
 assert_eq!(client.request(&mut wire,Frame::request(op::READ_AT).finish(),77,50),Err(-110));(client,wire,complete[cut..].to_vec())
}
fn permanent_transport_refusal(result:Result<usize,i64>,expected:i64){
 let(mut client,mut wire,tail)=partial_conversation();let sent=wire.written.clone();wire.empty_result=Some(result);
 assert_eq!(client.reconcile(&mut wire,25),Err(expected));assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),78,25),Err(-116));
 wire.empty_result=None;wire.reply=tail.into();assert_eq!(client.reconcile(&mut wire,25),Err(-116));assert_eq!(wire.written,sent);
}
#[test]fn lease_exact_client_server_exit_mid_reply_permanently_fences_conversation(){permanent_transport_refusal(Err(-9),-9);}
#[test]fn lease_exact_client_eof_mid_reply_permanently_fences_conversation(){permanent_transport_refusal(Ok(0),-5);}
#[test]fn lease_exact_client_issuer_closed_mid_reply_permanently_fences_conversation(){permanent_transport_refusal(Err(-116),-116);}
#[test]fn lease_exact_client_silence_past_reconciliation_bound_stays_uncertain_and_fenced(){
 let(mut client,mut wire,_)=partial_conversation();let pending=client.pending();let sent=wire.written.clone();
 for _ in 0..2{let before=wire.tick;assert_eq!(client.reconcile(&mut wire,25),Err(-110));assert_eq!(wire.tick-before,25);assert_eq!(client.pending(),pending);assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),78,25),Err(-116));}
 assert_eq!(wire.written,sent);
}

#[test]
fn exact_client_refuses_a_complete_reply_after_the_original_deadline(){
 let mut client=Client::new();let mut wire=wire();wire.reply=reply(77,b"late").into();wire.reply_delay=51;
 assert_eq!(client.request_before(&mut wire,Frame::request(op::STAT).finish(),77,150),Err(-110));
 assert_eq!(wire.tick,151);
}

// #234: resumable start/step. No wait inside one step exceeds its bound.
use absd_fsd::exact_exchange::Step;
fn drive_steps(client:&mut Client,wire:&mut Wire,limit:usize)->Step{
 for _ in 0..limit{match client.step(wire,0){Step::Moved=>continue,other=>return other}}Step::Moved
}
#[test]
fn step_without_room_or_reply_is_idle_and_never_moves_the_original_deadline(){
 let mut client=Client::new();let mut wire=wire();wire.stop_write=0;
 client.start(Frame::request(op::STAT).bytes(b"/bin").finish(),71,150).unwrap();
 for _ in 0..5{assert_eq!(client.step(&mut wire,0),Step::Idle);}
 assert_eq!(wire.tick,100);assert_eq!(client.pending(),Some((71,0,150)));assert!(wire.written.is_empty());
 wire.stop_write=usize::MAX;assert_eq!(drive_steps(&mut client,&mut wire,100),Step::Idle);
 assert_eq!(client.pending().unwrap().2,150);wire.reply=reply(71,b"ok").into();
 assert_eq!(drive_steps(&mut client,&mut wire,100),Step::Done(Ok((0,b"ok".to_vec()))));assert_eq!(client.pending(),None);
}
#[test]
fn stepped_conversation_writes_the_same_bytes_as_a_blocking_request(){
 let frame = Frame::request(op::READ_AT).bytes(&[7u8;600]);
 let mut blocking=Client::new();let mut a=wire();a.reply=reply(77,b"same").into();
 assert_eq!(blocking.request_before(&mut a,Frame::request(op::READ_AT).bytes(&[7u8;600]).finish(),77,1000),Ok((0,b"same".to_vec())));
 let mut stepped=Client::new();let mut b=wire();b.reply=reply(77,b"same").into();stepped.start(frame,77,1000).unwrap();
 assert_eq!(drive_steps(&mut stepped,&mut b,1000),Step::Done(Ok((0,b"same".to_vec()))));assert_eq!(a.written,b.written);
}
#[test]
fn in_flight_conversation_refuses_with_again_and_a_timed_out_one_with_refused(){
 let mut client=Client::new();let mut wire=wire();client.start(Frame::request(op::STAT).finish(),71,150).unwrap();
 assert_eq!(client.start(Frame::request(op::SYNC).finish(),72,500),Err(-11));
 assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),72,50),Err(-11));
 assert_eq!(client.reconcile(&mut wire,50),Err(-11),"a live owner's conversation is not reconcilable by another caller");
 assert!(matches!(drive_steps(&mut client,&mut wire,100),Step::Idle));
 wire.tick=150;assert_eq!(client.step(&mut wire,0),Step::Done(Err(-110)));
 assert_eq!(client.start(Frame::request(op::SYNC).finish(),72,500),Err(-116));
 assert_eq!(client.step_reconcile(&mut wire,0,400),Step::Idle);
 wire.reply=reply(71,b"late").into();
 let mut done=Step::Idle;for _ in 0..100{done=client.step_reconcile(&mut wire,0,400);if matches!(done,Step::Done(_)){break;}}
 assert_eq!(done,Step::Done(Ok((0,b"late".to_vec()))));assert_eq!(client.start(Frame::request(op::SYNC).finish(),72,500),Ok(()));
}
#[test]
fn partial_request_resumes_at_its_retained_offset_after_a_stepped_timeout(){
 let mut client=Client::new();let mut wire=wire();wire.stop_write=13;let mut request=Frame::request(op::STAT).bytes(b"/bin").finish();proto::stamp_seq(&mut request,71);
 client.start(request.clone(),71,150).unwrap();assert_eq!(drive_steps(&mut client,&mut wire,100),Step::Idle);
 assert_eq!(client.pending(),Some((71,13,150)));wire.tick=150;assert_eq!(client.step(&mut wire,0),Step::Done(Err(-110)));
 assert_eq!(client.start(Frame::request(op::SYNC).finish(),72,500),Err(-116));
 wire.stop_write=usize::MAX;wire.reply=reply(71,b"done").into();assert_eq!(client.reconcile(&mut wire,50),Ok((0,b"done".to_vec())));
 assert_eq!(wire.written,request,"the wire holds exactly the original frame");
}
#[test]
fn malformed_stepped_reply_fences_the_channel_permanently(){
 let mut client=Client::new();let mut wire=wire();wire.reply=reply(99,b"wrong").into();client.start(Frame::request(op::STAT).finish(),77,500).unwrap();
 assert_eq!(drive_steps(&mut client,&mut wire,100),Step::Done(Err(-74)));
 assert_eq!(client.start(Frame::request(op::SYNC).finish(),78,500),Err(-116));assert_eq!(client.step(&mut wire,0),Step::Done(Err(-116)));
}
// A logger channel outlives its holders: the dead generation's late reply
// (PID 4) is still in the pipe when the next generation (PID 5) sends its
// first request. The successor drops it, counted, and takes its own reply.
const PREDECESSOR:u64=(4<<32)|3;
const OWN:u64=(5<<32)|1;
#[test]
fn exact_client_drops_a_predecessors_complete_reply_and_takes_its_own(){
 let mut client=Client::new();let mut wire=wire();let mut pipe=reply(PREDECESSOR,b"gen 1 late");pipe.extend_from_slice(&reply(OWN,b"version"));wire.reply=pipe.into();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Ok((0,b"version".to_vec())));
 assert_eq!(client.stale_replies(),(1,PREDECESSOR));assert_eq!(client.pending(),None);
 wire.reply=reply(OWN+1,b"next").into();assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Ok((0,b"next".to_vec())));
}
#[test]
fn exact_client_own_pid_wrong_sequence_is_still_malformed(){
 let mut client=Client::new();let mut wire=wire();wire.reply=reply(OWN+1,b"own pid, wrong count").into();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-74));assert_eq!(client.stale_replies(),(0,0));
 assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+2,50),Err(-116));
}
#[test]
fn exact_client_never_drops_a_partial_or_malformed_predecessor_frame(){
 // Truncated: its header announces bytes that run into the own reply.
 let stale=reply(PREDECESSOR,b"gen 1 late");let mut pipe=stale[..stale.len()-7].to_vec();pipe.extend_from_slice(&reply(OWN,b"version"));
 // Whole but failing its check.
 let mut bad=reply(PREDECESSOR,b"gen 1 late");*bad.last_mut().unwrap()^=1;bad.extend_from_slice(&reply(OWN,b"version"));
 // Garbage ahead of a predecessor's frame.
 let mut junk=b"xx".to_vec();junk.extend_from_slice(&reply(PREDECESSOR,b"gen 1 late"));junk.extend_from_slice(&reply(OWN,b"version"));
 for pipe in [pipe,bad,junk]{
  let mut client=Client::new();let mut wire=wire();wire.reply=pipe.into();
  assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-74));assert_eq!(client.stale_replies(),(0,0));
 }
 // Only part of a predecessor's frame, then silence: never taken as whole.
 let mut client=Client::new();let mut wire=wire();wire.reply=stale[..stale.len()-7].to_vec().into();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-110));assert_eq!(client.stale_replies(),(0,0));
}
// merge74 (Kimi on the logd port): a predecessor's reply dropped on the
// resumable reconcile path is reported by the step that dropped it, with no
// further exchange; the own conversation stays pending.
#[test]
fn resumable_reconcile_reports_a_dropped_predecessor_reply_from_the_dropping_step(){
 use absd_fsd::exact_exchange::reporting_stale;use alloc::{format,string::{String,ToString}};
 let mut client=Client::new();let mut wire=wire();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-110));
 wire.reply=reply(PREDECESSOR,b"gen 1 late").into();
 let mut lines:Vec<String>=Vec::new();let mut reported_at=None;
 for step in 0..100{
  let mut seen=Vec::new();
  let outcome=reporting_stale(&mut client,|c|c.step_reconcile(&mut wire,0,400),|line|seen.push(line.to_string()));
  if !seen.is_empty(){assert_eq!(outcome,Step::Idle);reported_at=Some(step);lines.extend(seen);break;}
  assert_eq!(outcome,Step::Moved);
 }
 assert!(reported_at.is_some(),"the dropping step reported nothing");
 assert_eq!(lines,vec![format!("FSD CLIENT discarded predecessor replies count=1 total=1 last_seq={PREDECESSOR:#x}\n")]);
 assert_eq!(client.stale_replies(),(1,PREDECESSOR));assert_eq!(client.pending().map(|p|p.0),Some(OWN));
 // Nothing further is reported by a step that drops nothing.
 let mut seen=Vec::new();reporting_stale(&mut client,|c|c.step_reconcile(&mut wire,0,400),|line|seen.push(line.to_string()));assert!(seen.is_empty());
}

// lane fsd-release-20261120 (I3/I5): settling after an in-place rebind.
fn rebind_report(executed_through:u64,last_reply:Vec<u8>)->absd_fsd::control::RebindReply{
    absd_fsd::control::RebindReply{old_gen:1,new_gen:2,executed_through,last_reply,not_executed:vec![],partial_dropped:0,fenced_frames:0,fenced_bytes:0,opens:vec![],root_rows:vec![]}
}
#[test]
fn rebind_settles_a_timed_out_conversation_exactly_and_unblocks_the_client(){
    use absd_fsd::control::Resolution;
    let seq=(7<<32)|71;
    // Executed: the record's reply is the conversation's reply.
    let mut client=Client::new();let mut wire=self::wire();
    assert_eq!(client.request(&mut wire,Frame::request(op::STAT).finish(),seq,50),Err(-110));
    assert_eq!(client.settle_rebind(&rebind_report(seq,reply(seq,b"done"))),Resolution::Reconciled(0,b"done".to_vec()));
    assert_eq!(client.pending(),None);let mut fresh=self::wire();fresh.reply=reply(seq+1,b"next").into();
    assert_eq!(client.request(&mut fresh,Frame::request(op::SYNC).finish(),seq+1,50),Ok((0,b"next".to_vec())));
    // Never executed: settled, and the client is usable again.
    let mut client=Client::new();let mut wire=self::wire();wire.stop_write=5;
    assert_eq!(client.request(&mut wire,Frame::request(op::STAT).finish(),seq,50),Err(-110));
    assert_eq!(client.settle_rebind(&rebind_report(seq-1,reply(seq-1,b""))),Resolution::NotExecuted);assert_eq!(client.pending(),None);
    // A fenced (blocked) client is unblocked by a clean rebind.
    // (Own PID, wrong count: a predecessor PID would be dropped as stale.)
    let mut client=Client::new();let mut wire=self::wire();wire.reply=reply(seq+1,b"wrong").into();
    assert_eq!(client.request(&mut wire,Frame::request(op::STAT).finish(),seq,50),Err(-74));
    assert_eq!(client.settle_rebind(&rebind_report(seq,reply(seq,b"right"))),Resolution::Reconciled(0,b"right".to_vec()));
}
#[test]
fn rebind_contradiction_latches_the_client_refused(){
    use absd_fsd::control::Resolution;
    let seq=(7<<32)|71;let mut client=Client::new();let mut wire=self::wire();
    assert_eq!(client.request(&mut wire,Frame::request(op::STAT).finish(),seq,50),Err(-110));
    assert_eq!(client.settle_rebind(&rebind_report(seq+5,reply(seq+5,b""))),Resolution::Contradiction);
    assert!(client.latched());
    assert_eq!(client.settle_rebind(&rebind_report(seq,reply(seq,b"late"))),Resolution::Contradiction,"no second rebind recovers it");
    let mut fresh=self::wire();assert_eq!(client.request(&mut fresh,Frame::request(op::SYNC).finish(),seq+9,50),Err(-116));
}
// The read that brought this process's reply also brought more. A
// predecessor's whole reply behind it is dropped and counted by that same
// call; nothing read is dropped with the finished conversation.
type Reply=Result<(i64,Vec<u8>),i64>;
fn reports(client:&mut Client,operation:impl FnOnce(&mut Client)->Reply)->(Reply,Vec<alloc::string::String>){
 use alloc::string::ToString;let mut lines=Vec::new();
 let result=absd_fsd::exact_exchange::reporting_stale(client,operation,|line|lines.push(line.to_string()));(result,lines)
}
#[test]
fn exact_client_counts_a_predecessors_reply_read_behind_its_own(){
 let mut client=Client::new();let mut wire=wire();wire.read_max=256;
 let mut pipe=reply(OWN,b"version");pipe.extend_from_slice(&reply(PREDECESSOR,b"gen 1 late"));pipe.extend_from_slice(&reply(PREDECESSOR+1,b"gen 1 later"));wire.reply=pipe.into();
 let (result,lines)=reports(&mut client,|c|c.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50));
 assert_eq!(result,Ok((0,b"version".to_vec())));assert!(wire.reply.is_empty(),"one read brought all three frames");
 assert_eq!(client.stale_replies(),(2,PREDECESSOR+1));
 assert_eq!(lines,vec![alloc::format!("FSD CLIENT discarded predecessor replies count=2 total=2 last_seq={:#x}\n",PREDECESSOR+1)]);
 wire.reply=reply(OWN+1,b"next").into();assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Ok((0,b"next".to_vec())));
}
#[test]
fn exact_client_keeps_a_frame_cut_by_its_own_read_for_the_next_conversation(){
 let mut client=Client::new();let mut wire=wire();wire.read_max=256;
 let stale=reply(PREDECESSOR,b"gen 1 late");let cut=stale.len()/2;
 let mut pipe=reply(OWN,b"version");pipe.extend_from_slice(&stale[..cut]);wire.reply=pipe.into();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Ok((0,b"version".to_vec())));
 assert!(wire.reply.is_empty());assert_eq!(client.stale_replies(),(0,0),"half a frame is not a reply");
 let mut pipe=stale[cut..].to_vec();pipe.extend_from_slice(&reply(OWN+1,b"next"));wire.reply=pipe.into();
 assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Ok((0,b"next".to_vec())));
 assert_eq!(client.stale_replies(),(1,PREDECESSOR));
}
#[test]
fn exact_client_keeps_an_unasked_own_pid_frame_and_refuses_on_it_next(){
 let mut client=Client::new();let mut wire=wire();wire.read_max=256;
 let mut pipe=reply(OWN,b"version");pipe.extend_from_slice(&reply(OWN+7,b"unasked"));wire.reply=pipe.into();
 assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Ok((0,b"version".to_vec())));assert_eq!(client.stale_replies(),(0,0));
 assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Err(-74));
}
// The logger's channel, delimited (`delimit`). Generation 1 (PID 4) dies
// having read part of a reply; what it left holds a whole valid frame
// addressed to its successor. The successor (PID 5) discards the leftover
// at the first boundary, counted, and starts on its own reply.
use absd_fsd::delimit::encode;
fn forged_payload()->Vec<u8>{let mut payload=vec![b'x';40];payload.extend_from_slice(&reply(OWN,b"forged"));payload.extend_from_slice(&[0,0,b'y',0]);payload}
/// A predecessor that read `taken` bytes of its reply and died: the wire as it left it.
fn wire_after_a_predecessor_died(taken:usize)->Wire{
 let mut predecessor=Client::delimited();let mut wire=wire();let whole=encode(&reply(PREDECESSOR,&forged_payload()));
 wire.reply=whole[..taken].to_vec().into();
 assert_eq!(predecessor.request(&mut wire,Frame::request(op::READ_AT).finish(),PREDECESSOR,50),Err(-110));assert!(wire.reply.is_empty());
 drop(predecessor);wire.written.clear();wire.reply=whole[taken..].to_vec().into();wire
}
#[test]
fn delimited_successor_starts_cleanly_after_a_predecessor_died_mid_reply(){
 let whole=encode(&reply(PREDECESSOR,&forged_payload())).len();
 // Cut after the leading boundary alone, inside the header, the payload
 // and the check, and with only the trailing boundary left.
 for taken in [1,9,30,60,whole-5,whole-1]{
  let mut wire=wire_after_a_predecessor_died(taken);wire.reply.extend(encode(&reply(OWN,b"version")));
  let mut client=Client::delimited();
  assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Ok((0,b"version".to_vec())),"cut at {taken}");
  assert_eq!(client.predecessor_tail(),(whole-1-taken>0).then_some((whole-1-taken) as u64),"cut at {taken}");
  assert_eq!(client.stale_replies(),(0,0));assert_eq!(client.pending(),None);
  wire.reply=encode(&reply(OWN+1,b"next")).into();assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Ok((0,b"next".to_vec())));
 }
}
#[test]
fn delimited_successor_drops_a_tail_and_then_a_whole_late_reply(){
 let mut wire=wire_after_a_predecessor_died(30);wire.reply.extend(encode(&reply(PREDECESSOR+1,b"gen 1 late")));
 // The successor's own reply arrives only after its request is written.
 let mut client=Client::delimited();assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-110));
 assert_eq!(client.stale_replies(),(1,PREDECESSOR+1));assert!(client.predecessor_tail().is_some());
 wire.reply=encode(&reply(OWN,b"version")).into();assert_eq!(client.reconcile(&mut wire,50),Ok((0,b"version".to_vec())));
}
#[test]
fn delimited_client_reports_the_discarded_tail_from_the_discarding_call(){
 let whole=encode(&reply(PREDECESSOR,&forged_payload())).len();
 let mut wire=wire_after_a_predecessor_died(30);wire.reply.extend(encode(&reply(OWN,b"version")));
 let mut client=Client::delimited();
 let (result,lines)=reports(&mut client,|c|c.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50));
 assert_eq!(result,Ok((0,b"version".to_vec())));
 assert_eq!(lines,vec![alloc::format!("FSD CLIENT discarded predecessor partial reply bytes={}\n",whole-31)]);
 wire.reply=encode(&reply(OWN+1,b"next")).into();
 let (result,lines)=reports(&mut client,|c|c.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50));
 assert_eq!(result,Ok((0,b"next".to_vec())));assert!(lines.is_empty(),"reported once");
}
#[test]
fn delimited_client_on_a_clean_pipe_discards_nothing(){
 let mut client=Client::delimited();let mut wire=wire();wire.reply=encode(&reply(OWN,b"version")).into();
 let (result,lines)=reports(&mut client,|c|c.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50));
 assert_eq!(result,Ok((0,b"version".to_vec())));assert!(lines.is_empty());assert_eq!(client.predecessor_tail(),None);
}
#[test]
fn delimited_client_refuses_damage_after_its_first_boundary(){
 // Leftover-like bytes between two frames are not a predecessor's: the
 // first boundary has passed.
 let mut between=encode(&reply(PREDECESSOR,b"gen 1 late"));between.extend_from_slice(b"xx");between.extend(encode(&reply(OWN,b"version")));
 let mut bad=reply(OWN,b"version");*bad.last_mut().unwrap()^=1;
 // Plain frames from a server that does not delimit.
 for pipe in [between,encode(&bad),reply(OWN,b"version")]{
  let mut client=Client::delimited();let mut wire=wire();wire.reply=pipe.into();
  assert_eq!(client.request(&mut wire,Frame::request(op::VERSION).finish(),OWN,50),Err(-74));
  assert_eq!(client.request(&mut wire,Frame::request(op::SYNC).finish(),OWN+1,50),Err(-116));
 }
}
#[test]
fn delimited_client_writes_its_request_delimited_and_resumes_it_at_its_offset(){
 let mut request=Frame::request(op::STAT).bytes(b"/var/log").finish();proto::stamp_seq(&mut request,OWN);let stuffed=encode(&request);
 let mut plain_wire=wire();
 let mut client=Client::delimited();let mut wire=wire();wire.stop_write=13;
 assert_eq!(client.request(&mut wire,Frame::request(op::STAT).bytes(b"/var/log").finish(),OWN,50),Err(-110));
 assert_eq!(wire.written,stuffed[..13]);assert_eq!(client.pending(),Some((OWN,13,150)));
 wire.stop_write=usize::MAX;wire.reply=encode(&reply(OWN,b"done")).into();
 assert_eq!(client.reconcile(&mut wire,50),Ok((0,b"done".to_vec())));assert_eq!(wire.written,stuffed);
 // A plain client's bytes are unchanged.
 let mut plain=Client::new();plain_wire.reply=reply(OWN,b"done").into();
 assert_eq!(plain.request(&mut plain_wire,Frame::request(op::STAT).bytes(b"/var/log").finish(),OWN,50),Ok((0,b"done".to_vec())));assert_eq!(plain_wire.written,request);
}

// Composition regression: logger-tail retention must not cross a physical rebind.
#[test]
fn rebind_discards_buffered_old_transport_bytes_before_a_new_conversation(){
 let mut client=Client::new();let mut old=wire();old.read_max=256;
 let seq=(7<<32)|71;
 let mut bytes=reply(seq,b"old reply");
 bytes.extend_from_slice(&reply(seq+1,b"old partial")[..13]);old.reply=bytes.into();
 assert_eq!(client.request(&mut old,Frame::request(op::SPACE).finish(),seq,50),Ok((0,b"old reply".to_vec())));
 assert!(old.reply.is_empty(),"the partial old frame was read into client storage");
 assert_eq!(client.settle_rebind(&rebind_report(seq,reply(seq,b"old reply"))),absd_fsd::control::Resolution::Clean);
 let mut fresh=wire();fresh.reply=reply(seq+2,b"new transport").into();
 assert_eq!(client.request(&mut fresh,Frame::request(op::SPACE).finish(),seq+2,50),Ok((0,b"new transport".to_vec())),"old transport bytes cannot contaminate replacement input");
}

#[test]
fn blocking_exchange_reads_once_per_unit_and_refuses_a_reply_at_deadline() {
    for delay in [4, 5] {
        let mut client = Client::new();
        let mut wire = wire();
        wire.reply = reply(71, b"done").into();
        wire.read_max = usize::MAX;
        wire.reply_delay = delay;
        let request = Frame::request(op::MOUNTS).finish();
        let length = request.len();
        let expected = if delay == 5 { Err(-110) } else { Ok((0, b"done".to_vec())) };
        assert_eq!(client.request_before(&mut wire, request, 71, 105), expected);
        assert_eq!(wire.tick, 100 + delay);
        assert_eq!(wire.clock_reads, length.div_ceil(7) + 2);
        if delay == 5 {
            assert_eq!(client.pending(), Some((71, length, 105)));
            assert_eq!(client.reconcile(&mut wire, 1), Ok((0, b"done".to_vec())));
        }
    }
}

#[test]
fn successor_timeout_and_duplicate_leave_local_control_usable() {
    let mut client = Client::new();
    let mut wire = wire();
    let request = || {
        Frame::request(op::SESSION_SEAL)
            .u8(crate::settlement::SUCCESSOR)
            .u64(4)
            .bytes(&[1; crate::generation::SIZE])
    };
    for seq in 71..=73 {
        assert_eq!(client.request(&mut wire, request(), seq, 50), Err(-110));
    }
    for seq in [71, 72, 73, 73] {
        wire.reply.extend(reply(seq, b"late"));
    }
    wire.reply.extend(reply(74, b"local"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), 74, 50),
        Ok((0, b"local".to_vec()))
    );
    // A duplicate can surface after the first unrelated reply.
    wire.reply.extend(reply(73, b"duplicate"));
    wire.reply.extend(reply(75, b"second"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), 75, 50),
        Ok((0, b"second".to_vec()))
    );
    wire.reply.extend(reply(74, b"wrong"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), 76, 50),
        Err(-74)
    );
}

#[test]
fn successor_replay_tracks_only_sent_sequences_across_a_write_timeout() {
    let mut client = Client::new();
    let mut wire = wire();
    let request = || {
        Frame::request(op::SESSION_SEAL)
            .u8(crate::settlement::SUCCESSOR)
            .u64(4)
            .bytes(&[1; crate::generation::SIZE])
            .finish()
    };
    let late = reply(71, b"first");
    wire.reply.extend(&late[..8]);
    assert_eq!(client.request(&mut wire, request(), 71, 50), Err(-110));
    wire.stop_write = wire.written.len();
    assert_eq!(client.request(&mut wire, request(), 72, 50), Err(-110));
    wire.stop_write = usize::MAX;
    assert_eq!(client.request(&mut wire, request(), 73, 50), Err(-110));
    wire.reply.extend(&late[8..]);
    wire.reply.extend(reply(74, b"local"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), 74, 50),
        Ok((0, b"local".to_vec()))
    );
    wire.stop_write = wire.written.len() + 4;
    assert_eq!(client.request(&mut wire, request(), 75, 50), Err(-110));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), 76, 50),
        Err(-116)
    );
}

#[test]
fn late_successor_reply_survives_the_runtime_sequence_wrap() {
    let mut client = Client::new();
    let mut wire = wire();
    let offer = Frame::request(op::SESSION_SEAL)
        .u8(crate::settlement::SUCCESSOR)
        .u64(4)
        .bytes(&[1; crate::generation::SIZE]);
    let pid = 7u64 << 32;
    let last = pid | u32::MAX as u64;
    assert_eq!(client.request(&mut wire, offer, last, 50), Err(-110));
    wire.reply.extend(reply(last, b"late"));
    wire.reply.extend(reply(pid | 1, b"local"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), pid | 1, 50),
        Ok((0, b"local".to_vec()))
    );
    // Once a sequence is reused, replies to the new operation cannot
    // be discarded as duplicates of the old offer.
    wire.reply.extend(reply(last, b"reused"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), last, 50),
        Ok((0, b"reused".to_vec()))
    );
    wire.reply.extend(reply(last, b"wrong"));
    assert_eq!(
        client.request(&mut wire, Frame::request(op::STAT), pid | 1, 50),
        Err(-74)
    );
}
