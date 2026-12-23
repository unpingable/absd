//! One conversation on a private channel. A timeout retains exact transport
//! progress. Only a provisional successor offer at a request boundary
//! permits new work without explicit reconciliation.
use alloc::vec::Vec;
use crate::{Inbox,Taken};
use crate::delimit::Deframer;
use crate::proto;
const TIMEOUT:i64=-110;
const REFUSED:i64=-116;
const MALFORMED:i64=-74;
const IO:i64=-5;
/// Timed transfers must return an exact byte count, including on partial
/// progress. A refusal reports no additional bytes transferred.
pub trait Transport {
    fn ticks(&mut self)->u64;
    fn write(&mut self,bytes:&[u8],ticks:u64)->Result<usize,i64>;
    fn read(&mut self,bytes:&mut[u8],ticks:u64)->Result<usize,i64>;
}
/// A request awaiting the sequence of its conversation.
pub enum RequestFrame {
    /// A locally built request, still awaiting its first checksum.
    Built(proto::Frame),
    /// Bytes supplied through a raw request API, to be restamped.
    Framed(Vec<u8>),
}

impl From<proto::Frame> for RequestFrame {
    fn from(frame: proto::Frame) -> Self {
        Self::Built(frame)
    }
}

impl From<Vec<u8>> for RequestFrame {
    fn from(frame: Vec<u8>) -> Self {
        Self::Framed(frame)
    }
}

impl RequestFrame {
    pub fn has_valid_length(&self) -> bool {
        let length = match self {
            Self::Built(frame) => frame.0.len().saturating_add(proto::TRAILER),
            Self::Framed(frame) => frame.len(),
        };
        (proto::HEADER + 1 + proto::TRAILER..=proto::MAX_FRAME).contains(&length)
    }

    pub fn opcode(&self) -> Option<u8> {
        match self {
            Self::Built(frame) => frame.0.get(proto::HEADER),
            Self::Framed(frame) => frame.get(proto::HEADER),
        }.copied()
    }

    /// Only SUCCESSOR is a provisional, replayable CONTROL operation.
    /// No ordinary filesystem operation or custody request qualifies.
    pub fn is_successor(&self) -> bool {
        let (bytes, trailer) = match self {
            Self::Built(frame) => (&frame.0, 0),
            Self::Framed(bytes) => (bytes, proto::TRAILER),
        };
        bytes.len() == proto::HEADER + 10 + crate::generation::SIZE + trailer
            && bytes[proto::HEADER..proto::HEADER + 2]
                == [proto::op::SESSION_SEAL, crate::settlement::SUCCESSOR]
    }

    /// Serialize the request with its assigned sequence. Call after checking its length.
    pub fn stamp(self, seq: u64) -> Vec<u8> {
        match self {
            Self::Built(frame) => frame.finish_seq(seq),
            Self::Framed(mut frame) => {
                proto::stamp_seq(&mut frame, seq);
                frame
            }
        }
    }
}

type Offers = [u64; crate::settlement::SUCCESSOR_ATTEMPTS];
struct Pending {
    successor: bool,
    frame: Vec<u8>,
    written: usize,
    seq: u64,
    inbox: Inbox,
    original_deadline: u64,
    live: bool,
}
/// One bounded unit of a resumable conversation (#234).
#[derive(Debug,PartialEq,Eq)]
pub enum Step {
    /// At most one transfer moved bytes; call again.
    Moved,
    /// Nothing could move within the given wait; the deadline has not passed.
    Idle,
    /// The reply, or the refusal that ended this attempt. A timeout keeps
    /// the stepped conversation for reconciliation.
    Done(Result<(i64,Vec<u8>),i64>),
}
const AGAIN:i64=-11;
/// `stale`: complete verified replies discarded because their sequence
/// word's PID half named an earlier holder of the channel, and the last
/// such word. A reply belongs to the incarnation that issued the request:
/// a successor neither consumes a predecessor's reply nor is refused by it.
/// `rest`: what was read past this process's own reply, kept for the next
/// conversation; dropping it with the finished one lost a predecessor's
/// frame uncounted, or cut one in two. `framing`: the reader of a channel
/// whose server delimits replies (`delimit`), kept across conversations.
pub struct Client {
    offers: Offers,
    pending: Option<Pending>,
    blocked: bool,
    stale: (u64, u64),
    rest: Inbox,
    framing: Option<Deframer>,
    latched: bool,
}
impl Default for Client {fn default()->Self{Self::new()}}
impl Client {
    pub const fn new() -> Self {
        Self::with_framing(None)
    }
    const fn with_framing(framing: Option<Deframer>) -> Self {
        Self {
            offers: [0; crate::settlement::SUCCESSOR_ATTEMPTS],
            pending: None,
            blocked: false,
            stale: (0, 0),
            rest: Inbox::new(),
            framing,
            latched: false,
        }
    }
    /// For a channel that outlives its holders, delimited in both
    /// directions: what a predecessor left of a reply it had begun to read
    /// is discarded at the first boundary, counted, and never parsed, and
    /// what it left of a request ends at this client's first boundary.
    pub const fn delimited() -> Self {
        Self::with_framing(Some(Deframer::new()))
    }
    /// Bytes of a predecessor's partly read reply discarded at this
    /// client's first boundary on a delimited channel.
    pub fn predecessor_tail(&self)->Option<u64>{self.framing.as_ref().and_then(Deframer::tail)}
    fn finish(&mut self) {
        if let Some(pending) = self.pending.take() {
            // Remember only the last bounded batch of fully sent offers.
            // Duplicates may outlive an unrelated reply. A blocked write
            // or ordinary operation never adds its sequence to this set.
            if pending.successor {
                self.offers.rotate_right(1);
                self.offers[0] = pending.seq;
            }
            self.rest = pending.inbox;
        }
    }
    /// Predecessor replies discarded so far, and the last one's sequence word.
    pub fn stale_replies(&self)->(u64,u64){self.stale}
    /// The channel's transport was replaced in place (`op::REBIND`): settle
    /// the pending conversation from the server's dispatch record. A
    /// reconciled reply or "never executed" ends it and unblocks the client
    /// for the new transport; a contradiction latches it refused for good.
    /// Buffered read-ahead belongs to the old physical pair and is discarded.
    pub fn settle_rebind(&mut self,report:&crate::control::RebindReply)->crate::control::Resolution{
        use crate::control::Resolution;
        if self.latched{return Resolution::Contradiction;}
        let resolution=crate::control::resolve(self.pending.as_ref().map(|p|p.seq),report);
        if resolution==Resolution::Contradiction{self.latched=true;self.blocked=true;}else{self.pending=None;self.offers.fill(0);self.blocked=false;self.rest=Inbox::new();}
        resolution
    }
    pub fn latched(&self)->bool{self.latched}
    /// The pending request's body (op byte first), for what its effect
    /// would leave behind if it executed (a RESERVE's custody token).
    pub fn pending_body(&self)->Option<&[u8]>{self.pending.as_ref().map(|p|&p.frame[proto::HEADER..p.frame.len()-proto::TRAILER])}
    /// Refuse for good: the client's record cannot be reconciled.
    pub fn latch(&mut self){self.latched=true;self.blocked=true;}
    /// Sequence, exact request offset, original deadline. Reconciliation
    /// never rewrites this deadline or the kernel reservation's deadline.
    pub fn pending(&self)->Option<(u64,usize,u64)>{self.pending.as_ref().map(|p|(p.seq,p.written,p.original_deadline))}
    pub fn request(&mut self,wire:&mut impl Transport,frame:impl Into<RequestFrame>,seq:u64,budget:u64)->Result<(i64,Vec<u8>),i64>{
        if budget==0{return Err(-22);}
        let deadline=wire.ticks().saturating_add(budget);
        self.request_before(wire,frame,seq,deadline)
    }
    pub fn request_before(&mut self,wire:&mut impl Transport,frame:impl Into<RequestFrame>,seq:u64,deadline:u64)->Result<(i64,Vec<u8>),i64>{
        self.start(frame,seq,deadline)?;
        self.drive(wire,deadline)
    }
    /// Validate and stamp a request without any I/O. A conversation in
    /// flight under its live owner refuses with -11; a timed-out or
    /// fenced one with -116, as before.
    pub fn start(&mut self,frame:impl Into<RequestFrame>,seq:u64,deadline:u64)->Result<(),i64>{
        if self.blocked{return Err(REFUSED);}
        if let Some(pending)=&self.pending{return Err(if pending.live{AGAIN}else{REFUSED});}
        let frame = frame.into();
        if seq==0 || !frame.has_valid_length(){return Err(-22);}
        // The runtime wraps the low sequence word. Retire an old
        // association on reuse instead of ordering sequence numbers.
        for offer in &mut self.offers {
            if *offer == seq {
                *offer = 0;
            }
        }
        let successor = self.framing.is_none() && frame.is_successor();
        let mut frame = frame.stamp(seq);
        // A delimited channel carries requests as it carries replies.
        if self.framing.is_some(){frame=crate::delimit::encode(&frame);}
        self.pending=Some(Pending{successor,frame,written:0,seq,inbox:core::mem::take(&mut self.rest),original_deadline:deadline,live:true});
        Ok(())
    }
    /// One bounded unit toward the original deadline: one write of at
    /// most 256 bytes or one read, each waiting at most `wait` ticks. The
    /// original deadline is never moved.
    pub fn step(&mut self,wire:&mut impl Transport,wait:u64)->Step{
        let Some(deadline)=self.pending.as_ref().map(|p|p.original_deadline) else {return Step::Done(Err(-22));};
        self.step_until(wire,wait,deadline)
    }
    /// [`Client::step`] for a conversation whose original deadline passed:
    /// resumes only the saved request/reply under the caller's own bound.
    pub fn step_reconcile(&mut self,wire:&mut impl Transport,wait:u64,deadline:u64)->Step{
        if self.pending.as_ref().is_none_or(|p|p.live){return Step::Done(Err(-22));}
        self.step_until(wire,wait,deadline)
    }
    fn step_until(&mut self,wire:&mut impl Transport,wait:u64,deadline:u64)->Step{
        if self.blocked{return Step::Done(Err(REFUSED));}
        let Some(pending)=self.pending.as_mut() else {return Step::Done(Err(-22));};
        match unit(pending,&self.offers,&mut self.stale,&mut self.framing,wire,wait,deadline) {
            Ok(Some(reply))=>{self.finish();Step::Done(Ok(reply))},
            Ok(None)=>Step::Moved,
            // A bounded wait shorter than the deadline found nothing.
            Err(TIMEOUT|AGAIN) if wire.ticks()<deadline=>Step::Idle,
            Err(TIMEOUT|AGAIN)=>{pending.live=false;Step::Done(Err(TIMEOUT))},
            Err(error)=>{self.blocked=true;Step::Done(Err(error))},
        }
    }
    /// Resume only the saved request/reply. This separate transport budget
    /// cannot renew a reservation or submit another filesystem operation.
    pub fn reconcile(&mut self,wire:&mut impl Transport,budget:u64)->Result<(i64,Vec<u8>),i64>{
        if self.blocked{return Err(REFUSED);}
        match &self.pending {None=>return Err(-22),Some(pending) if pending.live=>return Err(AGAIN),_=>{}}
        if budget==0{return Err(-22);}
        let deadline=wire.ticks().saturating_add(budget);self.drive(wire,deadline)
    }
    fn drive(&mut self,wire:&mut impl Transport,deadline:u64)->Result<(i64,Vec<u8>),i64>{
        let result=(||{
            let pending=self.pending.as_mut().ok_or(-22)?;
            loop {
                // The unit samples time just before applying the deadline.
                // Blocking callers allow the full remaining budget.
                if let Some(reply)=unit(pending,&self.offers,&mut self.stale,&mut self.framing,wire,u64::MAX,deadline)?{return Ok(reply);}
            }
        })();
        match &result {
            Ok(_)=>self.finish(),
            Err(TIMEOUT | AGAIN) => {
                if let Some(pending) = self.pending.as_mut() {
                    // Only at a frame boundary can a fresh sequence be
                    // submitted. Preserve partial reads in either case.
                    if pending.successor && pending.written == pending.frame.len() {
                        self.finish();
                    } else if pending.successor && pending.written == 0 {
                        self.rest = core::mem::take(&mut pending.inbox);
                        self.pending = None;
                    } else {
                        pending.live = false;
                    }
                }
            }
            Err(_)=>{self.blocked=true;},
        }
        result
    }
}
/// Run one operation on `client` and hand `report` one line for any
/// predecessor replies that operation dropped, before returning: every path
/// that can drop one (blocking, stepped, reconciling) reports its own drops,
/// never leaving them to a later exchange the process may not make. The
/// same for what a predecessor left of a partly read reply.
pub fn reporting_stale<T>(client:&mut Client,operation:impl FnOnce(&mut Client)->T,mut report:impl FnMut(&str))->T{
    let before=client.stale.0;let tail=client.predecessor_tail();
    let result=operation(client);
    if let (None,Some(bytes))=(tail,client.predecessor_tail()){report(&alloc::format!("FSD CLIENT discarded predecessor partial reply bytes={bytes}\n"));}
    let (total,last)=client.stale;
    if total!=before{report(&alloc::format!("FSD CLIENT discarded predecessor replies count={} total={total} last_seq={last:#x}\n",total-before));}
    result
}
/// One write chunk, or one inbox check and at most one read. `Ok(None)`:
/// bytes moved and the reply is not yet complete.
fn unit(pending:&mut Pending,offers:&Offers,stale:&mut (u64,u64),framing:&mut Option<Deframer>,wire:&mut impl Transport,wait:u64,deadline:u64)->Result<Option<(i64,Vec<u8>)>,i64>{
    let now=wire.ticks();if now>=deadline{return Err(TIMEOUT);}
    let wait=wait.min(deadline-now);
    if pending.written<pending.frame.len(){
        let end=(pending.written+256).min(pending.frame.len());
        let count=wire.write(&pending.frame[pending.written..end],wait)?;
        if count==0 || count>end-pending.written{return Err(IO);}pending.written+=count;
        return Ok(None);
    }
    loop {
        match pending.inbox.take_exact()? {
            // Whole and verified: a different PID half is an earlier
            // holder's late reply, dropped and counted. A mismatch
            // under this PID outside the offer history is a protocol fault.
            Taken::Frame{seq,..} if seq>>32!=pending.seq>>32=>{stale.0+=1;stale.1=seq;},
            Taken::Frame{seq,..} if seq != 0 && offers.contains(&seq) => continue,
            Taken::Frame{seq,body}=>{
                if seq!=pending.seq || body.len()<8{return Err(MALFORMED);}
                // A predecessor's whole reply already read behind this
                // one is dropped and counted now. Anything else stays
                // for the next conversation, under the same rules.
                while pending.inbox.head_seq().is_some_and(|next|next>>32!=pending.seq>>32){
                    match pending.inbox.take_exact(){Ok(Taken::Frame{seq,..})=>{stale.0+=1;stale.1=seq;},_=>break}
                }
                return Ok(Some((i64::from_le_bytes(body[..8].try_into().unwrap()),body[8..].to_vec())));
            },
            Taken::Nothing=>break,
        }
    }
    let mut bytes=[0u8;256];let count=wire.read(&mut bytes,wait)?;
    if count==0 || count>bytes.len(){return Err(IO);}
    match framing {Some(framing)=>framing.push(&bytes[..count],&mut pending.inbox)?,None=>pending.inbox.push(&bytes[..count])}
    Ok(None)
}

#[cfg(test)]
#[path="exact_exchange_tests.rs"]
mod tests;
