//! Fixed service-side lease custody. The kernel boundary is implemented by
//! the actual issuer holder; request bytes never manufacture authority.
use crate::{Server,CONTROL};
use crate::lease_request::{Policy,ReserveRequest};
use crate::lease_status::{LeaseStatus,Reservation};
use crate::proto::{Frame,status};
use absd_fs::Device;
use alloc::vec::Vec;

pub trait Kernel {
    fn prepare(&mut self,constructor:u64,token:u64,source:Option<Reservation>,serial:u64,digest:&[u8;32])->Result<(Reservation,bool),i64>;
    fn status(&mut self,row:u64)->Result<Option<LeaseStatus>,i64>;
    /// Return fresh narrowed [read,write] ends, retaining no other references.
    /// A refusal must close every handle created by that call.
    fn pipe(&mut self,reference:Reservation)->Result<[u64;2],i64>;
    /// Success atomically moves ends 1 and 2 into the actual Created child.
    fn finish(&mut self,reference:Reservation,constructor:u64,token:u64,ends:[u64;4])->Result<(),i64>;
    fn cancel(&mut self,reference:Reservation)->Result<(),i64>;
    fn fence(&mut self,reference:Reservation)->Result<(),i64>;
    fn retire(&mut self,reference:Reservation,effects_settled:bool)->Result<(),i64>;
    fn close(&mut self,handle:u64)->Result<(),i64>;
}
/// A reserve whose namespace effects wait for commit cycle `ticket` before
/// its kernel calls (pipes, `finish`) run; its requester is parked.
/// `replays`: channels whose replay of this same reservation arrived while
/// it was pending; each is parked and answered with the recorded state only
/// once the reserve has completed (at most one per channel).
struct Pending {ticket:u64,channel:usize,seq:u64,constructor:u64,token:u64,cwd:Option<Vec<u8>>,replays:Vec<(usize,u64)>}
/// `ticket`: the cycle this row's filesystem effects wait for before the
/// next kernel call (`retire` after a fence); this row is its custodian, and
/// it survives the row's death and every pass until that cycle completes.
/// `waiting`: management stopped short of retirement only for `ticket`;
/// the first visit after that cycle completes takes this row out of turn.
struct Entry {grant:Option<crate::session::Grant>,reference:Reservation,installed:bool,ends:[u64;4],finished:bool,dead:bool,ticket:Option<u64>,pending:Option<Pending>,waiting:bool,token:u64,root:bool}

/// What a reserve request did. Returned once per reserve by value; the
/// observation's size is the protocol's, so it is not boxed.
#[allow(clippy::large_enum_variant)]
pub enum Reserve {
    /// Answered now.
    Done(Result<LeaseStatus,i64>),
    /// The requester is parked (`Server::hold_external`); `Registry::advance`
    /// answers once the lease's namespace effects are durable.
    Held,
}

/// The reply frame (unstamped) for a reserve result.
pub fn reserve_reply(result:Result<LeaseStatus,i64>)->crate::proto::UnstampedFrame{
    match result{Ok(observation)=>Frame::reply(0).bytes(&observation.to_bytes()).finish_unstamped(),Err(code)=>Frame::reply(code).finish_unstamped()}
}
mod settle;
pub struct Registry<K:Kernel>{
    // Retired before process settlement, at most one per physical row.
    retired:Vec<crate::session::Grant>,
    unknown:bool,
    last_start:u64,
    kernel:K,rows:[Option<Entry>;48],next:usize,closing:bool,violation:Option<Reservation>}
impl<K:Kernel> Registry<K> {
    pub fn new(kernel:K)->Self{Self{retired:Vec::new(),unknown:false,last_start:0,kernel,rows:core::array::from_fn(|_|None),next:0,closing:false,violation:None}}
    /// The row the kernel reported as fenced before commit (a kernel contract
    /// violation), for the caller to record. Never a normal state. Each
    /// `management` or `reserve` call observes at most one row, so the caller
    /// takes this after every such call and no record is overwritten.
    pub fn take_violation(&mut self)->Option<Reservation>{self.violation.take()}
    pub fn capacity(&self)->usize{self.rows.len()}
    /// Metadata census only: each row retains custody until checked retirement.
    pub fn pending(&self)->usize{self.rows.iter().filter(|entry|entry.is_some()).count()}
    pub fn begin_shutdown<D:Device>(&mut self,server:&mut Server<D>){self.closing=true;for row in 0..self.rows.len(){self.withdraw(server,row);}}
    /// Borrowed handles: only this registry closes them, never the I/O view.
    pub fn endpoints(&self,row:usize)->Option<[u64;2]>{{let entry=self.rows.get(row)?.as_ref()?;
        (entry.finished && !entry.dead && entry.ends[0]!=0 && entry.ends[3]!=0).then_some([entry.ends[0],entry.ends[3]])}}
    /// Root-sourced rows still in custody (`op::LEASE_CUSTODY`, the REBIND
    /// report): stage 0 installing, 1 finished and live, 2 ending. Read-only.
    pub fn custody_rows(&self)->alloc::vec::Vec<crate::control::CustodyRow>{
        self.rows.iter().enumerate().filter_map(|(row,entry)|{let entry=entry.as_ref()?;entry.root.then_some(
            crate::control::CustodyRow{token:entry.token,row:row as u64,stage:if entry.dead{2}else if entry.finished{1}else{0}})}).collect()
    }
    pub fn mark_dead<D:Device>(&mut self,server:&mut Server<D>,row:usize){self.withdraw(server,row);}
    /// The only death transition. The server stops serving the row in the
    /// same step that its endpoints end, so a dead row is never active. It
    /// never fences: only `Server::fence_lease`, under management, does.
    fn withdraw<D:Device>(&mut self,server:&mut Server<D>,row:usize){
        let Some(Some(entry))=self.rows.get_mut(row) else{return;};
        entry.dead=true;server.withdraw_lease(entry.reference);
    }
    fn observe(&mut self,reference:Reservation)->Result<LeaseStatus,i64>{
        let observation=match self.kernel.status(reference.words()[0]){
            Err(crate::lease_status::PRE_COMMIT_FENCED)=>{self.violation=Some(reference);return Err(crate::lease_status::PRE_COMMIT_FENCED);}
            other=>other?.ok_or(status::BAD_HANDLE)?,
        };
        if observation.reference()!=reference{return Err(status::BAD_HANDLE);}Ok(observation)
    }
    /// A reserve run to completion before returning: the effects' commit
    /// runs whole here. For callers without the serving loop's cycles; the
    /// loop uses [`Registry::reserve_deferred`].
    pub fn reserve<D:Device>(&mut self,server:&mut Server<D>,channel:usize,body:&[u8])->Result<LeaseStatus,i64>{
        match self.reserve_deferred(server,channel,0,body,0){
            Reserve::Done(result)=>result,
            Reserve::Held=>{
                server.fs.sync().map_err(crate::server::errno)?;
                self.advance(server);
                let released=server.take_released();
                let frame=&released.iter().find(|r|r.channel==channel).ok_or(status::IO)?.frame;
                let mut reader=crate::proto::Reader(&frame[crate::proto::HEADER..frame.len()-crate::proto::TRAILER]);
                match reader.i64().ok_or(status::IO)?{0=>LeaseStatus::from_bytes(reader.rest()),code=>Err(code)}
            }
        }
    }
    /// A replay returns the recorded state before touching a possibly gone
    /// target or repeating namespace work. Fresh preparations alone allocate.
    /// The scratch preparation is deferred: when it leaves anything to
    /// commit, the requester is parked and the kernel calls that publish the
    /// lease wait for that commit (`advance`).
    pub fn reserve_deferred<D:Device>(&mut self,server:&mut Server<D>,channel:usize,seq:u64,body:&[u8],now:u64)->Reserve{
        let request=match self.begin(server,channel,body){
            Ok(Ok(request))=>request,
            Ok(Err(recorded))=>{
                // A replay of a reservation whose reserve is still pending
                // (its preparation not yet durable, its pipes and `finish`
                // not yet run) waits for that same completion; it never gets
                // the recorded state early (Kimi r2).
                let row=recorded.reference().words()[0] as usize;
                if let Some(Some(Entry{pending:Some(pending),reference,..}))=self.rows.get_mut(row)
                    && *reference==recorded.reference(){
                    pending.replays.retain(|(other,_)|*other!=channel);pending.replays.push((channel,seq));
                    server.hold_external(channel,seq,now,body.first().copied().unwrap_or(0));
                    return Reserve::Held;
                }
                return Reserve::Done(Ok(recorded));
            }
            Err(error)=>return Reserve::Done(Err(error)),
        };
        let (reference,row)=request.0;
        let (prepared,ticket)=server.prepare_lease_deferred(reference);
        let pending=Pending{ticket:ticket.unwrap_or(0),channel,seq,constructor:request.1,token:request.2,cwd:request.3,replays:Vec::new()};
        if let Err(error)=prepared{self.withdraw(server,row);let _=self.kernel.cancel(reference);return Reserve::Done(Err(error));}
        if ticket.is_some(){
            server.hold_external(channel,seq,now,body.first().copied().unwrap_or(0));
            self.rows[row].as_mut().unwrap().pending=Some(pending);
            return Reserve::Held;
        }
        Reserve::Done(self.complete(server,row,pending))
    }
    /// Answers parked reserves whose effects' cycle has completed: their
    /// kernel calls run now. Returns how many.
    pub fn advance<D:Device>(&mut self,server:&mut Server<D>)->usize{
        let completed=server.fs.cycles_completed();let mut answered=0;
        for row in 0..self.rows.len(){
            let ready=self.rows[row].as_ref().is_some_and(|e|e.pending.as_ref().is_some_and(|p|p.ticket<=completed));
            if !ready{continue;}
            let mut pending=self.rows[row].as_mut().unwrap().pending.take().unwrap();
            let (channel,seq)=(pending.channel,pending.seq);let replays=core::mem::take(&mut pending.replays);
            let reference=self.rows[row].as_ref().unwrap().reference;
            let result=self.complete(server,row,pending);
            // Each answer goes to the request it answers (its sequence word):
            // a holder that reconnected and replayed gets the replay's answer.
            server.release_external(channel,seq,reserve_reply(result));answered+=1;
            // Replays share the original's outcome: a failed completion is
            // their failure too (never a success); after a successful one,
            // the recorded state as it stands then (Kimi r3).
            for (replay,seq) in replays{
                let answer=match &result{Ok(_)=>self.observe(reference),Err(code)=>Err(*code)};
                server.release_external(replay,seq,reserve_reply(answer));answered+=1;
            }
        }
        answered
    }
    /// Decodes, prepares with the kernel and installs the namespace view:
    /// `Ok(Err(observation))` for a replay, else the row and request facts.
    #[allow(clippy::type_complexity)]
    fn begin<D:Device>(&mut self,server:&mut Server<D>,channel:usize,body:&[u8])->Result<Result<((Reservation,usize),u64,u64,Option<Vec<u8>>),LeaseStatus>,i64>{
        if self.closing{return Err(status::DENIED);}
        let (request,digest,start)=ReserveRequest::decode_scoped(body)?;
        let source=match &request.policy {
            Policy::Root(_) if channel==CONTROL=>None,
            Policy::Root(_)=>return Err(status::DENIED),
            _=>{let (reference,constructor)=server.lease_source(channel).ok_or(status::DENIED)?;
                if constructor!=request.constructor{return Err(status::DENIED);}Some(reference)},
        };
        // Only CONTROL may consume the provisional generation.
        if start.is_some_and(|r|!server.admit_start(r)){return Err(status::DENIED);}
        let parent=match source {
            None=>None,
            Some(reference)=>Some(self.rows[reference.words()[0] as usize].as_ref()
                .filter(|e|e.reference==reference && !e.dead).and_then(|e|e.grant).ok_or(status::DENIED)?),
        };
        let scoped=start.is_some() || parent.is_some_and(|p|p.request.is_some());
        if scoped && server.seal().is_some(){return Err(status::DENIED);}
        let (reference,fresh)=self.kernel.prepare(request.constructor,request.token,source,request.serial,&digest)?;
        let row=reference.words()[0] as usize;
        if fresh && let Some(at)=self.retired.iter().position(|g|g.member.reference.words()[0]==row as u64){
            self.retired.swap_remove(at);
            self.unknown=true;
        }
        let observation=match self.observe(reference){
            // Defence only: a fresh row already reported fenced is cancelled
            // now rather than left to its deadline. It never gains custody.
            Err(crate::lease_status::PRE_COMMIT_FENCED) if fresh=>{
                self.unknown|=scoped;
                let _=self.kernel.cancel(reference);return Err(crate::lease_status::PRE_COMMIT_FENCED);
            },
            Err(error)=>{self.unknown|=scoped;return Err(error);}
            Ok(value)=>value,
        };
        if !fresh && scoped && self.rows[row].as_ref().is_none_or(|e|
            e.reference!=reference || e.grant.and_then(|g|g.request)!=start.or(parent.and_then(|p|p.request))){
            return Err(status::DENIED);
        }
        if !fresh{return Ok(Err(observation));}
        if self.rows[row].is_some(){return Err(status::BUSY);}
        // Custody exists before even mount validation. Management can cancel
        // and settle a fresh row whose namespace installation never happened.
        self.rows[row]=Some(Entry{grant:None,reference,installed:false,ends:[0;4],finished:false,dead:false,ticket:None,pending:None,waiting:false,token:request.token,root:source.is_none()});
        let installed=(||{
            let grant=match parent {
                Some(parent)=>parent.derive(observation)?,
                None=>crate::session::Grant::root(start,observation)?,
            };
            if let Some(request)=start{
                if request.id<=self.last_start{return Err(status::DENIED);}
                self.last_start=request.id;
            }
            self.rows[row].as_mut().unwrap().grant=Some(grant);
            let mounts=server.lease_mounts(channel,source,&request.policy)?;
            server.install_lease(observation,mounts)?;
            self.rows[row].as_mut().unwrap().installed=true;
            Ok(())
        })();
        if let Err(error)=installed{
            self.unknown|=scoped && self.rows[row].as_ref().unwrap().grant.is_none();
            self.withdraw(server,row);let _=self.kernel.cancel(reference);return Err(error);}
        Ok(Ok(((reference,row),request.constructor,request.token,request.cwd)))
    }
    /// The rest of a reserve once its scratch preparation is durable: the
    /// working directory check and the kernel calls that publish the lease.
    fn complete<D:Device>(&mut self,server:&mut Server<D>,row:usize,pending:Pending)->Result<LeaseStatus,i64>{
        let reference=self.rows[row].as_ref().unwrap().reference;
        let request=pending;
        let result=(||{
            if self.rows[row].as_ref().unwrap().dead{return Err(status::DENIED);}
            if let Some(cwd)=&request.cwd{server.lease_cwd(reference,cwd)?;}
            let request_ends=self.kernel.pipe(reference)?;
            self.rows[row].as_mut().unwrap().ends=[request_ends[0],request_ends[1],0,0];
            let reply_ends=self.kernel.pipe(reference)?;
            let ends=[request_ends[0],request_ends[1],reply_ends[0],reply_ends[1]];
            self.rows[row].as_mut().unwrap().ends=ends;
            self.kernel.finish(reference,request.constructor,request.token,ends)?;
            let entry=self.rows[row].as_mut().unwrap();
            entry.ends=[ends[0],0,0,ends[3]];entry.finished=true;
            self.observe(reference)
        })();
        if result.is_err(){self.withdraw(server,row);let _=self.kernel.cancel(reference);}
        result
    }
    /// The row keeps the latest ticket its effects took (custody across
    /// passes and through death; a later settled visit takes none).
    fn keep_ticket(&mut self,row:usize,ticket:Option<u64>){
        if let Some(Some(entry))=self.rows.get_mut(row){entry.ticket=entry.ticket.max(ticket);}
    }
        fn close_ends<D:Device>(&mut self,server:&mut Server<D>,row:usize,refuse:&mut dyn FnMut(&mut Server<D>,usize,u64))->Result<(),i64>{
        self.withdraw(server,row);
        let mut close_error=None;
        // Withdrawn and not yet closed: the loop reads what is queued on the
        // request end and the server refuses it (the owner's `refused`
        // record), instead of a writer meeting only a closed pipe.
        let request=self.rows[row].as_ref().unwrap().ends[0];
        if request!=0{refuse(server,row,request);}
        for index in 0..4 {
            let handle=self.rows[row].as_ref().unwrap().ends[index];
            if handle==0{continue;}
            match self.kernel.close(handle){
                Ok(())=>self.rows[row].as_mut().unwrap().ends[index]=0,
                Err(error)=>{close_error=Some(error);},
            }
        }
        match close_error{Some(error)=>Err(error),None=>Ok(())}
    }
    fn management_observe<D:Device>(&mut self,server:&mut Server<D>,row:usize,refuse:&mut dyn FnMut(&mut Server<D>,usize,u64))->Result<LeaseStatus,i64>{
        let entry=self.rows[row].as_ref().unwrap();let reference=entry.reference;let installed=entry.installed;
        match self.observe(reference){Ok(observation)=>Ok(observation),
            // Defence only: handled as ended, never fatal. A successful cancel
            // makes the kernel row coherent (Cancelled) and a later visit
            // settles it. A refused cancel leaves the row withdrawn in custody;
            // each later visit records the violation again and retries.
            Err(crate::lease_status::PRE_COMMIT_FENCED)=>{
                self.withdraw(server,row);let _=self.kernel.cancel(reference);Err(status::AGAIN)
            },
            Err(error)=>{
            // Local refusal needs no fresh authority. Preserve every failed
            // close and never assert kernel retirement from missing status.
            let _=self.close_ends(server,row,refuse);
            if installed{let (_,ticket)=server.fence_lease_deferred(reference);self.keep_ticket(row,ticket);}Err(error)
        }}
    }
    /// One row per data-channel visit: bounded progress independent of reply
    /// capacity. No process-reap dependency and no synchronous client exchange.
    pub fn management<D:Device>(&mut self,server:&mut Server<D>)->Result<(),i64>{self.management_with(server,&mut |_,_,_|{})}
    /// `management`, with `refuse(server,row,request)` called once a row is
    /// withdrawn and before its request end closes.
    pub fn management_with<D:Device>(&mut self,server:&mut Server<D>,refuse:&mut dyn FnMut(&mut Server<D>,usize,u64))->Result<(),i64>{
        let completed=server.fs.cycles_completed();
        let due=self.rows.iter().position(|e|e.as_ref().is_some_and(|e|e.waiting&&e.ticket.is_some_and(|t|t<=completed)));
        let row=match due{Some(row)=>row,None=>{let row=self.next;self.next=(self.next+1)%48;row}};
        self.check_process(server,row);
        if let Some(Some(entry))=self.rows.get_mut(row){entry.waiting=false;}
        let Some(entry)=self.rows[row].as_ref() else{return Ok(());};
        // A reserve still waiting for its effects' commit belongs to `advance`.
        if entry.pending.is_some(){return Ok(());}
        let reference=entry.reference;let dead=entry.dead;let installed=entry.installed;
        let remote=entry.grant.filter(|grant|grant.request.is_some());
        let sealing=remote.is_some() && server.seal().is_some();
        let observation=self.management_observe(server,row,refuse)?;let words=observation.words();
        let ended=dead || matches!(words[22],0|3|4);
        if observation.phase()==2 && words[19]==0 {
            if !ended {if installed{server.activate_lease(observation)?;}return Ok(());}
            self.kernel.fence(reference)?;
        } else if observation.phase()<2 {
            if !dead{return Ok(());}self.kernel.cancel(reference)?;
        }
        let observation=self.management_observe(server,row,refuse)?;
        if observation.phase()<3 && observation.words()[19]==0{return Ok(());}
        // Close server transport immediately, even if related scratch work
        // prevents filesystem settlement. Child references remain kernel charged.
        self.close_ends(server,row,refuse)?;
        let (settled,ticket)=if installed{server.fence_lease_deferred(reference)}else{(Ok(true),None)};
        self.keep_ticket(row,ticket);
        if !settled?{return Ok(());}
        // Retirement tells the kernel the effects are settled: only once the
        // cycle that makes them durable has completed. Until then the row is
        // revisited pass after pass, keeping its ticket.
        if self.rows[row].as_ref().unwrap().ticket.is_some_and(|ticket|server.fs.cycles_completed()<ticket){
            self.rows[row].as_mut().unwrap().waiting=true;return Ok(());
        }
        // Once sealed, preserve the exact status row until the process
        // settles and deferred answers leave FSD custody.
        if sealing && (!observation.process_settled() || server.reply_pending(row+1) || server.reply_pending(CONTROL)){return Ok(());}
        if observation.phase()!=4{self.kernel.retire(reference,true)?;}
        let retired=self.management_observe(server,row,refuse)?;
        if retired.phase()!=4{return Ok(());}
        if installed{server.forget_lease(retired)?;}
        if let Some(grant)=remote{self.record(server,grant,retired)?;}
        self.rows[row]=None;Ok(())
    }
}
