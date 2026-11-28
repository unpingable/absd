//! Typed lease operations. The kernel resolves the actual process-local
//! capability; a startup argument alone confers no authority.
pub use absd_fsd::lease_status::{LeaseStatus,Reservation,Target};
const SYS_HELLO: u64 = 55;
const HELLO_V1: i64 = 0x465344490001;
const SYS_CLOSE: u64 = 9;

#[derive(Debug)]
pub struct Issuer {
    handle: u64,
}
/// Cancellation preserves whether publication already won.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum CancelOutcome { Cancelled, Committed }
impl Issuer {
    pub fn cancel(&self, reference:Reservation)->Result<CancelOutcome,i64> {
        let [row,issue]=reference.words();
        match unsafe{crate::syscall3(65,self.handle,row,issue)} {
            0x465344580001=>Ok(CancelOutcome::Cancelled),
            0x465344580101=>Ok(CancelOutcome::Committed),
            error if error<0=>Err(error),_=>Err(-38),
        }
    }
    pub fn fence(&self, reference:Reservation)->Result<(),i64> {
        let [row,issue]=reference.words();
        match unsafe{crate::syscall3(66,self.handle,row,issue)} {
            0x465344450001=>Ok(()),error if error<0=>Err(error),_=>Err(-38),
        }
    }
    /// Effect settlement is explicit; process exit and endpoint closure alone
    /// do not establish it. The kernel independently checks physical closure.
    pub fn retire(&self, reference:Reservation, effects_settled:bool)->Result<(),i64> {
        let [row,issue]=reference.words();let request=[row,issue,u64::from(effects_settled)];
        match unsafe{crate::syscall3(67,self.handle,request.as_ptr() as u64,0)} {
            0x465344520101=>Ok(()),error if error<0=>Err(error),_=>Err(-38),
        }
    }

    /// Observe one issuer-owned row. The record reports independent physical
    /// and process facts; it never grants endpoints or asserts FSD effects.
    pub fn status(&self,row:u64)->Result<Option<LeaseStatus>,i64> {
        if row>=48 {return Err(-22);}
        let mut words=[0u64;32];
        match unsafe{crate::syscall3(64,self.handle,row,words.as_mut_ptr() as u64)} {
            0=>Ok(None),
            0x465344530001=>{
                // A fenced pre-commit row breaks the kernel contract: report it
                // distinctly, but only for the row asked for (diag-231 H1a).
                let status=LeaseStatus::from_words(words).map_err(|error|match LeaseStatus::pre_commit_fenced(words){
                    Some(reference) if reference.words()[0]==row=>absd_fsd::lease_status::PRE_COMMIT_FENCED,_=>error})?;
                if status.reference().words()[0]!=row{return Err(-22);}Ok(Some(status))
            },
            error if error<0=>Err(error),_=>Err(-38),
        }
    }
    /// Finish with [request server-read, request child-write, reply child-read,
    /// reply server-write]. Success moves child ends out of this handle table;
    /// refusal preserves them. Exact accepted retries need no live child handles.
    pub fn finish(&self, reference:Reservation, constructor:u64, token:u64, ends:[u64;4])->Result<(),i64> {
        if constructor==0 || token==0 || ends.contains(&0) {return Err(-22);}
        let [row,issue]=reference.words();
        let request=[row,issue,constructor,token,ends[0],ends[1],ends[2],ends[3]];
        match unsafe{crate::syscall3(62,self.handle,request.as_ptr() as u64,0)} {
            0x465344460001=>Ok(()),error if error<0=>Err(error),_=>Err(-38),
        }
    }
    /// Charge a loaded target before any FSD work. `None` selects its actual
    /// root account origin; a parent reference must be a committed source lease.
    /// On retry return the recorded state, including cancellation/retirement.
    pub fn prepare(&self, constructor:u64, token:u64, parent:Option<Reservation>, serial:u64, digest:&[u8;32]) -> Result<Prepared,i64> {
        if constructor==0 || token==0 {return Err(-22);}
        let [kind,row,issue]=match parent{None=>[0,0,0],Some(parent)=>{let [row,issue]=parent.words();[1,row,issue]}};
        let mut output=[0u64;4];
        let request=[constructor,token,kind,row,issue,serial,digest.as_ptr() as u64,output.as_mut_ptr() as u64];
        match unsafe{crate::syscall3(60,self.handle,request.as_ptr() as u64,0)} {
            0x465344500001=>Prepared::from_words(output),
            error if error<0=>Err(error),
            _=>Err(-38),
        }
    }
    /// Allocate only for the charged live preparation and actual loaded target.
    /// The kernel derives account/class and never falls back to anonymous IPC.
    pub fn pipe(&self, reference: Reservation) -> Result<u64, i64> {
        let [slot, issue] = reference.words();
        match unsafe { crate::syscall3(61, self.handle, slot, issue) } {
            handle if handle > 0 => Ok(handle as u64),
            error if error < 0 => Err(error),
            _ => Err(-5),
        }
    }
    /// Read metadata for the exact fully loaded stage; this grants no authority.
    pub fn target(&self, constructor: u64, token: u64) -> Result<Target, i64> {
        if constructor == 0 || token == 0 { return Err(-22); }
        let mut words = [0u64; 6];
        let request = [constructor, token, words.as_mut_ptr() as u64];
        match unsafe { crate::syscall3(57, self.handle, request.as_ptr() as u64, 0) } {
            0x465344540001 => {},
            error if error < 0 => return Err(error),
            _ => return Err(-38),
        }
        if words[0] != constructor || words[2] != token || words[1] == 0
            || words[3] >= 6 || words[4] == 0 || words[5] == 0
        { return Err(-22); }
        Target::from_words(words)
    }
    pub fn open(handle: u64) -> Result<Self, i64> {
        if handle == 0 {
            return Err(-22);
        }
        match unsafe { crate::syscall3(SYS_HELLO, handle, 0, 0) } {
            HELLO_V1 => Ok(Self { handle }),
            error if error < 0 => Err(error),
            _ => Err(-38),
        }
    }
}
impl Drop for Issuer {
    fn drop(&mut self) {
        unsafe { crate::syscall3(SYS_CLOSE, self.handle, 0, 0) };
    }
}

pub fn startup_issuer<I>(args: I) -> Result<Option<u64>, i64>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut issuer = None;
    for arg in args {
        if let Some(value) = arg.as_ref().strip_prefix("--escrow-issuer=") {
            let handle = value.parse::<u64>().map_err(|_| -22)?;
            if handle == 0 || issuer.is_some() {
                return Err(-22);
            }
            issuer = Some(handle);
        }
    }
    Ok(issuer)
}

/// Recorded preparation metadata, not proof of endpoint or effect completion.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Prepared {reference:Reservation, deadline:u64, phase:u8, fresh:bool}
impl Prepared {
    /// Decode response syntax only; no liveness or authority is inferred.
    pub fn from_bytes(bytes:&[u8])->Result<Self,i64> {
        if bytes.len()!=32 {return Err(-22);}
        let mut words=[0;4];
        for (word,chunk) in words.iter_mut().zip(bytes.chunks_exact(8)){*word=u64::from_le_bytes(chunk.try_into().unwrap());}
        Self::from_words(words)
    }
    fn from_words(words:[u64;4])->Result<Self,i64> {
        let phase=words[3]&!(1u64<<63);
        if words[2]==0 || phase>4 {return Err(-22);}
        Ok(Self{reference:Reservation::from_words([words[0],words[1]])?,deadline:words[2],phase:phase as u8,fresh:words[3]>>63!=0})
    }
    pub fn reference(self)->Reservation{self.reference}
    pub fn deadline(self)->u64{self.deadline}
    pub fn phase(self)->u8{self.phase}
    pub fn fresh(self)->bool{self.fresh}
}

/// Publish only this constructor's real retained target. `None` is a recorded
/// successful commit whose original local handle has since been closed. It is
/// never a refusal or permission to retry through the legacy spawn path.
pub fn commit_constructor(token:u64, reference:Reservation)->Result<Option<u64>,i64> {
    if token==0 {return Err(-22);}
    let [row,issue]=reference.words();
    match unsafe{crate::syscall3(63,token,row,issue)} {
        0=>Ok(None),handle if handle>0=>Ok(Some(handle as u64)),error=>Err(error),
    }
}
