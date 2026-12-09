//! Versioned reservation request syntax; role, source, target and mount
//! authority are checked by the existing FSD/kernel paths, not this codec.
use alloc::vec::Vec;
use sha2::{Digest,Sha256};
use crate::proto::{Frame,Mount,Reader,MAX_MOUNTS,MAX_PATH,MAX_BODY,derive,normalize,op,status};
const VERSION:u8=1;

#[derive(Clone,Debug,Eq,PartialEq)]
pub enum Policy {Same,ReadOnly,Mounts(Vec<Mount>),Root(Vec<Mount>)}
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct ReserveRequest {
    pub constructor:u64,
    pub token:u64,
    pub serial:u64,
    pub policy:Policy,
    /// None preserves an inherited logical cwd; Some requests validation in
    /// the selected child's view, after PREPARE and before publication.
    pub cwd:Option<Vec<u8>>,
}
impl ReserveRequest {
    fn validate_syntax(&self)->Result<(),i64> {
        if self.constructor==0 || self.token==0 || self.serial==0{return Err(status::INVALID);}
        if let Some(cwd)=&self.cwd
            && normalize(cwd).as_deref()!=Some(cwd.as_slice()) {return Err(status::INVALID);}
        if let Policy::Mounts(mounts)|Policy::Root(mounts)=&self.policy {
            if mounts.len()>MAX_MOUNTS{return Err(status::INVALID);}
            for (i,mount) in mounts.iter().enumerate(){
                if mount.path==b"/" || normalize(&mount.path).as_deref()!=Some(mount.path.as_slice())
                    || mounts[..i].iter().any(|earlier|earlier.path==mount.path) {return Err(status::INVALID);}
            }
        }
        Ok(())
    }
    pub fn frame(&self)->Result<Vec<u8>,i64> {
        self.build_frame().map(Frame::finish)
    }

    /// Builds a reserve request so the transport can assign its sequence.
    pub fn build_frame(&self)->Result<Frame,i64> {
        self.validate_syntax()?;
        let (operation,how)=match &self.policy {
            Policy::Same=>(op::LEASE_CHILD,derive::SAME),
            Policy::ReadOnly=>(op::LEASE_CHILD,derive::READ_ONLY),
            Policy::Mounts(_)=>(op::LEASE_CHILD,derive::LIST),
            Policy::Root(_)=>(op::LEASE_ROOT,derive::LIST),
        };
        let mut frame=Frame::request(operation).u8(VERSION).u64(self.constructor).u64(self.token).u64(self.serial).u8(how);
        if let Policy::Mounts(mounts)|Policy::Root(mounts)=&self.policy{frame=frame.mounts(mounts);}
        frame=match &self.cwd {None=>frame.u8(0),Some(cwd)=>frame.u8(1).u16(cwd.len() as u16).bytes(cwd)};
        Ok(frame)
    }
    /// Decode a complete body, excluding framing. The exact body digest is
    /// the first-request identity passed to kernel PREPARE, not a grant.
    pub fn decode(body:&[u8])->Result<(Self,[u8;32]),i64> {
        if body.len()>MAX_BODY{return Err(status::INVALID);}
        let mut reader=Reader(body);
        let operation=reader.u8().ok_or(status::INVALID)?;
        if !matches!(operation,op::LEASE_CHILD|op::LEASE_ROOT){return Err(status::UNSUPPORTED);}
        if reader.u8().ok_or(status::INVALID)?!=VERSION{return Err(status::UNSUPPORTED);}
        let constructor=reader.u64().ok_or(status::INVALID)?;
        let token=reader.u64().ok_or(status::INVALID)?;
        let serial=reader.u64().ok_or(status::INVALID)?;
        let how=reader.u8().ok_or(status::INVALID)?;
        let policy=match (operation,how) {
            (op::LEASE_CHILD,derive::SAME)=>Policy::Same,
            (op::LEASE_CHILD,derive::READ_ONLY)=>Policy::ReadOnly,
            (op::LEASE_CHILD,derive::LIST)=>Policy::Mounts(reader.mounts().ok_or(status::INVALID)?),
            (op::LEASE_ROOT,derive::LIST)=>Policy::Root(reader.mounts().ok_or(status::INVALID)?),
            _=>return Err(status::INVALID),
        };
        let cwd=match reader.u8().ok_or(status::INVALID)? {
            0=>None,
            1=>{let length=usize::from(reader.u16().ok_or(status::INVALID)?);
                if length>MAX_PATH{return Err(status::INVALID);}
                Some(reader.take(length).ok_or(status::INVALID)?.to_vec())},
            _=>return Err(status::INVALID),
        };
        if !reader.0.is_empty(){return Err(status::INVALID);}
        let request=Self{constructor,token,serial,policy,cwd};request.validate_syntax()?;
        Ok((request,Sha256::digest(body).into()))
    }
}
