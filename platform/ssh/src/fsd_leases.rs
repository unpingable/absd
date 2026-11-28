//! Actual runtime issuer boundary for the existing FSD service registry.
use absd_fsd::lease_service::Kernel;
use absd_fsd::lease_status::{LeaseStatus,Reservation};
use absd_runtime::fsd_escrow::Issuer;

pub struct LeaseKernel(pub Issuer);
impl Kernel for LeaseKernel {
    fn prepare(&mut self,constructor:u64,token:u64,source:Option<Reservation>,serial:u64,digest:&[u8;32])->Result<(Reservation,bool),i64>{
        let prepared=self.0.prepare(constructor,token,source,serial,digest)?;Ok((prepared.reference(),prepared.fresh()))
    }
    fn status(&mut self,row:u64)->Result<Option<LeaseStatus>,i64>{self.0.status(row)}
    fn pipe(&mut self,reference:Reservation)->Result<[u64;2],i64>{
        let both=self.0.pipe(reference)?;
        let reader=match absd_runtime::duplicate(both,absd_runtime::RIGHT_READ){Ok(handle)=>handle,Err(error)=>{let _=absd_runtime::close(both);return Err(error);}};
        let writer=match absd_runtime::duplicate(both,absd_runtime::RIGHT_WRITE){Ok(handle)=>handle,Err(error)=>{let _=absd_runtime::close(reader);let _=absd_runtime::close(both);return Err(error);}};
        // These are exact live local handles, with no foreign mutation. A
        // failed close is a service invariant failure, never a usable pipe.
        absd_runtime::close(both).unwrap_or_else(|code|super::fatal(&format!("lease pipe close: {code}")));
        Ok([reader,writer])
    }
    fn finish(&mut self,reference:Reservation,constructor:u64,token:u64,ends:[u64;4])->Result<(),i64>{self.0.finish(reference,constructor,token,ends)}
    fn cancel(&mut self,reference:Reservation)->Result<(),i64>{self.0.cancel(reference).map(|_|())}
    fn fence(&mut self,reference:Reservation)->Result<(),i64>{self.0.fence(reference)}
    fn retire(&mut self,reference:Reservation,settled:bool)->Result<(),i64>{self.0.retire(reference,settled)}
    fn close(&mut self,handle:u64)->Result<(),i64>{absd_runtime::close(handle)}
}
