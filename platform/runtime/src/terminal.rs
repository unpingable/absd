//! Private, read-only terminal size observation. No termios or input authority.
//! The session service retains the only writer; children receive read rights.
use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::{RIGHT_READ, close, duplicate, syscall3};
#[path = "terminal_wire.rs"]
mod wire;
pub use wire::{LOCAL, SSH, Size};
static OWN: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);
#[derive(Clone,Copy)]
struct DeferredState{next:u64,issue:u64,armed:bool,captured:bool,size:Size,parent:u64}
struct Deferred(Cell<DeferredState>);
unsafe impl Sync for Deferred{}
static DEFERRED:Deferred=Deferred(Cell::new(DeferredState{next:0,issue:0,armed:false,captured:false,size:Size{columns:0,rows:0,source:SSH},parent:0}));
/// Owns one unmaterialized size observation, then its unclaimed writer.
/// Drop cancels only this exact issue; no cell exists when merely armed.
pub struct PublisherTicket{issue:u64,owned:bool}
impl PublisherTicket{
    pub fn finish(mut self)->Result<Publisher,i64>{
        let mut state=DEFERRED.0.get();if state.issue!=self.issue || !state.captured || state.parent==0{return Err(-11);}
        let handle=core::mem::take(&mut state.parent);state.issue=0;state.captured=false;DEFERRED.0.set(state);self.owned=false;Ok(Publisher{handle,version:0})
    }
}
impl Drop for PublisherTicket{fn drop(&mut self){
    if !self.owned{return;}let mut state=DEFERRED.0.get();if state.issue!=self.issue{return;}
    let parent=core::mem::take(&mut state.parent);state.issue=0;state.armed=false;state.captured=false;DEFERRED.0.set(state);
    if parent!=0{assert!(close(parent).is_ok(),"owned terminal publisher close");}
}}

pub(crate) fn install(handle: u64) { OWN.store(handle, Ordering::Relaxed); }
pub(crate) fn handle() -> u64 { OWN.load(Ordering::Relaxed) }
/// Latest session observation. Missing role or invalid schema remains unknown.
pub fn size() -> Option<Size> {
    let handle = handle();
    if handle == 0 { return None; }
    let mut record = [0u64; 2];
    if unsafe { syscall3(11, handle, record.as_mut_ptr() as u64, 0) } < 0 { return None; }
    Size::decode(record[1])
}
/// Framebuffer cell dimensions observed by the local Console writer.
pub fn console_size() -> Option<(u32, u32)> {
    let record = unsafe { syscall3(0x7fd7, 1, 0, 0) };
    if record <= 0 || record > i64::from(u32::MAX) { return None; }
    let record = record as u32;
    let (columns, rows) = (record & 0xffff, record >> 16);
    (columns != 0 && rows != 0).then_some((columns, rows))
}
/// Session-owned writer, closed with the session child. No private input stored.
pub struct Publisher { handle: u64, version: u64 }
impl Publisher {
    /// Arm metadata only. The spawn creates the cell after actual Created
    /// admission and returns this writer through the ticket after spawn.
    pub fn arm_next_child(size:Size)->Result<PublisherTicket,i64>{
        let mut state=DEFERRED.0.get();if state.issue!=0 || NEXT.load(Ordering::Relaxed)!=0{return Err(-11);}
        state.next=state.next.checked_add(1).ok_or(-11)?;state.issue=state.next;state.armed=true;state.captured=false;state.size=size;
        DEFERRED.0.set(state);Ok(PublisherTicket{issue:state.issue,owned:true})
    }
    pub fn new(size: Size) -> Result<Self, i64> {
        let handle = unsafe { syscall3(10, size.encode(), 0, 0) };
        if handle < 0 { return Err(handle); }
        Ok(Self { handle: handle as u64, version: 0 })
    }
    pub fn update(&mut self, size: Size) -> Result<(), i64> {
        let version = unsafe { syscall3(12, self.handle, self.version, size.encode()) };
        if version < 0 { return Err(version); }
        self.version = version as u64;
        Ok(())
    }
    /// Arm one spawn only; failure and cancellation close the read-only copy.
    pub fn give_next_child(&self) -> Result<(), i64> {
        if DEFERRED.0.get().issue!=0{return Err(-11);}
        cancel_next_child();
        NEXT.store(duplicate(self.handle, RIGHT_READ)?, Ordering::Relaxed);
        Ok(())
    }
}
impl Drop for Publisher { fn drop(&mut self) { let _ = close(self.handle); } }
pub(crate) struct Child { pub(crate) handle: u64, deferred:Option<u64> }
impl Child{
    pub(crate) fn is_deferred(&self)->bool{self.deferred.is_some()}
    pub(crate) fn materialize(&mut self,token:u64)->Result<(),i64>{
        let issue=self.deferred.ok_or(-38)?;let state=DEFERRED.0.get();
        if token==0 || state.issue!=issue || !state.captured || state.parent!=0 || self.handle!=0{return Err(-116);}
        let publisher=Publisher::new(state.size)?;let child=duplicate(publisher.handle,RIGHT_READ)?;
        let mut state=DEFERRED.0.get();if state.issue!=issue || !state.captured || state.parent!=0{
            assert!(close(child).is_ok(),"owned terminal reader close");return Err(-116);
        }
        let publisher=core::mem::ManuallyDrop::new(publisher);state.parent=publisher.handle;DEFERRED.0.set(state);self.handle=child;Ok(())
    }
}
impl Drop for Child { fn drop(&mut self) { if self.handle!=0{assert!(close(self.handle).is_ok(),"owned terminal reader close");} } }
pub(crate) fn take_next() -> Option<Child> {
    let mut state=DEFERRED.0.get();if state.armed{state.armed=false;state.captured=true;DEFERRED.0.set(state);return Some(Child{handle:0,deferred:Some(state.issue)});}
    match NEXT.swap(0, Ordering::Relaxed) { 0 => None, handle => Some(Child { handle, deferred:None }) }
}
pub fn cancel_next_child() { drop(take_next()); }
/// Native observation for C commands. Zero means unknown, one means known.
/// This is a private helper, not ioctl, isatty, termios, or a new syscall ABI.
// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_terminal_size(columns: *mut u32, rows: *mut u32) -> i32 {
    let Some(size) = size().filter(|s| s.columns != 0 && s.rows != 0) else { return 0; };
    if columns.is_null() || rows.is_null() { return 0; }
    unsafe { columns.write(size.columns); rows.write(size.rows); }
    1
}
