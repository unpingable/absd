//! Host transport boundaries for the unchanged sysinfo main.
#[path = "../../runtime/src/observation.rs"]
pub mod observation;
pub fn link_anchor() {}
pub fn boot_id() -> Result<[u8;16],i64> { Ok([0xab;16]) }
pub fn boot_millis() -> u64 { 60_000 }
pub fn ticks() -> u64 { 60_000 }
pub struct Frames {pub free_frames:u64,pub allocated_frames:u64,pub frame_bytes:u64,pub allocation_limit:Option<u64>}
pub fn frame_stats()->Result<Frames,i64> {
    if std::env::var("SYSINFO_MOCK").as_deref() == Ok("memory-refused") {
        return Err(-13);
    }
    Ok(Frames{free_frames:1000,allocated_frames:100,frame_bytes:4096,allocation_limit:None})
}
pub struct Census {pub processes:u64,pub handles:u64,pub pipes:u64,pub cells:u64}
pub fn resource_census()->Result<Census,i64> {Ok(Census{processes:6,handles:40,pipes:12,cells:2})}
pub unsafe fn syscall3(number:u64,handle:u64,address:u64,query:u64)->i64 {
    assert_eq!((number,handle,query),(0x7fc1,0,257));
    match std::env::var("SYSINFO_MOCK").as_deref() {
        Ok("denied") => return -1,
        Ok("other-refusal") => return -38,
        _ => {}
    }
    let text=include_str!("../../runtime/fixtures/capacity-v1.hex").trim();
    let bytes: [u8;256]=core::array::from_fn(|i|u8::from_str_radix(&text[i*2..i*2+2],16).unwrap());
    unsafe {core::ptr::copy_nonoverlapping(bytes.as_ptr(),address as *mut u8,bytes.len());}
    0
}
pub mod fsd {
    pub fn active()->bool {std::env::var("SYSINFO_MOCK").as_deref()!=Ok("nofs")}
    pub struct Server {pub release:Vec<u8>,pub fsd_protocol:u64,pub fs_format:u64}
    pub struct Refusal;
    impl Refusal {pub fn line(&self)->String {"fixture refusal".into()}}
    pub fn check_server(_:usize,_:bool)->Result<Server,Refusal> {Ok(Server{release:b"dev".to_vec(),fsd_protocol:3,fs_format:2})}
    pub struct Space {pub block_bytes:u32,pub data_blocks:u32,pub free_blocks:u32,pub filesystem_id:u64,pub commit:u64}
    pub fn space()->Result<Space,i64> {Ok(Space{block_bytes:4096,data_blocks:100,free_blocks:75,filesystem_id:0x1234,commit:8})}
}
