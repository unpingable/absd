//! Transport fixture for the production observation reader and native CLIs.
#[path = "../../runtime/src/observation.rs"]
pub mod observation;

pub fn link_anchor() {}

fn frame(text: &str) -> [u8; observation::BYTES] {
    let text = text.trim();
    assert_eq!(text.len(), observation::BYTES * 2);
    core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

pub unsafe fn syscall3(number: u64, handle: u64, address: u64, query: u64) -> i64 {
    assert_eq!(number, 0x7fc1);
    assert_eq!(handle, 0);
    let scenario = std::env::var("OBSERVATION_MOCK").unwrap_or_default();
    if scenario == "denied" { return -1; }
    if scenario == "ap-unsupported" && (query == 256 || (512..768).contains(&query)) {
        return -38;
    }
    let capacity = frame(include_str!("../../runtime/fixtures/capacity-v1.hex"));
    let process_slots = u64::from_le_bytes(capacity[24..32].try_into().unwrap());
    let mut bytes = match query {
        3 if scenario == "fs-image-labelled" => {
            let mut bytes = frame(include_str!("observation-process-v1-label.hex"));
            bytes[24..32].copy_from_slice(&3u64.to_le_bytes());
            bytes
        }
        3 if scenario == "bound-member" => frame(include_str!("observation-process-v1-binding.hex")),
        3 => frame(include_str!("observation-process-v1.hex")),
        n if n < process_slots => {
            let mut bytes = [0; observation::BYTES];
            bytes[..8].copy_from_slice(&1u64.to_le_bytes());
            bytes[8..16].copy_from_slice(&1u64.to_le_bytes());
            bytes[24..32].copy_from_slice(&n.to_le_bytes());
            bytes
        }
        257 => capacity,
        258 if scenario == "peak-unsupported" => return -38,
        258 => frame(include_str!("frame-peak-v1.hex")),
        256 if scenario == "unavailable" => frame(include_str!("observation-nic-unavailable-v1.hex")),
        256 => frame(include_str!("observation-nic-v1.hex")),
        512 if scenario == "unavailable" => frame(include_str!("observation-candidate-inactive-v1.hex")),
        512 => frame(include_str!("observation-candidate-v1.hex")),
        513..=767 => return -2,
        _ => return -22,
    };
    if scenario == "unsupported-version" { bytes[0] = 2; }
    if query == 258 && scenario == "peak-unknown-field" { bytes[255] = 99; }
    if query == 258 && scenario == "peak-malformed" { bytes[32..40].fill(0); }
    if scenario == "fs-image" && query == 3 {
        bytes[6 * 8..7 * 8].copy_from_slice(&0xffff_ffffu64.to_le_bytes());
    }
    if scenario == "embedded-17" && query == 3 {
        bytes[6 * 8..7 * 8].copy_from_slice(&17u64.to_le_bytes());
    }
    if scenario == "label-malformed" && query == 3 {
        bytes[15 * 8..16 * 8].copy_from_slice(&33u64.to_le_bytes());
    }
    if scenario == "readable-wait" && query == 3 {
        bytes[8 * 8..9 * 8].copy_from_slice(&9u64.to_le_bytes());
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()); }
    0
}

// Kernel/time/FSD startup boundaries for the actual sysinfo main. Default
// output is compared byte-for-byte with the pre-draft source, not re-created.
pub fn boot_id() -> Result<[u8; 16], i64> {
    if std::env::var("OBSERVATION_MOCK").as_deref() == Ok("boot-unavailable") { Err(-38) }
    else { Ok(core::array::from_fn(|i| i as u8)) }
}
pub fn boot_millis() -> u64 { 60_000 }
pub fn ticks() -> u64 { 60_000 }
pub fn sleep_ticks(ticks: u64) { assert!((1001..=3_603_600).contains(&ticks)); }
pub struct Frames { pub free_frames:u64, pub allocated_frames:u64, pub frame_bytes:u64, pub allocation_limit:Option<u64> }
pub fn frame_stats() -> Result<Frames,i64> { Ok(Frames {free_frames:1000,allocated_frames:100,frame_bytes:4096,allocation_limit:None}) }
pub struct Census { pub processes:u64,pub handles:u64,pub pipes:u64,pub cells:u64 }
pub fn resource_census() -> Result<Census,i64> { Ok(Census{processes:6,handles:40,pipes:12,cells:2}) }
pub mod fsd {
    pub fn active()->bool { false }
    pub struct Server {pub release:Vec<u8>,pub fsd_protocol:u64,pub fs_format:u64}
    pub struct Refusal;
    impl Refusal {pub fn line(&self)->String {"fixture unavailable".into()}}
    pub fn check_server(_:usize,_:bool)->Result<Server,Refusal> {Err(Refusal)}
    pub struct Space {pub block_bytes:u32,pub data_blocks:u32,pub free_blocks:u32,pub filesystem_id:u64,pub commit:u64}
    pub fn space()->Result<Space,i64> {Err(-38)}
}
