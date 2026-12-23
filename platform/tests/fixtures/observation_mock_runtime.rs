//! Transport fixture for the production observation reader and native CLIs.
#[path = "../../runtime/src/observation.rs"]
pub mod observation;

pub fn link_anchor() {}
pub fn diagnostics_handle() -> u64 { if atomic() { 42 } else { 0 } }

fn atomic() -> bool {
    std::env::var("OBSERVATION_MOCK").is_ok_and(|s| s.starts_with("atomic"))
}

static SAMPLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn put(record: &mut [u8; observation::BYTES], at: usize, value: u64) {
    record[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

fn accounting(out: &mut [[u8; observation::BYTES]]) -> i64 {
    let scenario = std::env::var("OBSERVATION_MOCK").unwrap();
    let sample = SAMPLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tick = 10_000 + sample * 1_000;
    let (header, rows) = out.split_first_mut().unwrap();
    for (at, value) in [1, 6, tick, 3, 7, 4096, 3_579_545, 3_579].into_iter().enumerate() {
        put(header, at, value);
    }
    put(header, 8, 1);
    put(header, 10, 1234);
    put(header, 11, 235);
    put(header, 12, 50);
    for (index, (pid, ticks)) in [(47, 10), (48, 300 + sample * 450), (49, 300 + sample * 550)].into_iter().enumerate() {
        let row = &mut rows[index];
        *row = frame(include_str!("observation-process-v1.hex"));
        put(row, 2, tick);
        put(row, 3, index as u64);
        put(row, 4, pid);
        put(row, 20, if scenario == "atomic-reuse" && pid == 49 { pid + sample } else { pid });
        put(row, 23, ticks);
        put(row, 24, 17);
    }
    if scenario == "atomic-torn" { put(&mut rows[2], 2, 999); }
    (4 * observation::BYTES) as i64
}

fn frame(text: &str) -> [u8; observation::BYTES] {
    let text = text.trim();
    assert_eq!(text.len(), observation::BYTES * 2);
    core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

pub unsafe fn syscall3(number: u64, handle: u64, address: u64, query: u64) -> i64 {
    if number == 0x7fc8 {
        let scenario = std::env::var("OBSERVATION_MOCK").unwrap_or_default();
        if !scenario.starts_with("atomic-v2") { return -38; }
        let out = unsafe { std::slice::from_raw_parts_mut(
            address as *mut _, query as usize / observation::BYTES
        ) };
        assert_eq!(observation::word(&out[0], 0), 2);
        let selected = observation::word(&out[0], 1);
        if selected != 0 && out[0][16..32] != 1u128.to_le_bytes() { return -116; }
        if scenario == "atomic-v2-refused" { return -1; }
        let bytes = accounting(out);
        let incarnation = if scenario == "atomic-v2-successor" { 52 } else { 47 };
        let (header, rows) = out.split_first_mut().unwrap();
        put(header, 0, 2);
        put(header, 13, selected);
        put(header, 14, u64::from(handle == 42));
        if selected == 0 {
            for row in &mut rows[..3] {
                put(row, 0, 2);
                put(row, 25, u64::MAX);
                put(row, 26, 7);
                put(row, 27, 0);
                put(row, 28, 1);
                put(row, 31, 0);
            }
            if scenario == "atomic-v2-torn" { put(&mut rows[2], 20, 48); }
            return bytes;
        }
        put(header, 3, 1);
        let row = &mut rows[0];
        row.fill(0);
        for (at, value) in [
            (0, 2), (1, 8), (2, observation::word(header, 2)), (4, 47), (5, 40),
            (6, 10), (9, 1), (10, 5), (20, incarnation), (21, 40), (22, 37),
            (28, 3), (29, 2), (30, 11), (31, 1),
        ] {
            put(row, at, value);
        }
        for at in 23..=27 { put(row, at, u64::MAX); }
        return (2 * observation::BYTES) as i64;
    }
    if number == 0x7fc5 {
        if !atomic() { return -38; }
        assert_eq!(handle, 42);
        let length = query as usize / observation::BYTES;
        return accounting(unsafe { std::slice::from_raw_parts_mut(address as *mut _, length) });
    }
    if number == 0x7fc6 {
        if !atomic() || handle != 42 { return -1; }
        let out = unsafe { &mut *(address as *mut [u8; observation::BYTES]) };
        for (at, value) in [1, 7, 9990, 10_000, 1, 2, 1, 3, 0, 43, 1, 2, 0, 42, 0, 0, 0, 0].into_iter().enumerate() {
            put(out, at, value);
        }
        return 0;
    }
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
        256 if scenario == "stall" => frame(include_str!("observation-nic-stall-v1.hex")),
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
#[derive(Clone, Copy, Debug)]
pub struct Frames { pub free_frames:u64, pub allocated_frames:u64, pub frame_bytes:u64, pub allocation_limit:Option<u64> }
pub fn frame_stats() -> Result<Frames,i64> { Ok(Frames {free_frames:1000,allocated_frames:100,frame_bytes:4096,allocation_limit:None}) }
#[derive(Clone, Copy, Debug)]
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

pub mod foreground {
    #[derive(Debug)]
    pub enum Error { Unavailable }
    #[derive(PartialEq)]
    pub enum InputKind { Terminal }
    pub enum DataIntent { Unused }
    pub struct View { pub stdout_terminal: bool, pub stdin: InputKind }
    pub enum Client {}
    impl Client {
        pub fn connect() -> Result<Self, Error> { Err(Error::Unavailable) }
        pub fn acquire(&mut self, _: DataIntent) -> Result<(), Error> { match *self {} }
        pub fn release(&mut self) -> Result<(), Error> { match *self {} }
        pub fn wait_key_ready(&mut self, _: u64) -> Result<bool, Error> { match *self {} }
        pub fn next_key(&mut self) -> Result<Option<String>, Error> { match *self {} }
        pub fn provenance(&self) -> View { match *self {} }
    }
    pub fn provenance() -> Result<Option<View>, i64> {
        Ok(std::env::var_os("MOCK_TTY").map(|_| View { stdout_terminal: true, stdin: InputKind::Terminal }))
    }
}

pub type FrameStats = Frames;
pub type ResourceCensus = Census;
pub mod terminal {
    pub struct Size { pub columns: u32, pub rows: u32 }
    pub fn size() -> Option<Size> { None }
}
pub mod journal { pub const WORKER_NAME: &str = "sshd"; }
