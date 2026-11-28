#![cfg_attr(target_os = "absd", feature(restricted_std))]
use std::{fs::OpenOptions, io::Write};

#[cfg(target_os = "absd")]
mod output {
    pub struct Streams { input: u64, output: u64 }
    impl Streams {
        pub fn new() -> Result<Self, String> {
            absd_runtime::link_anchor();
            let (input, output) = absd_runtime::startup_stream_handles().ok_or("missing inherited streams")?;
            Ok(Self { input, output })
        }
        pub fn clock(&self) -> u64 { absd_runtime::ticks() }
        pub fn write(&self, bytes: &[u8]) -> Result<usize, i64> {
            absd_runtime::write_within(self.output, bytes, 5)
        }
        pub fn read(&self, bytes: &mut [u8]) -> Result<usize, i64> {
            // Stock PIT runs at about 1000 Hz. The host also enforces its
            // single acquisition deadline; do not impose a 100 ms probe race.
            absd_runtime::read_within(self.input, bytes, 120_000)
        }
    }
}
#[cfg(not(target_os = "absd"))]
mod output {
    use std::{io::{self, Read}, time::{Duration, Instant}};
    unsafe extern "C" { fn fcntl(fd: i32, command: i32, ...) -> i32; fn write(fd: i32, data: *const std::ffi::c_void, size: usize) -> isize; }
    pub struct Streams { start: Instant }
    impl Streams {
        pub fn new() -> Result<Self, String> {
            let flags = unsafe { fcntl(1, 3) };
            if flags < 0 || unsafe { fcntl(1, 4, flags | 2048) } < 0 { return Err("nonblocking stdout failed".into()); }
            Ok(Self { start: Instant::now() })
        }
        pub fn clock(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
        pub fn write(&self, bytes: &[u8]) -> Result<usize, i64> {
            let deadline = Instant::now() + Duration::from_millis(50);
            loop {
                // Always attempt the actual write, including at the deadline.
                let n = unsafe { write(1, bytes.as_ptr().cast(), bytes.len()) };
                if n >= 0 { return Ok(n as usize); }
                let e = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                if e != 11 && e != 4 { return Err(-(e as i64)); }
                if Instant::now() >= deadline { return Err(-110); }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        pub fn read(&self, bytes: &mut [u8]) -> Result<usize, i64> {
            io::stdin().read(bytes).map_err(|_| -5)
        }
    }
}

fn ascii(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}
struct Record<'a> { boot: &'a str, nonce: &'a str, total: usize }
impl Record<'_> {
    fn publish(&self, path: &str, state: &str, sequence: u32, challenge: &str, offset: usize, start: u64, end: u64) -> Result<(), String> {
        // Paths were prepared and acknowledged by the host. Do not create or replace them.
        let mut file = OpenOptions::new().read(true).write(true).open(path).map_err(|e| e.to_string())?;
        if file.metadata().map_err(|e|e.to_string())?.len() != 0 { return Err("marker is not empty".into()); }
        let code = if state == "blocked" { -110 } else { 0 };
        let line = format!("{{\"schema\":1,\"boot\":\"{}\",\"nonce\":\"{}\",\"pid\":{},\"sequence\":{},\"challenge\":\"{}\",\"state\":\"{}\",\"offset\":{},\"total\":{},\"timeout\":{},\"start\":{},\"end\":{}}}\n", self.boot,self.nonce,std::process::id(),sequence,challenge,state,offset,self.total,code,start,end);
        file.write_all(line.as_bytes()).and_then(|_|file.flush()).map_err(|e|e.to_string())
    }
}
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 || !ascii(&args[1]) || !ascii(&args[2]) { return Err("expected boot nonce first-path second-path total".into()); }
    if args[3] == args[4] { return Err("distinct marker paths required".into()); }
    let total: usize = args[5].parse().map_err(|_|"invalid total")?;
    if total == 0 || total > 4_000_000 { return Err("invalid total".into()); }
    let streams = output::Streams::new()?;
    let record = Record {boot:&args[1],nonce:&args[2],total};
    let mut offset = 0;
    let mut phase = 0;
    let mut challenge = String::new();
    let zeros = [0u8;256];
    while offset < total {
        let start = streams.clock();
        match streams.write(&zeros[..256.min(total-offset)]) {
            Ok(0) => return Err("zero output progress".into()),
            Ok(n) => offset += n,
            Err(-110) => {
                if phase < 2 {
                    phase += 1;
                    record.publish(&args[2+phase], "blocked", phase as u32, &challenge, offset, start, streams.clock())?;
                    if phase == 1 {
                        let mut bytes = Vec::new();
                        loop {
                            let mut one = [0];
                            match streams.read(&mut one) {
                                Ok(1) if one[0] == b'\n' => break,
                                Ok(1) if bytes.len() < 128 => bytes.push(one[0]),
                                _ => return Err("challenge missing or invalid".into()),
                            }
                        }
                        challenge = String::from_utf8(bytes).map_err(|_|"invalid challenge")?;
                        if !ascii(&challenge) { return Err("invalid challenge".into()); }
                    }
                }
            },
            Err(e) => return Err(format!("output error {e}")),
        }
    }
    if phase < 2 {
        record.publish(&args[3+phase], "unblocked_complete", (phase+1) as u32, &challenge, offset, streams.clock(), streams.clock())?;
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() { eprintln!("backpressure-witness: {e}"); std::process::exit(1); }
}
