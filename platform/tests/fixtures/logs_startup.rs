extern crate alloc;
extern crate self as absd_runtime;
use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};
use absd_fsd::{
    Inbox, PipeState, Server, Taken,
    proto::{self, Frame, op},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    io::{self, Read},
    path::Path,
};
mod health;
mod logs;
include!("crt.rs");
struct Disk(BTreeMap<u64, [u8; SECTOR]>);
impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, n: u64, b: &mut [u8; SECTOR]) -> Result<(), Error> {
        *b = self.0.get(&n).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, n: u64, b: &[u8; SECTOR]) -> Result<(), Error> {
        self.0.insert(n, *b);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
struct Transport {
    server: Server<Disk>,
    input: Inbox,
    // The logger's private channel is delimited in both directions, as the
    // file server serves it in the lease profile (absd_fsd::delimit).
    delimited: Option<absd_fsd::delimit::Requests>,
    reply: VecDeque<u8>,
    ops: Vec<u8>,
    partial_tail:Vec<u8>,
    commits:usize,
    now: u64,
    startup_beat: u64,
    startup_beats: u64,
    startup_max_gap: u64,
    mode: String,
    // The next reply is held until this many ticks after its request (a
    // busy boot-time FSD), optionally stamped with another sequence word.
    delay_next: Option<(u64, bool)>,
    held: Option<(u64, Vec<u8>)>,
}
impl Transport {
    fn new() -> Self {
        let mut d = Disk(BTreeMap::new());
        absd_fs::format(&mut d, 7).unwrap();
        let mut fs = Fs::mount(d, true).unwrap();
        for p in [b"/var".as_slice(), b"/var/log", b"/var/log/journal"] {
            fs.mkdir(p).unwrap();
        }
        let mut journal = absd_fsd::journal::Journal::new(*b"0123456789abcdef0123456789abcdef");
        journal.collector_pid = Some(9);
        journal.sample_ticks = 1;
        let health = journal.health();
        for (path, data) in [
            (b"/var/log/journal-health".as_slice(), health.as_bytes()),
            (b"/var/log/journal/current".as_slice(), b"J1 0123456789abcdef0123456789abcdef 1 1 6 service.fsd 1 0 fixture retained record\n".as_slice()),
        ] {
            let h = fs.open(path, OpenFlags { write: true, create: true, ..Default::default() }).unwrap();
            fs.write_at(h, 0, data).unwrap();
            fs.close(h).unwrap();
        }
        let mut server = Server::new(fs, 6, Vec::new());
        assert!(server.attach_logger(6));
        Self {
            server,
            input: Inbox::new(),
            delimited: None,
            reply: VecDeque::new(),
            ops: Vec::new(),
            partial_tail:Vec::new(),
            commits:0,
            now: 0,
            startup_beat: 0,
            startup_beats: 0,
            startup_max_gap: 0,
            mode: std::env::var("SERVER_MODE").unwrap(),
            delay_next: None,
            held: None,
        }
    }
    fn framed(&self, reply: Vec<u8>) -> Vec<u8> {
        if self.delimited.is_some() { absd_fsd::delimit::encode(&reply) } else { reply }
    }
    fn write(&mut self, bytes: &[u8]) -> usize {
        match &mut self.delimited {
            Some(requests) => requests.push(bytes, &mut self.input),
            None => self.input.push(bytes),
        }
        while let Taken::Frame { seq, body } = self.input.take() {
            let operation = body[0];
            self.ops.push(operation);
            if self.mode == "silent" || (self.mode == "version_silent" && operation == op::VERSION)
            {
                continue;
            }
            let mut reply = if matches!(operation,op::LEASE_ROOT|op::LEASE_CHILD){
                let (request,_)=absd_fsd::lease_request::ReserveRequest::decode(&body).unwrap();assert_eq!((request.constructor,request.token,request.serial),(7,99,99));assert_eq!(request.cwd.as_deref(),Some(b"/home/operator".as_slice()));
                assert!(matches!(request.policy,absd_fsd::lease_request::Policy::Root(_)));
                let mut words=[0u64;32];words[..24].copy_from_slice(&[0,100,7,8,99,0,17,8,20,21,0,7,22,0,99,5000,1,0,0,0,2,0,1,3]);words[24..28].copy_from_slice(&[1,2,3,4]);words[28..].copy_from_slice(&[100,101,102,103]);
                match self.mode.as_str(){"lease_wrong_token"=>words[4]=100,"lease_not_ready"=>{words[16]=0;words[20]=0;words[23]=0;words[28..].fill(0);},_=>{}}
                let observation=absd_fsd::lease_status::LeaseStatus::from_words(words).unwrap();Frame::reply(0).bytes(&observation.to_bytes()).finish()
            }else if operation == op::VERSION && self.mode != "current" {
                let mut frame = Frame::reply(if self.mode == "refused" { -95 } else { 0 });
                if self.mode == "malformed" {
                    frame.0.push(0);
                } else {
                    let mut v = absd_fsd::version::compiled();
                    v.fsd_protocol += 1;
                    frame.0.extend(absd_fsd::version::encode(&v));
                }
                frame.finish()
            } else if operation == op::OPEN && std::env::var_os("READ_ERROR").is_some() {
                Frame::reply(-13).finish()
            } else {
                self.server.dispatch(
                    6,
                    &body,
                    &|_| {
                        Some(PipeState {
                            request_available: 0,
                            request_writers: 1,
                            reply_available: 0,
                            reply_readers: 1,
                        })
                    },
                    self.now,
                )
            };
            // Only the slow host-key/storage boundary is substituted: FSD
            // cannot answer VERSION until its synchronous boot preparation ends.
            if operation == op::VERSION && let Ok(delay) = std::env::var("HOST_KEY_DELAY_TICKS") {
                let ready: u64 = delay.parse().unwrap();
                if self.now < ready {
                    proto::stamp_seq(&mut reply, seq);
                    self.held = Some((ready, self.framed(reply)));
                    continue;
                }
            }
            if let Some((delay, wrong)) = self.delay_next.take() {
                proto::stamp_seq(&mut reply, if wrong { seq ^ 1 } else { seq });
                self.held = Some((self.now.saturating_add(delay), self.framed(reply)));
                continue;
            }
            proto::stamp_seq(&mut reply, seq);
            if self.mode=="partial_read" && operation==op::READ_AT{
                let cut=reply.len()-7;self.partial_tail=reply.split_off(cut);
            }
            let reply = self.framed(reply);
            self.reply.extend(reply);
        }
        bytes.len()
    }
}
thread_local! {static TRANSPORT:RefCell<Transport>=RefCell::new(Transport::new());}
pub fn ticks() -> u64 {
    TRANSPORT.with(|t| t.borrow().now)
}
pub fn liveness_beat() -> bool {
    TRANSPORT.with(|t| {
        let mut t = t.borrow_mut();
        t.startup_max_gap = t.startup_max_gap.max(t.now - t.startup_beat);
        t.startup_beat = t.now;
        t.startup_beats += 1;
    });
    true
}
pub fn write_within(_: u64, b: &[u8], _: u64) -> Result<usize, i64> {
    Ok(TRANSPORT.with(|t| t.borrow_mut().write(b)))
}
pub fn read_within(_: u64, b: &mut [u8], budget: u64) -> Result<usize, i64> {
    TRANSPORT.with(|t| {
        let mut t = t.borrow_mut();
        if t.reply.is_empty() && let Some((release, _)) = t.held && t.now.saturating_add(budget) >= release {
            let (_, reply) = t.held.take().unwrap();
            t.now = t.now.max(release);
            t.reply.extend(reply);
        }
        if t.reply.is_empty() {
            match t.mode.as_str(){"server_gone"=>return Err(-9),"reply_eof"=>return Ok(0),"issuer_closed"=>return Err(-116),_=>{}}
            t.now += budget;
            return Err(-110);
        }
        let n = b.len().min(t.reply.len());
        for item in &mut b[..n] {
            *item = t.reply.pop_front().unwrap();
        }
        Ok(n)
    })
}
unsafe fn syscall3(n: u64, _a: u64, b: u64, c: u64) -> i64 {
    match n {
        4 => 7,
        63=>{assert_eq!((_a,b,c),(99,0,100));TRANSPORT.with(|t|t.borrow_mut().commits+=1);777},
        1 => write_within(
            0,
            unsafe { std::slice::from_raw_parts(b as *const u8, c as usize) },
            0,
        )
        .unwrap() as i64,
        15 => read_within(
            0,
            unsafe { std::slice::from_raw_parts_mut(b as *mut u8, c as usize) },
            10,
        )
        .unwrap_or(0) as i64,
        21 => {
            let [address, transfer_length, budget] = unsafe { core::ptr::read(b as *const [u64; 3]) };
            let result = if c == 1 {
                let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, transfer_length as usize) };
                write_within(0, bytes, budget)
            } else {
                let bytes = unsafe { std::slice::from_raw_parts_mut(address as *mut u8, transfer_length as usize) };
                read_within(0, bytes, budget)
            };
            match result { Ok(count) => count as i64, Err(error) => error }
        }
        _ => 0,
    }
}
fn report() {
    TRANSPORT.with(|t| {
        let t = t.borrow();
        eprintln!("FIXTURE operations={:?} ticks={}", t.ops, t.now);
    });
}
unsafe fn __absd_std_stderr_write(p: *const u8, n: usize) {
    eprint!(
        "{}",
        String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    );
}
fn __absd_std_exit(status: i32) -> ! {
    report();
    std::process::exit(status)
}
pub fn link_anchor() {}
pub fn boot_id() -> Result<[u8; 16], i64> {
    Ok([1; 16])
}
pub fn sleep_ticks(_: u64) {}
pub fn boot_millis() -> u64 {
    ticks()
}
pub mod kernel_log {
    pub use crate::wire::*;
    pub fn read(c: &mut Cursor) -> Result<Read, i64> {
        eprintln!("kernel-view");
        if std::env::var_os("RING_ERROR").is_some() {
            return Err(-13);
        }
        let text=b"pid=1 stream=lifecycle Logging is retrying. consecutive_unproductive=60 crash_restarts=1 retry_ticks=60000";
        let mut encoded = [0u8; FRAME_BYTES];
        encoded[..4].copy_from_slice(&1u32.to_le_bytes());
        for (offset, value) in [(8, 2u64), (16, 1), (24, 2)] {
            encoded[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        if c.0 < 2 {
            encoded[4..8].copy_from_slice(&1u32.to_le_bytes());
            encoded[48..56].copy_from_slice(&1u64.to_le_bytes());
            encoded[56..64].copy_from_slice(&100u64.to_le_bytes());
            encoded[68] = 5;
            encoded[69] = 12;
            encoded[70..72].copy_from_slice(&(text.len() as u16).to_le_bytes());
            encoded[72..84].copy_from_slice(b"service.logd");
            encoded[88..88 + text.len()].copy_from_slice(text);
        }
        let read = decode(&encoded)?;
        c.0 = read.next;
        Ok(read)
    }
}
struct FileAdapter {
    handle: u64,
    offset: u64,
}
impl FileAdapter {
    fn open(p: &Path) -> io::Result<Self> {
        let h = fsd::open(p.as_os_str().as_encoded_bytes(), 1);
        if h < 0 {
            Err(io::Error::from_raw_os_error(-h as i32))
        } else {
            Ok(Self {
                handle: h as u64,
                offset: 0,
            })
        }
    }
}
impl Read for FileAdapter {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = fsd::read_at(self.handle, self.offset, b);
        if n < 0 {
            Err(io::Error::from_raw_os_error(-n as i32))
        } else {
            self.offset += n as u64;
            Ok(n as usize)
        }
    }
}
impl Drop for FileAdapter {
    fn drop(&mut self) {
        fsd::close(self.handle);
    }
}
// Host std transport adapters: actual health control flow still performs
// each read/stat through the full runtime and real server dispatcher.
fn fixture_read(path: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    FileAdapter::open(Path::new(path))?.read_to_end(&mut bytes)?;
    Ok(bytes)
}
struct FixtureMetadata(u64);
impl FixtureMetadata {
    fn len(&self) -> u64 {
        self.0
    }
}
fn fixture_metadata(path: &str) -> io::Result<FixtureMetadata> {
    fsd::stat(path.as_bytes())
        .map(|attr| FixtureMetadata(u64::from_le_bytes(attr[8..16].try_into().unwrap())))
        .map_err(|code| io::Error::from_raw_os_error(-code as i32))
}
mod construction {
    pub fn account_mode()->Result<bool,i64>{match std::env::var("ACCOUNT_MODE").as_deref(){Ok("accounted")=>Ok(true),Ok("closing")=>Err(-116),_=>Ok(false)}}
}
#[path = @OWE@]
mod owe;
#[path = @LOGD_REQUEST@]
mod logd_request;

/// logd's actual request (src/logd_request.rs) through the full runtime
/// transport (request_on_within, reconcile_own_channel) to the real
/// dispatcher, on the private conversation (accounted or opted in) or the
/// legacy channel (unaccounted served boots: init sends logd no
/// `--fsd-client=v1`), with the next OPEN answered late, late with another
/// request's sequence word, or never.
fn private_settle(case: &str) {
    use absd_fsd::journal_rpc::{RpcStore, SETTLE_TICKS};
    let private = fsd::private_channel_active();
    let kind = if private { "PRIVATE" } else { "LEGACY" };
    let mut rpc = RpcStore::new(|frame| logd_request::request(frame, ticks() + 4000));
    rpc.begin().unwrap();
    let mut log = absd_fsd::log::LogFile::new(b"/var/log/sshd", "sshd");
    let delay = match case { "stalled" => u64::MAX / 2, _ => 300 };
    TRANSPORT.with(|t| t.borrow_mut().delay_next = Some((delay, case == "late_wrong")));
    let start = ticks();
    let appended = log.append(&mut rpc, None, b"sshd: network up\n");
    let waited = ticks() - start;
    match case {
        "late" => {
            assert_eq!(appended, Ok(()));
            assert_eq!(waited, 300);
            assert!(!rpc.needs_reattachment());
            // Later logger operations go on over the same channel.
            assert_eq!(log.append(&mut rpc, None, b"sshd: listening\n"), Ok(()));
            assert_eq!(absd_fsd::journal::read_bounded(&mut rpc, b"/var/log/sshd"),
                Ok(b"sshd: network up\nsshd: listening\n".to_vec()));
            assert!(!rpc.needs_reattachment());
            println!("{kind} logd late reply settled waited={waited} later operations PASS");
        }
        "late_wrong" => {
            // Another request's reply arriving during reconciliation is
            // never this OPEN's outcome. The private conversation calls it
            // broken at once; the legacy reader drops it as an earlier
            // holder's and the OPEN stays unanswered to the settle bound.
            assert!(appended.is_err());
            assert!(rpc.needs_reattachment());
            if private {
                assert_eq!(appended, Err(absd_fs::Error::Device(-74)));
                assert_eq!(waited, 300);
                assert_eq!(fsd::reconcile_own_channel(25), Err(-116));
            } else {
                assert_eq!(appended, Err(absd_fs::Error::Device(-110)));
                assert_eq!(waited, SETTLE_TICKS);
            }
            println!("{kind} logd late wrong-sequence reply refused reattach PASS");
        }
        "stalled" => {
            assert_eq!(appended, Err(absd_fs::Error::Device(-110)));
            assert_eq!(waited, SETTLE_TICKS);
            assert!(rpc.needs_reattachment());
            println!("{kind} logd stalled server reattach after {waited} ticks PASS");
        }
        _ => panic!("unknown settle case"),
    }
    let operations = TRANSPORT.with(|t| t.borrow().ops.len());
    if case != "late" {
        assert_eq!(log.append(&mut rpc, None, b"later\n"), Err(absd_fs::Error::Device(-110)));
        assert_eq!(TRANSPORT.with(|t| t.borrow().ops.len()), operations, "nothing sent after reattach");
    }
}

fn main() {
    let name = std::env::var("EXEC_NAME").unwrap_or_else(|_| "/bin/logs".into());
    if std::env::var("SERVER_MODE").unwrap() != "missing" {
        fsd::install(&[(1, 2)]);
    } else {
        fsd::install(&[]);
    }
    let mut startup_words=vec![b"preserved\0".to_vec()];
    if std::env::var_os("PRIVATE_STARTUP").is_some(){startup_words.push(b"--fsd-client=v1\0".to_vec());}
    // The startup record names every image the fixture starts (argv[0]).
    let mut crt_name = name.as_bytes().to_vec();
    crt_name.push(0);
    actual_private_client(true, &crt_name, &mut startup_words);assert_eq!(startup_words,vec![b"preserved\0".to_vec()]);
    if fsd::private_channel_active() && name.as_bytes() == absd_fsd::delimit::LOGGER {
        TRANSPORT.with(|t| t.borrow_mut().delimited = Some(absd_fsd::delimit::Requests::new()));
    }
    actual_crt(name.as_bytes());
    if name == "/bin/owe" {
        owe::invoke();
    }
    match std::env::var("ACTION").as_deref() {
        Ok("slow_first_boot") => {
            let ready: u64 = std::env::var("HOST_KEY_DELAY_TICKS").unwrap().parse().unwrap();
            assert_eq!(ticks(), ready, "startup waited for FSD readiness");
            if name == "logd" {
                TRANSPORT.with(|t| {
                    let t = t.borrow();
                    assert!(t.startup_beats > 0, "logger startup must remain observable as live");
                    assert!(t.startup_max_gap.max(t.now - t.startup_beat) < 5000,
                        "logger starved init's unchanged 5000-tick watchdog");
                });
                let mut store = absd_fsd::journal_rpc::RpcStore::new(|frame| logd_request::request(frame, ticks()+4000));
                store.begin().unwrap();
                assert!(!store.needs_reattachment());
            } else {
                // sshd's second release check still follows pre-main admission.
                fsd::check_server(0, true).unwrap();
            }
            let handle = fsd::open(b"/var/log/journal-health", 1);
            assert!(handle >= 0, "admitted startup proceeds to real FSD work");
            assert_eq!(fsd::close(handle as u64), 0);
            println!("SLOW FIRST BOOT startup ready without refusal name={name} waited={ready}");
        }
        Ok("health_refused") | Ok("health_timeout") => {
            let mode = if std::env::var("ACTION").unwrap() == "health_refused" {
                "refused"
            } else {
                "version_silent"
            };
            TRANSPORT.with(|t| t.borrow_mut().mode = mode.into());
            health::invoke();
        }
        Ok("private_settle")=>private_settle(&std::env::var("SETTLE_CASE").unwrap()),
        Ok("private_late_activation")=>{
            assert_eq!(fsd::enable_private_channel(),Err(-116));println!("PRIVATE late transport activation refused PASS");
        }
        Ok("private_publish")=>{
            fsd::enable_private_channel().unwrap();
            for (mode,expected) in [("lease_wrong_token",Err(-116)),("lease_not_ready",Err(-116)),("lease_ready",Ok(777))]{
                TRANSPORT.with(|t|t.borrow_mut().mode=mode.into());
                fsd::set_next_child(fsd::ChildFs::Root{mounts:vec![proto::Mount::new(b"/bin",false),proto::Mount::new(b"/home/operator",true)]});
                let fsd::Plan::Escrow(selection)=fsd::plan_accounted_child(true,Some(b"/home/operator")).unwrap() else{panic!("missing escrow selection")};
                assert_eq!(fsd::publish_loaded(99,&selection),expected);
                if expected.is_err(){assert_eq!(TRANSPORT.with(|t|t.borrow().commits),0);}
            }
            assert_eq!(TRANSPORT.with(|t|t.borrow().commits),1);println!("PRIVATE actual reserve codec and COMMIT_R consumer PASS");
        }
        Ok("private_partial")=>{
            fsd::enable_private_channel().unwrap();
            let nested=Frame::reply(123).bytes(b"stray header bytes").finish_seq(999);
            let mut expected=vec![b'x';200];expected.extend_from_slice(&nested);
            TRANSPORT.with(|t|{let mut t=t.borrow_mut();let h=t.server.fs.open(b"/var/log/journal/current",OpenFlags{write:true,truncate:true,..Default::default()}).unwrap();t.server.fs.write_at(h,0,&expected).unwrap();t.server.fs.close(h).unwrap();});
            let handle=fsd::open(b"/var/log/journal/current",1);assert!(handle>0);
            TRANSPORT.with(|t|t.borrow_mut().mode="partial_read".into());
            let mut bytes=vec![0;expected.len()];assert_eq!(fsd::read_at(handle as u64,0,&mut bytes),-110);
            let operations=TRANSPORT.with(|t|t.borrow().ops.len());
            assert_eq!(fsd::open(b"/var/log/journal-health",1),-116);assert_eq!(TRANSPORT.with(|t|t.borrow().ops.len()),operations);
            if let Ok(loss)=std::env::var("PRIVATE_LOSS"){
                TRANSPORT.with(|t|t.borrow_mut().mode=loss.clone());
                let expected=match loss.as_str(){"server_gone"=>-9,"reply_eof"=>-5,"issuer_closed"=>-116,"silence"=>-110,_=>panic!("unknown loss")};
                let before=ticks();assert_eq!(fsd::reconcile_private_channel(25),Err(expected));assert!(ticks()-before<=25);
                assert_eq!(fsd::open(b"/var/log/journal-health",1),-116);assert_eq!(TRANSPORT.with(|t|t.borrow().ops.len()),operations);
                if loss!="silence"{
                    TRANSPORT.with(|t|{let mut t=t.borrow_mut();let tail=std::mem::take(&mut t.partial_tail);t.reply.extend(tail);t.mode="current".into();});
                    assert_eq!(fsd::reconcile_private_channel(25),Err(-116));
                }else{let before=ticks();assert_eq!(fsd::reconcile_private_channel(25),Err(-110));assert!(ticks()-before<=25);}
                println!("PRIVATE missing remainder {loss} result={expected} new_request=-116 PASS");report();return;
            }
            TRANSPORT.with(|t|{let mut t=t.borrow_mut();let tail=std::mem::take(&mut t.partial_tail);t.reply.extend(tail);t.mode="current".into();});
            let (count,payload)=fsd::reconcile_private_channel(100).unwrap();assert_eq!(count,expected.len() as i64);assert_eq!(payload,expected);
            assert_eq!(fsd::close(handle as u64),0);println!("PRIVATE exact ordinary runtime read continuation PASS");
        }
        Ok("spoof") => {
            let h = fsd::open(b"/var/log/journal-health", 1);
            if h >= 0 {
                fsd::close(h as u64);
            }
        }
        Ok("raw") => {
            let _ = fsd::request_on(
                0,
                Frame::request(op::OPEN)
                    .u32(1)
                    .bytes(b"/var/log/journal-health")
                    .finish(),
            );
        }
        Ok("raw_bounded") => {
            let _ = fsd::request_on_within(
                0,
                Frame::request(op::OPEN)
                    .u32(1)
                    .bytes(b"/var/log/journal-health")
                    .finish(),
                100,
            );
        }
        Ok("raw_version") => {
            let _ = fsd::request_on(0, Frame::request(op::VERSION).finish());
            TRANSPORT.with(|t| t.borrow_mut().mode = "wrong".into());
            let _ = fsd::open(b"/var/log/journal-health", 1);
        }
        Ok("failed_recheck") => {
            assert!(fsd::check_server(0, false).is_ok());
            TRANSPORT.with(|t| t.borrow_mut().mode = "wrong".into());
            assert!(fsd::check_server_within(0, false, 1000).is_err());
            let _ = fsd::open(b"/var/log/journal-health", 1);
        }
        Ok("late_reply") => {
            assert!(fsd::check_server_within(0, false, 1000).is_err());
            TRANSPORT.with(|t| {
                let mut t = t.borrow_mut();
                t.mode = "wrong".into();
                let mut reply = Frame::reply(0);
                reply
                    .0
                    .extend(absd_fsd::version::encode(&absd_fsd::version::compiled()));
                t.reply.extend(reply.finish_seq((7u64 << 32) | 1));
            });
            let _ = fsd::open(b"/var/log/journal-health", 1);
        }
        Ok("rebind") => {
            let h = fsd::open(b"/var/log/journal-health", 1);
            assert!(h >= 0);
            fsd::close(h as u64);
            TRANSPORT.with(|t| t.borrow_mut().mode = "wrong".into());
            fsd::install(&[(3, 4)]);
            let _ = fsd::open(b"/var/log/journal-health", 1);
        }
        _ => logs::invoke(),
    }
    report();
}
