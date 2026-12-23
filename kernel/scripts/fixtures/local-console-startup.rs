// The real init relay/formatter/drain bodies, with finite programmed host IO.
// Kernel ownership checks, scheduling, hardware and SSH authentication are
// separately tested; these adapters make no claim to implement those systems.
#![allow(dead_code)]
extern crate self as absd_user;
use absd_abi::program::restart_budget::ServedAge;
use std::{cell::{Cell, RefCell}, collections::{BTreeMap, VecDeque}, fmt::Write};
#[path = "@ROOT@/user/src/local_console.rs"] mod local_console;
#[path = "@ROOT@/user/src/kernel_log_wire.rs"] mod wire;
pub mod kernel_log {
    pub use crate::wire::*;
    pub fn read_decoded(_: u64, cursor: u64) -> Result<Read, i64> {
        if !crate::SNAPSHOT_ENABLED.with(|v| v.get()) { return Err(-38); }
        crate::SNAPSHOT_READS.with(|v| v.set(v.get() + 1));
        // Finite Diagnostics transport; the actual wire decoder and actual
        // maintenance Snapshot renderer consume this well-formed frame.
        let mut frame = [0u8; FRAME_BYTES];
        frame[..4].copy_from_slice(&1u32.to_le_bytes());
        frame[8..16].copy_from_slice(&2u64.to_le_bytes());
        frame[16..24].copy_from_slice(&1u64.to_le_bytes());
        frame[24..32].copy_from_slice(&2u64.to_le_bytes());
        if cursor == 0 {
            frame[4..8].copy_from_slice(&1u32.to_le_bytes());
            frame[48..56].copy_from_slice(&1u64.to_le_bytes());
            frame[56..64].copy_from_slice(&123u64.to_le_bytes());
            frame[68] = 4; frame[69] = 6;
            let text = crate::SNAPSHOT_TEXT.with(|v| v.get()).as_bytes();
            frame[70..72].copy_from_slice(&(text.len() as u16).to_le_bytes());
            frame[72..78].copy_from_slice(b"kernel");
            frame[88..88 + text.len()].copy_from_slice(text);
        }
        decode(&frame)
    }
}
thread_local! {
    static SNAPSHOT_ENABLED: Cell<bool> = const { Cell::new(false) };
    static SNAPSHOT_TEXT: Cell<&'static str> = const { Cell::new("read-only snapshot survives") };
    static SNAPSHOT_READS: Cell<usize> = const { Cell::new(0) };
    static FAIL_SERIAL: Cell<bool> = const { Cell::new(false) };
    static FAIL_AFTER_WRITE: Cell<bool> = const { Cell::new(false) };
    static FOREGROUND_CUTS: RefCell<Vec<(bool, usize)>> = const { RefCell::new(Vec::new()) };
    static SERIAL: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static INPUT: RefCell<VecDeque<u8>> = const { RefCell::new(VecDeque::new()) };
    static PIPES: RefCell<BTreeMap<u64, VecDeque<u8>>> = RefCell::new(BTreeMap::new());
    static PHYSICAL_HELD: Cell<bool> = const { Cell::new(false) };
    static EOF_PIPE: Cell<u64> = const { Cell::new(0) };
    static ERROR_PIPE: Cell<u64> = const { Cell::new(0) };
    static RETAINED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static RECOVERY_INPUT: RefCell<VecDeque<(u64, &'static [u8])>> = const { RefCell::new(VecDeque::new()) };
    static NOW: Cell<u64> = const { Cell::new(0) };
    static HOLD_READS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}
struct HoldObserved;
pub fn time() -> u64 { NOW.with(Cell::get) }
#[derive(Clone, Copy, Debug, PartialEq, Eq)] pub enum Error { Timeout, Again, Other }
#[derive(Clone, Copy)] pub struct Console;
#[derive(Clone, Copy)] pub struct Pipe(u64);
pub const RIGHT_READ: u8 = 1;
pub const RIGHT_WRITE: u8 = 2;
const MAX_WRITE: usize = 256;
fn queue(handle: u64, bytes: &[u8]) { PIPES.with(|p| p.borrow_mut().entry(handle).or_default().extend(bytes)); }
fn queued(handle: u64) -> Vec<u8> { PIPES.with(|p| p.borrow().get(&handle).map(|v| v.iter().copied().collect()).unwrap_or_default()) }
fn read(q: &mut VecDeque<u8>, bytes: &mut [u8]) -> Result<usize, Error> {
    if q.is_empty() { return Err(Error::Timeout); }
    let n = bytes.len().min(q.len());
    for byte in &mut bytes[..n] { *byte = q.pop_front().unwrap(); }
    Ok(n)
}
impl Console {
    pub fn write_diagnostic(self, bytes: &[u8]) -> Result<usize, Error> {
        self.write_once(bytes)
    }
    pub fn write_once(self, bytes: &[u8]) -> Result<usize, Error> {
        assert!(bytes.len() <= MAX_WRITE);
        if FAIL_SERIAL.with(Cell::get) { return Err(Error::Other); }
        SERIAL.with(|v| v.borrow_mut().extend_from_slice(bytes));
        if FAIL_AFTER_WRITE.with(|v| v.replace(false)) { FAIL_SERIAL.with(|v| v.set(true)); }
        Ok(bytes.len())
    }
    pub fn write_all(self, bytes: &[u8]) -> Result<(), Error> { for chunk in bytes.chunks(MAX_WRITE) { self.write_once(chunk)?; } Ok(()) }
    pub fn write_str(self, s: &str) -> Result<(), Error> { self.write_all(s.as_bytes()) }
    pub fn read_timeout(self, bytes: &mut [u8], _: u64) -> Result<usize, Error> {
        if let Some((elapsed, input)) = RECOVERY_INPUT.with(|q| q.borrow_mut().pop_front()) {
            NOW.with(|now| now.set(now.get() + elapsed));
            bytes[..input.len()].copy_from_slice(input);
            return Ok(input.len());
        }
        HOLD_READS_LEFT.with(|left| match left.get() {
            Some(0) => std::panic::panic_any(HoldObserved),
            Some(n) => left.set(Some(n - 1)),
            None => {}
        });
        INPUT.with(|q| read(&mut q.borrow_mut(), bytes))
    }
}
impl std::fmt::Write for Console {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        Console::write_str(*self, text).map_err(|_| std::fmt::Error)
    }
}
impl Pipe {
    pub fn create() -> Result<Self, Error> { Ok(Self(10)) }
    pub fn from_raw(raw: u64) -> Self { Self(raw) }
    pub fn raw(self) -> u64 { self.0 }
    // Observe the existing finite queue, using the actual ABI result shape.
    // This fixture has one modeled reader and writer per pipe; EOF/failed
    // transports are programmed below. It does not exercise kernel handle
    // accounting, concurrent physical input, or a native pipe observation.
    pub fn info(self) -> Result<absd_abi::syscall::PipeInfo, Error> {
        if ERROR_PIPE.with(Cell::get) == self.0 { return Err(Error::Other); }
        let available = PIPES.with(|p| p.borrow().get(&self.0).map_or(0, VecDeque::len));
        Ok(absd_abi::syscall::PipeInfo {
            available: available as u64,
            space: 1024usize.saturating_sub(available) as u64,
            readers: 1,
            writers: u64::from(EOF_PIPE.with(Cell::get) != self.0),
        })
    }
    pub fn read_timeout(self, bytes: &mut [u8], _: u64) -> Result<usize, Error> {
        if ERROR_PIPE.with(Cell::get) == self.0 { return Err(Error::Other); }
        PIPES.with(|p| {
            let mut pipes = p.borrow_mut();
            let queue = pipes.entry(self.0).or_default();
            if queue.is_empty() && EOF_PIPE.with(Cell::get) == self.0 {
                return Ok(0);
            }
            read(queue, bytes)
        })
    }
    pub fn write_timeout(self, bytes: &[u8], _: u64) -> Result<usize, Error> { queue(self.0, bytes); Ok(bytes.len()) }
}
pub unsafe fn syscall3(operation: u64, _: u64, _: u64, _: u64) -> i64 {
    assert_eq!(operation, 0x7fd5);
    20
}
#[path = "@ROOT@/user/src/local_graphics.rs"] mod graphics_fixture;
#[derive(Clone, Copy, PartialEq)]
enum Claim { Pending, Ready, Retired, Error }
thread_local! { static CLAIM: Cell<Claim> = const { Cell::new(Claim::Ready) }; }
pub struct KeyboardSession(Claim);
impl KeyboardSession {
    pub fn start() -> Result<Self, Error> {
        PHYSICAL_HELD.with(|held| assert!(!held.replace(true)));
        Ok(Self(CLAIM.get()))
    }
    pub fn reader(&self) -> Option<&Self> { (self.0 == Claim::Ready).then_some(self) }
    pub fn claim_pending(&self) -> bool { self.0 == Claim::Pending }
    pub fn try_initial_claim(&mut self) -> Result<(), Error> {
        self.0 = CLAIM.get(); if self.0 == Claim::Error { Err(Error::Other) } else { Ok(()) }
    }
    pub fn read_records(&self, _: &mut [[u8; 64]]) -> Result<usize, Error> {
        Err(Error::Again)
    }
}
impl Drop for KeyboardSession {
    fn drop(&mut self) { PHYSICAL_HELD.with(|held| assert!(held.replace(false))); }
}
pub fn duplicate(handle: u64, _: u8) -> Result<u64, Error> { Ok(handle) }
pub fn close(_: u64) -> Result<(), Error> { Ok(()) }
pub fn set_console_presentation(_: Console, _: bool) -> Result<(), Error> { Ok(()) }
pub fn set_console_foreground(_: Console, active: bool) -> Result<(), Error> {
    let offset = SERIAL.with(|bytes| bytes.borrow().len());
    FOREGROUND_CUTS.with(|cuts| cuts.borrow_mut().push((active, offset)));
    Ok(())
}
fn service_record(_: Console, _: u64, _: u64, _: u64, bytes: &[u8]) { RETAINED.with(|v| v.borrow_mut().extend_from_slice(bytes)); }
static mut FSD_SERVER_PID: u64 = 2;
#[path = "@ROOT@/user/src/worker_console.rs"] mod worker_console;
#[path = "@ROOT@/user/src/console_lines.rs"] mod console_lines;
@PRODUCTION@
fn serial() -> Vec<u8> { SERIAL.with(|v| v.borrow().clone()) }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out = std::path::Path::new(&args[1]);
    if args[2].starts_with("recovery-") {
        for retry in [false, true] {
            NOW.set(0);
            SERIAL.take();
            SNAPSHOT_ENABLED.set(true);
            HOLD_READS_LEFT.set(Some(0));
            RECOVERY_INPUT.with_borrow_mut(|steps| {
                if args[2] == "recovery-stop" {
                    steps.push_back((10, b"stop\rrecover\r"));
                } else {
                    steps.push_back((59999, b"recov"));
                    steps.push_back((1, b"er\r"));
                }
                steps.push_back((10, b"recover\r")); // no consent at diagnostics
                steps.push_back((10, b"exit\r"));
                steps.push_back((10, if retry { b"log\r" } else { b"\x1dk" }));
                if retry {
                    steps.push_back((10, b"retry\r"));
                    steps.push_back((59999, b"recover\r"));
                } else {
                    steps.push_back((10, b"shutdown\r"));
                }
            });
            let mut reached = false;
            recovery_gate(Console, 1, &mut reached).unwrap();
            assert_eq!(reached, retry);
            let text = String::from_utf8(serial()).unwrap();
            assert!(!text.replace("\r\n", "").contains('\n'), "{text:?}");
            assert!(!text.contains("service failure"), "{text}");
            assert!(text.contains("diagnostics> ") && text.contains("shutdown") && text.contains("retry"), "{text}");
            let offer = concat!(
                "Type recover and press Enter within 60 seconds to resume.\r\n",
                "If time runs out, nothing is written. At diagnostics, type retry to try again.\r\n",
            );
            assert_eq!(text.matches(offer).count(), 1 + usize::from(retry), "{text}");
            let mut menus = text.split("diagnostics> ");
            for command in ["", "recover\r\n", "exit\r\n"] {
                let menu = menus.next().unwrap();
                assert!(menu.starts_with(command), "{text}");
                assert!(menu.ends_with("To resume, type retry, then recover.\r\n"), "{text}");
            }
            assert!(text.contains("read-only snapshot survives"), "{text}");
            assert_eq!(text.matches("interrupted shutdown").count(), 1 + usize::from(retry));
            assert!(RECOVERY_INPUT.with_borrow(|q| q.is_empty()));
        }
        println!("{} shutdown and retry PASS", args[2]);
        return;
    }
    if args[2].starts_with("inspection-") || args[2] == "diagnostics-hold" {
        inspection_cases(&args[2]);
        println!("actual init maintenance outcome: {} PASS", args[2]);
        return;
    }
    let local = args[2] != "headless";
    let worker_chunk: usize = args[3].parse().unwrap();
    let fsd_chunk: usize = args[4].parse().unwrap();
    let fsd = std::fs::read(out.join("fsd.input")).unwrap();
    let worker = std::fs::read(out.join("worker.input")).unwrap();
    let mut worker_output = worker_console::Output::new(Console, 0, 0x811c9dc5);
    if args[2] == "claim-transitions" {
        // No report at all must leave the conversation usable for retry.
        let mut pairs = [(21,22), (23,24)].into_iter();
        let mut link = graphics_fixture::Link::open(|| pairs.next().ok_or("split")).unwrap();
        link.spawned();
        CLAIM.set(Claim::Pending);
        queue(21, &[1]);
        assert!(matches!(link.step(true), graphics_fixture::Step::Live));
        assert!(queued(24).is_empty() && !link.active());
        NOW.set(1999);
        assert!(matches!(link.step(true), graphics_fixture::Step::Live));
        assert!(queued(24).is_empty() && !link.active());
        NOW.set(2000);
        assert!(matches!(link.step(true), graphics_fixture::Step::Live));
        assert_eq!(queued(24), [2,0,0,0]);
        assert!(!link.active() && !PHYSICAL_HELD.get());
        CLAIM.set(Claim::Ready);
        queue(21, &[1]);
        assert!(matches!(link.step(true), graphics_fixture::Step::Live));
        assert!(link.active());
        assert_eq!(queued(24), [2,0,0,0,1,0,0,0]);
        drop(link);
        PIPES.with(|p| p.borrow_mut().clear());
        for (outcome, available, release, expected) in [
            (Claim::Ready, true, false, 1),
            (Claim::Retired, true, false, 2),
            (Claim::Error, true, false, 2),
            (Claim::Pending, false, false, 2),
            (Claim::Pending, true, true, 3),
        ] {
            let mut pairs = [(21,22), (23,24)].into_iter();
            let mut link = graphics_fixture::Link::open(|| pairs.next().ok_or("split")).unwrap();
            link.spawned();
            CLAIM.set(Claim::Pending);
            queue(21, &[1]);
            assert!(matches!(link.step(true), graphics_fixture::Step::Live));
            assert!(queued(24).is_empty() && !link.active());
            if release { queue(21, &[2]); }
            CLAIM.set(outcome);
            assert!(matches!(link.step(available), graphics_fixture::Step::Live));
            assert_eq!(queued(24), [expected,0,0,0]);
            assert_eq!(link.active(), expected == 1);
            assert_eq!(PHYSICAL_HELD.get(), expected == 1);
            PIPES.with(|p| p.borrow_mut().clear());
        }
        return;
    }
    if let Some(case) = args[2].strip_prefix("custody-") {
        let mut terminal = local_console::Terminal::new().unwrap();
        let mut pairs = [(21, 22), (23, 24)].into_iter();
        terminal.enable_graphics(|| pairs.next().ok_or("unexpected split")).unwrap();
        terminal.spawned();
        terminal.capture_worker(1, b"LOCAL READY boot=0123456789abcdef0123456789abcdef enrolled=1\n");
        terminal.startup_drained(true);
        if case.starts_with("active") {
            queue(21, &[1]);
            terminal.step(Console, Pipe(3));
            PHYSICAL_HELD.with(|held| assert!(held.get()));
        }
        if case == "orderly" || case == "active-request" {
            queue(21, &[3]);
        }
        EOF_PIPE.with(|pipe| pipe.set(21));
        terminal.step(Console, Pipe(3));
        PHYSICAL_HELD.with(|held| assert!(!held.get()));
        let distress = String::from_utf8_lossy(&serial()).contains("local graphical custody channel closed");
        assert_eq!(distress, case != "orderly", "custody closure classification for {case}");
        println!("actual init custody closure: {case} PASS");
        return;
    }
    if args[2] == "foreground-cut" {
        let mut terminal = local_console::Terminal::new().unwrap();
        terminal.spawned();
        terminal.capture_worker(1, b"LOCAL READY boot=0123456789abcdef0123456789abcdef enrolled=1\n");
        terminal.startup_drained(true);
        queue(10, b"main\x11alternate\x13next");
        terminal.step(Console, Pipe(3));
        assert_eq!(serial(), b"mainalternatenext", "presenter controls reached the display stream");
        assert_eq!(FOREGROUND_CUTS.with(|cuts| cuts.borrow().clone()), [(true, 4), (false, 13)]);
        println!("actual init foreground relay: ordered boundaries PASS");
        return;
    }
    if args[2] == "prefix-expiry" {
        let mut terminal = local_console::Terminal::new().unwrap();
        terminal.spawned();
        NOW.with(|now| now.set(100));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1d"));
        terminal.step(Console, Pipe(3));
        assert!(queued(3).is_empty());
        terminal.capture_worker(1, b"SSH LISTENING port=22 authorized_keys=1 preauth_per_source=2\n");
        terminal.startup_drained(true);
        NOW.with(|now| now.set(1100));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1dr"));
        terminal.step(Console, Pipe(3));
        let mut expected = b"\x1dr".to_vec();
        assert_eq!(queued(3), expected, "stale prefix poisoned the next redraw");

        NOW.with(|now| now.set(3000));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1d"));
        terminal.step(Console, Pipe(3));
        NOW.with(|now| now.set(3999));
        INPUT.with(|q| q.borrow_mut().extend(b"r"));
        terminal.step(Console, Pipe(3));
        expected.extend_from_slice(b"\x1dr");
        assert_eq!(queued(3), expected, "valid fragmented redraw refused");

        NOW.with(|now| now.set(5000));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1d"));
        terminal.step(Console, Pipe(3));
        NOW.with(|now| now.set(6000));
        INPUT.with(|q| q.borrow_mut().extend(b"echo safe\n"));
        terminal.step(Console, Pipe(3));
        expected.extend_from_slice(b"echo safe\n");
        assert_eq!(queued(3), expected, "stale control byte reached shell input");
        println!("actual Terminal/Router/Relay: abandoned prefix expiry, fragmented redraw and fresh shell input PASS");
        return;
    }
    let mut terminal = if local { Some(local_console::Terminal::new().unwrap()) } else { None };
    unsafe { FSD_LOG_READERS = [1, 2]; }
    Console.write_str("ABSD KERNEL BOOT\nEXTERNAL OUTPUT BEGIN encoding=hex\n").unwrap();
    if let Some(t) = terminal.as_mut() {
        queue(t.writer(), b"LOCAL LOGIN FIXTURE\n");
        t.spawned();
        INPUT.with(|q| q.borrow_mut().extend(b"discarded-before-prompt\n"));
        t.step(Console, Pipe(3));
        assert!(queued(3).is_empty());
        assert!(!serial().windows(b"LOCAL LOGIN FIXTURE\n".len()).any(|w| w == b"LOCAL LOGIN FIXTURE\n"));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1dk"));
        t.step(Console, Pipe(3));
        assert!(String::from_utf8_lossy(&serial()).contains("kernel maintenance"));
        INPUT.with(|q| q.borrow_mut().extend(b"\x1dr")); t.step(Console, Pipe(3));
        assert!(queued(3).is_empty());
    }
    // Fragmented FSD publication, interleaved with other init records. The
    // actual line relay must withhold incomplete raw witnesses atomically.
    if args[2] == "partial" || args[2] == "write-failure" {
        queue(1, &fsd);
        FAIL_SERIAL.with(|v| v.set(args[2] == "write-failure"));
        assert!(external_worker_chunk(Console, terminal.as_mut(), &mut worker_output, 1, &worker, u64::MAX).is_err());
        assert!(!local_console::startup_capture_closed());
        assert!(queued(3).is_empty());
        std::fs::write(out.join("serial"), serial()).unwrap();
        println!("actual startup publication refusal: {} PASS", args[2]);
        return;
    }
    if args[2] == "network-race" { queue(1, &fsd); }
    else {
        for bytes in fsd.chunks(fsd_chunk) {
            queue(1, bytes); drain_fsd_logs(Console, u64::MAX).unwrap();
            Console.write_str("INIT FIXTURE interleaving\n").unwrap();
        }
        assert!(drain_fsd_logs(Console, u64::MAX).unwrap());
    }
    for bytes in worker.chunks(worker_chunk) {
        let idle = drain_fsd_logs(Console, u64::MAX).unwrap();
        if let Some(t) = terminal.as_mut() { external_worker_startup(Console, t, &mut worker_output, Pipe(3), idle).unwrap(); }
        external_worker_chunk(Console, terminal.as_mut(), &mut worker_output, 1, bytes, u64::MAX).unwrap();
    }
    let before_handoff = serial();
    if args[2] == "no-marker" {
        let t = terminal.as_mut().unwrap();
        external_worker_startup(Console, t, &mut worker_output, Pipe(3), drain_fsd_logs(Console, u64::MAX).unwrap()).unwrap();
        assert!(!local_console::startup_capture_closed());
        assert!(queued(3).is_empty());
        assert!(!serial().windows(b"LOCAL LOGIN FIXTURE\n".len()).any(|w| w == b"LOCAL LOGIN FIXTURE\n"));
        std::fs::write(out.join("serial"), serial()).unwrap();
        println!("no trusted marker: presentation stays held PASS");
        return;
    }
    if let Some(t) = terminal.as_mut() {
        // FSD data queued after the worker marker must precede UI handoff.
        queue(1, b"FSD queued before handoff\n");
        external_worker_startup(Console, t, &mut worker_output, Pipe(3), drain_fsd_logs(Console, u64::MAX).unwrap()).unwrap();
        assert!(!serial().windows(b"LOCAL LOGIN FIXTURE\n".len()).any(|w| w == b"LOCAL LOGIN FIXTURE\n"));
        external_worker_startup(Console, t, &mut worker_output, Pipe(3), drain_fsd_logs(Console, u64::MAX).unwrap()).unwrap();
        assert!(serial().windows(b"LOCAL LOGIN FIXTURE\n".len()).any(|w| w == b"LOCAL LOGIN FIXTURE\n"), "closed={} queue={:?} serial={}", local_console::startup_capture_closed(), queued(10), String::from_utf8_lossy(&serial()));
        INPUT.with(|q| q.borrow_mut().extend(b"after-prompt\n")); t.step(Console, Pipe(3));
        assert_eq!(queued(3), b"after-prompt\n");
        assert!(local_console::Terminal::new().is_err(), "never restart physical framing after a skipped range");
    }
    let after_handoff = serial();
    let runtime = b"worker-runtime\n";
    external_worker_chunk(Console, terminal.as_mut(), &mut worker_output, 0, runtime, u64::MAX).unwrap();
    queue(1, b"fsd-runtime\n"); drain_fsd_logs(Console, u64::MAX).unwrap();
    worker_output.finish().unwrap();
    let (offset, digest) = worker_output.position();
    external_output_end(Console, terminal.is_some(), offset, digest).unwrap();
    if local { assert_eq!(serial(), after_handoff); }
    else { assert!(String::from_utf8_lossy(&serial()).contains("EXTERNAL OUTPUT END")); }
    assert!(RETAINED.with(|v| v.borrow().ends_with(b"fsd-runtime\n")));
    std::fs::write(out.join("serial"), serial()).unwrap();
    std::fs::write(out.join("startup-prefix"), before_handoff).unwrap();
    println!("actual init relay, line publication, frame formatter and {} handoff PASS", args[2]);
}

// Kept after main because the worker-console fixture reuses the shared prefix.
fn inspection_cases(case: &str) {
    use absd_abi::{program, syscall::Outcome};

    let shutdown = Outcome::Exited(program::FSD_INSPECTION_SHUTDOWN_STATUS);
    if case == "inspection-end" {
        let reason = |status| pre_ready_hold_reason("worker", Some(i64::from(status)));
        assert!(reason(program::FSD_ENTRY_UNFENCED_STATUS).contains("earlier writes"));
        assert!(reason(program::FSD_ENTRY_STATE_REFUSED_STATUS).contains("recovery records"));
        for status in [program::FSD_ENTRY_UNFENCED_STATUS, program::FSD_ENTRY_STATE_REFUSED_STATUS] {
            assert!(reason(status).contains("Keep the disk offline"));
        }
        assert_eq!(reason(7), "worker");
        assert_eq!(inspection_end(Ok(()), Ok(shutdown)), Ok(InspectionEnd::Shutdown));
        assert_eq!(inspection_end(Ok(()), Ok(Outcome::Exited(0))), Ok(InspectionEnd::Exit));
        assert!(inspection_end(Err("relay"), Ok(shutdown)).is_err());
        assert!(inspection_end(Ok(()), Err(Error::Timeout)).is_err());
        for outcome in [Outcome::Exited(3), Outcome::Killed, Outcome::Faulted { vector: 14, address: 0, error: 0 }] {
            assert!(inspection_end(Ok(()), Ok(outcome)).is_err());
        }
        return;
    }
    if case == "inspection-shutdown" {
        assert_eq!(
            finish_inspection(Console, "fixture refusal", Ok(InspectionEnd::Shutdown)),
            program::INIT_INSPECTION_SHUTDOWN_STATUS,
        );
        assert_eq!(serial(), b"ABSD INSPECTION SHUTDOWN: Starting orderly power-off.\n");
        return;
    }
    let notice = match case {
        "inspection-exit" => Some(INSPECTION_EXIT),
        "inspection-refused" | "inspection-unprinted-shutdown" => Some(INSPECTION_REFUSED),
        "diagnostics-hold" => None,
        _ => unreachable!(),
    };
    INPUT.with(|input| input.borrow_mut().extend(b"shutdown\r\x1drshutdown\r"));
    HOLD_READS_LEFT.with(|left| left.set(Some(1)));
    SNAPSHOT_ENABLED.with(|enabled| enabled.set(true));
    const REFUSED: &str = "BLOCK PARTITION REFUSED fixture inventory";
    if case == "diagnostics-hold" {
        SNAPSHOT_TEXT.with(|text| text.set(REFUSED));
    }
    if case == "inspection-unprinted-shutdown" {
        FAIL_SERIAL.with(|fail| fail.set(true));
    }
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let end = std::panic::catch_unwind(|| {
        let result = match case {
            "inspection-exit" => Ok(InspectionEnd::Exit),
            "inspection-refused" => Err("relay"),
            "inspection-unprinted-shutdown" => Ok(InspectionEnd::Shutdown),
            _ => local_console::hold(Console, "fixture refusal", None),
        };
        finish_inspection(Console, "fixture refusal", result)
    });
    std::panic::set_hook(hook);
    assert!(end.unwrap_err().is::<HoldObserved>());
    let output = String::from_utf8(serial()).unwrap();
    // The managed screen moves down on LF without returning to column zero.
    // `write_diagnostic` snapshots use the kernel's own line discipline.
    // The log goes to serial there, except what stopped the disk.
    let problem = format!("Disk problem: {REFUSED}\r\n");
    assert_eq!(output.matches(&problem).count(), usize::from(case == "diagnostics-hold"), "{output:?}");
    let shown = output.split("[seq=").next().unwrap();
    assert!(!shown.replace("\r\n", "").contains('\n'), "bare LF on the screen: {shown:?}");
    let output = output.replace("\r\n", "\n");
    let snapshot = SNAPSHOT_READS.with(Cell::get);
    assert_eq!(snapshot > 0, notice.is_none());
    if case == "inspection-unprinted-shutdown" {
        assert!(output.is_empty(), "{output}");
    } else if let Some(notice) = notice {
        assert!(output.ends_with(notice), "{output}");
        assert!(output.contains("Press Ctrl-] k to view kernel diagnostics."), "{output}");
        if case == "inspection-exit" {
            assert!(output.contains("The computer is still on but can do nothing more."), "{output}");
            assert!(
                output.contains("hold the power button until the computer switches off, then press the power button again."),
                "{output}"
            );
            // A deliberate exit is not a failure: no service-failure lines.
            assert!(!output.contains("service failure"), "{output}");
            assert!(!output.contains("Restart the computer to bring them back."), "{output}");
        } else {
            assert!(output.contains("ABSD LOCAL MAINTENANCE: service failure: fixture refusal"), "{output}");
            assert!(!output.contains("Power-off refused."), "{output}");
        }
    }
    assert_eq!(output.contains("Restart the computer to bring them back"), notice.is_none(), "{output}");
    assert!(!output.contains("Starting orderly power-off"), "{output}");
}
