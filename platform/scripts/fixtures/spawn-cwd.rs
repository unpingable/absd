#![allow(dead_code)]
extern crate alloc;
#[path = "@ROOT@/fsd/tests/common/mod.rs"]
mod common;
#[path = "@ROOT@/runtime/src/fsd.rs"]
mod fsd;
#[path = "@ROOT@/runtime/src/wire_kind.rs"]
mod wire_kind;
#[path = "@ROOT@/runtime/src/fsd_escrow.rs"]
mod fsd_escrow;
fn sim_enter() {}
fn sleep_ticks(_: u64) {}
fn sim_exit() {}
use absd_fs::Fs;
use absd_fsd::log as logfile;
use absd_fsd::recovery;
use absd_fsd::{
    CONTROL, PipeState, Server,
    proto::{self, Frame, Mount, op},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
static CLOCK: AtomicU64 = AtomicU64::new(1);
fn ticks() -> u64 {
    CLOCK.fetch_add(1, Ordering::Relaxed)
}
struct Backend {
    server: Server<common::Disk>,
    requests: BTreeMap<usize, Vec<u8>>,
    replies: BTreeMap<usize, VecDeque<u8>>,
    ops: Vec<(usize, u8)>,
    mode: &'static str,
    stat_pending: Option<usize>,
    local: Option<Fs<common::Disk>>,
}
static RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
thread_local! {static BACKEND:RefCell<Option<Backend>>=const{RefCell::new(None)};}
fn channel(handle: u64) -> usize {
    (handle as usize - 101) / 2
}
fn quiet(_: usize) -> Option<PipeState> {
    Some(PipeState {
        request_writers: 1,
        reply_readers: 1,
        ..Default::default()
    })
}
fn request(handle: u64, bytes: &[u8]) -> Result<usize, i64> {
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        let at = channel(handle);
        let pending = b.requests.entry(at).or_default();
        pending.extend_from_slice(bytes);
        if pending.len() < proto::HEADER {
            return Ok(bytes.len());
        }
        let (len, seq) = proto::parse_header(pending).unwrap();
        if pending.len() < proto::HEADER + len + proto::TRAILER {
            return Ok(bytes.len());
        }
        let frame = std::mem::take(pending);
        let opcode = frame[proto::HEADER];
        b.ops.push((at, opcode));
        b.stat_pending = (opcode == op::STAT).then_some(at);
        let mut reply = if b.mode == "denied" && opcode == op::STAT {
            Frame::reply(-13).finish()
        } else {
            b.server.dispatch(
                at,
                &frame[proto::HEADER..proto::HEADER + len],
                &quiet,
                ticks(),
            )
        };
        if b.mode == "positive-status" && opcode == op::STAT {
            reply[proto::HEADER..proto::HEADER + 8].copy_from_slice(&1i64.to_le_bytes());
        }
        proto::stamp_seq(&mut reply, seq);
        if b.mode == "stale" && opcode == op::STAT {
            let mut old = Frame::reply(-2).finish();
            proto::stamp_seq(&mut old, seq - 1);
            b.replies.entry(at).or_default().extend(old);
        }
        b.replies.entry(at).or_default().extend(reply);
        Ok(bytes.len())
    })
}
fn write_within(handle: u64, bytes: &[u8], budget: u64) -> Result<usize, i64> {
    assert!((1..=60_000).contains(&budget));
    request(handle, bytes)
}
fn read_within(handle: u64, bytes: &mut [u8], budget: u64) -> Result<usize, i64> {
    assert!((1..=60_000).contains(&budget));
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        let at = channel(handle);
        if b.mode == "stall" && b.stat_pending == Some(at) {
            CLOCK.fetch_add(budget, Ordering::Relaxed);
            return Err(-110);
        }
        let reply = b.replies.entry(at).or_default();
        let n = bytes.len().min(reply.len()).min(13);
        for byte in &mut bytes[..n] {
            *byte = reply.pop_front().unwrap()
        }
        Ok(n)
    })
}
unsafe fn syscall3(number: u64, handle: u64, address: u64, length: u64) -> i64 {
    match number {
        1 => request(handle, unsafe {
            std::slice::from_raw_parts(address as *const u8, length as usize)
        })
        .map(|n| n as i64)
        .unwrap_or_else(|e| e),
        15 => {
            let bytes =
                unsafe { std::slice::from_raw_parts_mut(address as *mut u8, length as usize) };
            read_within(handle, bytes, 1000)
                .map(|n| n as i64)
                .unwrap_or_else(|e| e)
        }
        21 => {
            let [address, transfer_length, budget] = unsafe { core::ptr::read(address as *const [u64; 3]) };
            if length == 1 {
                let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, transfer_length as usize) };
                write_within(handle, bytes, budget)
            } else {
                let bytes = unsafe { std::slice::from_raw_parts_mut(address as *mut u8, transfer_length as usize) };
                read_within(handle, bytes, budget)
            }
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
        }
        36 => {
            let data = unsafe { &mut *(address as *mut [u64; 4]) };
            let n = BACKEND.with_borrow(|s| {
                s.as_ref()
                    .unwrap()
                    .replies
                    .get(&channel(handle))
                    .map_or(0, |q| q.len())
            });
            *data = [n as u64, 1024, 1, 1];
            0
        }
        4 => 7,
        9 => 0,
        13 => 90,
        // A child holding a lent channel is still running while RUNNING.
        19 => {
            unsafe { (*(address as *mut [u64; 4]))[3] = if RUNNING.load(Ordering::Relaxed) { 1 } else { 2 } };
            0
        }
        _ => panic!("unexpected syscall {number}"),
    }
}
unsafe fn __absd_std_stderr_write(_: *const u8, _: usize) -> isize {
    panic!("unexpected startup stderr")
}
fn __absd_std_exit(_: i32) -> ! {
    panic!("unexpected startup exit")
}
mod cwd {
    pub fn get() -> &'static [u8] {
        b"/"
    }
}
mod storage {
    use crate::wire_kind::WireKind;
    use absd_fs::{Error, Fs, Kind};
    @ERRNO@
    fn with_fs<T>(
        f: impl FnOnce(&mut Fs<super::common::Disk>) -> Result<T, i64>,
    ) -> Option<Result<T, i64>> {
        super::BACKEND.with_borrow_mut(|s| s.as_mut().unwrap().local.as_mut().map(f))
    }
    @STAT@
}
@NOTDIR@
@VALIDATE@
pub struct RawSpawn {
    cwd_length: usize,
}
mod session {
    pub struct ChildEnds;
    pub fn take_next() -> Option<ChildEnds> {
        None
    }
}
mod terminal {
    pub struct Child;
    pub fn take_next() -> Option<Child> {
        None
    }
}
mod foreground {
    pub struct ChildEnds;
    pub fn take_next() -> Option<ChildEnds> {
        None
    }
}
mod netchan {
    pub struct ChildEnds;
    pub fn take_next() -> Option<ChildEnds> {
        None
    }
}
mod graphics {
    pub fn take_next_display() -> Option<(u64, u32)> {
        None
    }
}
unsafe fn spawn(
    _: &RawSpawn,
    _: Option<&mut session::ChildEnds>,
    _: Option<&mut terminal::Child>,
    _: Option<&mut foreground::ChildEnds>,
    _: Option<&mut netchan::ChildEnds>,
    _: (Option<(u64, u32)>, u64),
    _: u64,
) -> Result<[u64; 5], i64> {
    Err(-2)
}
// This fixture exercises the legacy cwd path; accounted admission has its
// own actual construction controls.
fn take_child_flags() -> u64 { 0 }
mod construction {
    pub fn admit() -> Result<(), i64> { Ok(()) }
    pub fn refused() {}
}
// #234: no resumable construction exists in this host fixture.
fn resumable_outstanding() -> bool { false }
@WRAPPER@
@DIAGNOSTICS@
fn diagnostics_handle() -> u64 { 0 }

fn prepare(directory: &[u8], explicit: bool) -> Result<fsd::Plan, i64> {
    let child_cwd = directory;
    let request = RawSpawn {
        cwd_length: usize::from(explicit),
    };
    let accounted_plan: Option<fsd::Plan> = None;
    // As the spawn wrapper does, a refusal spends the one-shot policy.
    let checked = (|| -> Result<(), i64> {
    @CWDCHECK@
        Ok(())
    })();
    if let Err(code) = checked {
        fsd::cancel_next_child();
        return Err(code);
    }
    @PREPARE@
    Ok(plan)
}
@SESSION@
fn dispatch(at: usize, frame: Vec<u8>) -> i64 {
    let (len, _) = proto::parse_header(&frame).unwrap();
    BACKEND.with_borrow_mut(|s| {
        let r = s.as_mut().unwrap().server.dispatch(
            at,
            &frame[proto::HEADER..proto::HEADER + len],
            &quiet,
            ticks(),
        );
        i64::from_le_bytes(r[proto::HEADER..proto::HEADER + 8].try_into().unwrap())
    })
}
fn setup(own_session: bool, spares: bool) {
    let disk = common::image();
    let fs = Fs::mount(disk, true).unwrap();
    @CONTROL@
    BACKEND.with_borrow_mut(|s| {
        *s = Some(Backend {
            server: Server::new(fs, 18, control),
            requests: BTreeMap::new(),
            replies: BTreeMap::new(),
            ops: Vec::new(),
            mode: "happy",
            stat_pending: None,
            local: None,
        })
    });
    assert_eq!(
        dispatch(
            CONTROL,
            Frame::request(op::BIND)
                .u8(1)
                .u8(2)
                .u8(2)
                .u8(3)
                .mounts(&session_mounts(1))
                .finish()
        ),
        0
    );
    let channels = if own_session {
        if spares {
            vec![(103, 104), (105, 106), (107, 108)]
        } else {
            vec![(103, 104)]
        }
    } else {
        vec![(101, 102), (103, 104), (105, 106), (107, 108)]
    };
    fsd::install(&channels);
    // Complete real protocol admission before exercising the cwd-only
    // 1000-tick assertions; ordinary clients have already passed CRT here.
    fsd::check_server_within(0, false, 1000).expect("fixture VERSION admission");
    fsd::set_default_child(fsd::ChildFs::None);
}
fn slot() {
    fsd::set_next_child(fsd::ChildFs::Slot {
        own: 1,
        spares: vec![2, 3],
    })
}
fn mode(m: &'static str) {
    BACKEND.with_borrow_mut(|s| s.as_mut().unwrap().mode = m)
}
fn derives() -> usize {
    BACKEND.with_borrow(|s| s.as_ref().unwrap().ops.iter().filter(|(_, op)| *op == op::DERIVE).count())
}
fn underives() -> usize {
    BACKEND.with_borrow(|s| {
        s.as_ref()
            .unwrap()
            .ops
            .iter()
            .filter(|(_, op)| *op == op::UNDERIVE)
            .count()
    })
}
mod absd_runtime {
    pub mod fsd {
        pub enum ChildFs {
            SpareOnly,
            Inherit,
            ReadOnly,
            None,
            Mounts(Vec<absd_fsd::proto::Mount>),
        }
        pub fn set_next_child(_: ChildFs) {}
    }
}
use absd_runtime::fsd::ChildFs;
enum Authority {
    Shell,
    ReadOnly,
    None,
    Mounts(Vec<(String, bool)>),
}
struct Stage {
    program: String,
    args: Vec<String>,
    cwd: String,
    env: Vec<(String, String)>,
    authority: Authority,
}
struct Command {
    cwd: Option<String>,
}
impl Command {
    fn new(_: &String) -> Self {
        Self { cwd: None }
    }
    fn args(&mut self, _: &Vec<String>) -> &mut Self {
        self
    }
    fn current_dir(&mut self, path: &String) -> &mut Self {
        self.cwd = Some(path.clone());
        self
    }
    fn env_clear(&mut self) -> &mut Self {
        self
    }
    fn envs(&mut self, _: Vec<(String, String)>) -> &mut Self {
        self
    }
}
fn access_stage(mounts: Vec<Mount>, cwd: &str) -> Stage {
    Stage {
        program: "/bin/access".into(),
        args: vec!["show".into()],
        cwd: cwd.into(),
        env: Vec::new(),
        authority: Authority::Mounts(
            mounts
                .into_iter()
                .map(|mount| (String::from_utf8(mount.path).unwrap(), mount.writable))
                .collect(),
        ),
    }
}
fn shell_command_cwd(stage: Stage) -> Option<String> {
    let copying = false;
    @SH_COMMAND@
    command.cwd
}
fn accounted_cwd(mounts: Vec<Mount>, cwd: Option<&[u8]>) -> Option<Vec<u8>> {
    fsd::install(&[(101, 102)]);
    fsd::enable_private_channel().unwrap();
    fsd::set_next_child(fsd::ChildFs::Mounts(mounts.clone()));
    let plan = fsd::plan_accounted_child(false, cwd).unwrap();
    let fsd::Plan::Escrow(selection) = &plan else {
        panic!("accounted access run did not select escrow")
    };
    let frame = fsd::reserve_frame(99, selection).unwrap().finish();
    assert!(proto::verify(&frame));
    let (request, _) = absd_fsd::lease_request::ReserveRequest::decode(
        &frame[proto::HEADER..frame.len() - proto::TRAILER],
    )
    .unwrap();
    assert_eq!(request.policy, absd_fsd::lease_request::Policy::Mounts(mounts));
    request.cwd
}
fn access_cwd_cases() -> [(&'static str, Vec<Mount>, &'static [u8], Option<Vec<u8>>); 3] {
    let cases = [
        ("hide root", Vec::new(), b"/".as_slice(), None),
        ("hide current cwd", vec![Mount::new(b"/bin", false)], b"/home/operator".as_slice(), None),
        ("visible cwd", vec![Mount::new(b"/home/operator", false)], b"/home/operator".as_slice(), Some(b"/home/operator".as_slice())),
    ];
    cases.map(|(name, mounts, cwd, expected)| {
        let decision = shell_command_cwd(access_stage(mounts.clone(), std::str::from_utf8(cwd).unwrap())).map(String::into_bytes);
        assert_eq!(decision.as_deref(), expected, "{name}: incorrect access run cwd selection");
        (name, mounts, cwd, decision)
    })
}
fn main() {
    if std::env::args().any(|arg| arg == "--accounted-access-cwd") {
        for (name, mounts, _cwd, decision) in access_cwd_cases() {
            assert_eq!(accounted_cwd(mounts, decision.as_deref()), decision, "{name} accounted cwd");
        }
        println!("accounted access run hidden and visible cwd controls pass");
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--accounted-access-cwd")
        .status()
        .unwrap();
    assert!(status.success(), "accounted access cwd fixture failed");
    let [root, current, visible] = access_cwd_cases();
    for (name, mounts, cwd, decision) in [root, current] {
        setup(true, true);
        fsd::set_default_child(fsd::ChildFs::SpareOnly);
        fsd::set_next_child(fsd::ChildFs::Mounts(mounts.clone()));
        let plan = prepare(cwd, decision.is_some()).unwrap_or_else(|error| panic!("{name} legacy spawn: {error}"));
        assert!(matches!(plan, fsd::Plan::Spare(_)), "{name} legacy spawn did not derive the narrowed view");
        fsd::child_failed(&plan);
        setup(true, true);
        fsd::set_default_child(fsd::ChildFs::SpareOnly);
        fsd::set_next_child(fsd::ChildFs::Mounts(mounts));
        assert_eq!(prepare(cwd, true).err(), Some(-2), "{name} explicit cwd validation was omitted");
    }
    let (_, visible_mounts, visible_cwd, visible_decision) = visible;
    setup(true, true);
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    fsd::set_next_child(fsd::ChildFs::Mounts(visible_mounts));
    let plan = prepare(visible_cwd, visible_decision.is_some()).unwrap();
    assert!(matches!(plan, fsd::Plan::Spare(_)));
    fsd::child_failed(&plan);
    println!("legacy access run hidden and visible cwd controls pass; explicit hidden cwd still refuses");
    setup(false, true);
    // The staging mounts expose their ancestors, but no sibling subtree.
    assert!(fsd::stat(b"/home/operator").is_ok());
    assert_eq!(
        fsd::stat(b"/home/operator/cports"),
        Err(-2),
        "parent CONTROL must stay narrow"
    );
    slot();
    let p = prepare(b"/home/operator/cports", true).expect("actual delegated home must start shell");
    assert!(matches!(p, fsd::Plan::Slot(_)));
    fsd::child_failed(&p);
    assert_eq!(underives(), 0, "caller owns Slot RELEASE");
    assert_eq!(
        dispatch(
            1,
            Frame::request(op::STAT).bytes(b"/home/operator/cports").finish()
        ),
        0
    );
    assert_eq!(
        dispatch(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    assert_ne!(
        dispatch(
            1,
            Frame::request(op::STAT).bytes(b"/home/operator/cports").finish()
        ),
        0
    );
    println!("Slot home succeeds; parent unchanged; caller RELEASE retained");
    for (path, error) in [
        (b"/ssh".as_slice(), -2),
        (b"/etc/motd", SPAWN_NOT_A_DIRECTORY),
        (b"/home/operator/missing", -2),
    ] {
        setup(false, true);
        slot();
        assert_eq!(prepare(path, true).err(), Some(error));
        assert_eq!(underives(), 0);
        assert_eq!(
            dispatch(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
            0
        );
    }
    println!("hidden/non-directory/missing explicit cwd refuse with caller cleanup");
    for (m, expected) in [
        ("stale", None),
        ("denied", Some(-13)),
        ("positive-status", Some(-5)),
        ("stall", Some(-110)),
    ] {
        setup(false, true);
        slot();
        mode(m);
        let begin = ticks();
        let got = prepare(b"/home/operator", true);
        assert_eq!(got.err(), expected);
        assert!(ticks() - begin <= 1020);
        assert_eq!(underives(), 0);
        mode("happy");
        assert_eq!(
            dispatch(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
            0
        );
    }
    println!("sequenced stale reply skipped; refusal and bounded timeout preserve Slot ownership");
    setup(false, true);
    mode("positive-status");
    assert!(fsd::stat(b"/").is_ok(), "legacy STAT acceptance changed");
    println!("new cwd boundary rejects positive STAT code; legacy STAT unchanged");
    setup(true, true);
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    let p = prepare(b"/home/operator", true).unwrap();
    assert!(matches!(p, fsd::Plan::Spare(_)));
    fsd::child_failed(&p);
    assert_eq!((derives(), underives()), (1, 1));
    // A refused cwd is asked on the own channel before any DERIVE: no
    // Derived event, nothing to UNDERIVE.
    assert_eq!(prepare(b"/home/operator/missing", true).err(), Some(-2));
    mode("denied");
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-13));
    mode("happy");
    // A mount list is applied as the server will apply it to the spare.
    fsd::set_next_child(fsd::ChildFs::Mounts(vec![Mount::new(b"/bin", false)]));
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-2));
    assert_eq!((derives(), underives()), (1, 1));
    fsd::set_next_child(fsd::ChildFs::Mounts(vec![Mount::new(b"/home/operator", true)]));
    let p = prepare(b"/home/operator", true).unwrap();
    assert!(matches!(p, fsd::Plan::Spare(_)));
    fsd::child_failed(&p);
    assert_eq!((derives(), underives()), (2, 2));
    // A stalled STAT fences the channel it was asked on; still no DERIVE.
    mode("stall");
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-110));
    mode("happy");
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-116));
    assert_eq!((derives(), underives()), (2, 2));
    setup(true, true);
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    let p = prepare(b"/home/operator", true).unwrap();
    fsd::child_failed(&p);
    assert_eq!(underives(), 1);
    println!("refused Spare cwd derives nothing; mount list filters; fenced channel refuses; fresh startup works");
    // The cwd STAT on the own channel waits as long as an ordinary request
    // and fences no more: a stall costs the parent what any request's would.
    setup(true, true);
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    mode("stall");
    let begin = ticks();
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-110));
    let cwd_wait = ticks() - begin;
    mode("happy");
    let after_cwd = fsd::stat(b"/home/operator").err();
    setup(true, true);
    mode("stall");
    let begin = ticks();
    assert_eq!(fsd::stat(b"/home/operator").err(), Some(-110));
    let ordinary_wait = ticks() - begin;
    mode("happy");
    let after_ordinary = fsd::stat(b"/home/operator").err();
    assert!(cwd_wait + 20 >= ordinary_wait && ordinary_wait + 20 >= cwd_wait, "cwd {cwd_wait} ticks, ordinary {ordinary_wait}");
    assert_eq!(after_cwd, after_ordinary, "a cwd stall must leave the parent as an ordinary stall does");
    println!("own-channel cwd stall: ordinary budget, ordinary aftermath");
    // Own lent to a running child, a spare free: the parent never talks on
    // the child's channel. DERIVE travels on it too, so the spawn is refused
    // as the plan alone would refuse it, whatever the cwd.
    setup(true, true);
    let own = fsd::channels()[0];
    RUNNING.store(true, Ordering::Relaxed);
    fsd::child_started(&fsd::Plan::Lend(own), 777);
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    let own_ops = || BACKEND.with_borrow(|s| s.as_ref().unwrap().ops.iter().filter(|(at, _)| *at == 1).count());
    let before = own_ops();
    let present = prepare(b"/home/operator", true).err();
    let missing = prepare(b"/home/operator/missing", true).err();
    fsd::set_default_child(fsd::ChildFs::SpareOnly);
    let planned = fsd::plan_child().err();
    RUNNING.store(false, Ordering::Relaxed);
    assert_eq!(own_ops(), before, "a request on the lent own channel would share the child's reply pipe");
    assert_eq!((present, missing, planned), (Some(-11), Some(-11), Some(-11)));
    println!("lent own channel: refused as the plan would be, nothing sent on the child's channel");
    setup(true, false);
    fsd::set_default_child(fsd::ChildFs::Inherit);
    let p = prepare(b"/home/operator", true).unwrap();
    assert!(matches!(p, fsd::Plan::Lend(_)));
    fsd::child_failed(&p);
    assert_eq!(underives(), 0);
    println!("Lend uses its existing view without UNDERIVE");
    setup(false, true);
    let before = BACKEND.with_borrow(|s| s.as_ref().unwrap().ops.len());
    assert!(matches!(
        prepare(b"/home/operator", false).unwrap(),
        fsd::Plan::NoFs
    ));
    assert_eq!(
        BACKEND.with_borrow(|s| s.as_ref().unwrap().ops.len()),
        before
    );
    assert!(matches!(prepare(b"/", true).unwrap(), fsd::Plan::NoFs));
    assert_eq!(prepare(b"/home/operator/cports", true).err(), Some(-2));
    println!("NoFs inherited label unchanged; legacy explicit fallback grants no filesystem");
    fsd::install(&[]);
    fsd::set_default_child(fsd::ChildFs::Inherit);
    assert!(matches!(prepare(b"/", true).unwrap(), fsd::Plan::None));
    assert_eq!(prepare(b"/home/operator", true).err(), Some(-2));
    let local = Fs::mount(common::image(), false).unwrap();
    BACKEND.with_borrow_mut(|s| s.as_mut().unwrap().local = Some(local));
    assert!(matches!(
        prepare(b"/home/operator", true).unwrap(),
        fsd::Plan::None
    ));
    println!("None preserves root-without-FS and actual local-FS validation");
    setup(false, true);
    slot();
    let request = RawSpawn { cwd_length: 0 };
    let mut ends = [0; 5];
    assert_eq!(
        unsafe { __absd_std_process_spawn_image(&request, &mut ends) },
        -2
    );
    assert!(matches!(fsd::plan_child().unwrap(), fsd::Plan::NoFs));
    println!("actual spawn wrapper spends one-shot policy on pre-plan failure");
}
