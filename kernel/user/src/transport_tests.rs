//! Drive init's real watch and private pipes. Only the syscall surface is
//! simulated. No logger or other reader can provide an acknowledgement.
#![allow(dead_code)]
use crate::{Child, LineBuffer, SpawnHandleCopy};
use core::fmt::Write;
use std::{
    cell::RefCell,
    collections::{BTreeMap, VecDeque},
    string::String,
    vec::Vec,
};
#[path = "service_control.rs"]
mod service_control;
#[path = "transport.rs"]
mod transport;
mod absd_user {
    pub use crate::{broker, ssh_bridge, ssh_supervisor};
    pub fn boot_id() -> Result<[u8; 16], ()> {
        Ok([1; 16])
    }
}
#[derive(Default)]
struct World {
    now: u64,
    pipes: BTreeMap<u64, VecDeque<u8>>,
    spawned: Vec<[u64; 5]>,
    #[cfg(feature = "fault-qualification")]
    killed: Vec<u64>,
    serial: String,
    framed: Vec<String>,
    /// The kernel's bootstrap admission gate has closed (ready record read).
    closed: bool,
    /// The kernel's replacement rule, shared with frame_admission.rs.
    admission: absd_abi::program::TransportReplacement,
    /// Reserved spawns the admission rule refused.
    refused: u64,
}
std::thread_local! {static WORLD: RefCell<World>=RefCell::default();}
fn world<T>(f: impl FnOnce(&mut World) -> T) -> T {
    WORLD.with(|w| f(&mut w.borrow_mut()))
}
#[derive(Clone, Copy)]
struct Console;
impl Console {
    fn write_str(mut self, s: &str) -> core::fmt::Result {
        Write::write_str(&mut self, s)
    }
}
impl Write for Console {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        world(|w| w.serial.push_str(s));
        Ok(())
    }
}
#[cfg(feature = "fault-qualification")]
use crate::Outcome;

#[cfg(feature = "fault-qualification")]
fn line_of(text: &str) -> LineBuffer {
    let mut line = LineBuffer::new();
    writeln!(line, "{text}").unwrap();
    line
}

fn external_line(console: Console, line: &LineBuffer) -> core::fmt::Result {
    let text = core::str::from_utf8(line.as_bytes()).unwrap();
    world(|w| w.framed.push(text.into()));
    console.write_str(text)
}
fn service_record(_: Console, _: u64, _: u64, _: u64, _: &[u8]) {}
fn time() -> u64 {
    world(|w| w.now)
}
fn getpid() -> u64 {
    1
}
const EXTERNAL_READER_PRESENT: bool = false;
const SERVED_RECOVERY_STOP_TICKS: u64 = 1000;
static mut FSD_SERVER_PID: u64 = 4;
static mut FSD_SERVER_HANDLE: u64 = 5;
static mut SERVED_WORKER_HANDLE: u64 = 6;
fn served() -> bool {
    true
}
fn fsd_boot() -> bool {
    true
}
fn worker_nic() -> u64 {
    1
}
fn frame_budget(_: Option<&str>, n: u64) -> u64 {
    n
}
fn close(_: u64) -> Result<(), ()> {
    Ok(())
}
fn kill(_child: Child) -> Result<(), ()> {
    #[cfg(feature = "fault-qualification")]
    world(|w| w.killed.push(_child.raw()));
    Ok(())
}
fn wait_timeout(_: Option<Child>, _: u64) -> Result<(), ()> {
    Ok(())
}
struct Info {
    pid: u64,
}
fn info(c: Option<Child>) -> Result<Info, ()> {
    Ok(Info {
        pid: c.unwrap().raw() + 100,
    })
}
/// The reserved spawn under the kernel's real admission rule: any during
/// bootstrap, then only the exact replacement of a settled, reaped served
/// transport (absd_abi::program::TransportReplacement, as the kernel's
/// BootstrapAdmission applies it).
fn spawn_served_reserved(
    _: Console,
    _: &str,
    frames: u64,
    p: u64,
    c: &[SpawnHandleCopy],
) -> Result<Child, ()> {
    let program = p & absd_abi::syscall::SPAWN_PROGRAM_MASK;
    if !world(|w| !w.closed || w.admission.permits(program, frames)) {
        world(|w| w.refused += 1);
        return Err(());
    }
    let child = spawn_many_copy(p, c)?;
    world(|w| w.admission.constructed(program, child.raw() + 100, frames));
    Ok(child)
}
/// A fresh boot: the gate is open until the worker's ready record.
fn boot() {
    world(|w| {
        w.closed = false;
        w.admission = Default::default();
    })
}
/// transport.rs keeps its state in process-wide statics: one test at a time.
static TRANSPORT: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn ready() {
    world(|w| w.closed = true)
}
/// Init's exact wait of `pid`: the kernel settles the child (its reservation
/// already retired) before init learns of it.
fn reap(pid: u64) -> bool {
    world(|w| w.admission.reaped(pid, true));
    transport::reaped(
        Console,
        pid,
        #[cfg(feature = "fault-qualification")]
        Outcome::Killed,
    )
}
fn spawn_many_copy(_: u64, c: &[SpawnHandleCopy]) -> Result<Child, ()> {
    world(|w| {
        w.spawned.push(core::array::from_fn(|i| c[i].source));
        Ok(Child::from_raw(w.spawned.len() as u64 + 5))
    })
}
fn split_pipe(_: Console) -> Result<(u64, u64), &'static str> {
    world(|w| {
        let h = w.pipes.len() as u64 + 10;
        w.pipes.insert(h, VecDeque::new());
        Ok((h, h))
    })
}
struct Cell(u64);
impl Cell {
    fn create(_: u64) -> Result<Self, ()> {
        Ok(Self(split_pipe(Console).unwrap().0))
    }
    fn from_raw(h: u64) -> Self {
        Self(h)
    }
    fn raw(&self) -> u64 {
        self.0
    }
    fn read(&self) -> Result<(u64, u64), ()> {
        Ok((3, 3))
    }
    fn transition(&self, _: u64, _: u64) -> Result<(), ()> {
        Ok(())
    }
}
struct Pipe(u64);
impl Pipe {
    fn from_raw(h: u64) -> Self {
        Self(h)
    }
    fn info(&self) -> Result<absd_abi::syscall::PipeInfo, ()> {
        world(|w| {
            let n = w.pipes.get(&self.0).ok_or(())?.len() as u64;
            Ok(absd_abi::syscall::PipeInfo {
                available: n,
                space: 1024 - n,
                readers: 1,
                writers: 1,
            })
        })
    }
    fn write_all(&self, b: &[u8]) -> Result<(), ()> {
        world(|w| w.pipes.get_mut(&self.0).unwrap().extend(b));
        Ok(())
    }
    fn write_timeout(&self, b: &[u8], _: u64) -> Result<usize, ()> {
        self.write_all(b)?;
        Ok(b.len())
    }
    fn read_timeout(&self, b: &mut [u8], _: u64) -> Result<usize, ()> {
        world(|w| {
            let q = w.pipes.get_mut(&self.0).unwrap();
            let n = b.len().min(q.len());
            for x in &mut b[..n] {
                *x = q.pop_front().unwrap()
            }
            Ok(n)
        })
    }
}

#[test]
fn relay_wait_excludes_backlogged_and_retired_inputs() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    boot();
    let pair = transport::connect(Console).unwrap();
    let inputs = transport::idle_inputs().unwrap();
    assert_eq!(inputs[0], pair.0);
    assert_ne!(inputs[0], inputs[1]);
    assert!(!transport::skip_empty(u64::MAX));
    for h in inputs {
        let pipe = Pipe(h);
        pipe.write_all(&[1]).unwrap();
        assert_eq!(transport::idle_inputs(), None);
        assert_eq!(pipe.read_timeout(&mut [0], 1), Ok(1));
        assert_eq!(transport::idle_inputs(), Some(inputs));
    }
    transport::finish(Console).unwrap();
    assert_eq!(transport::idle_inputs(), None);
}

#[test]
fn real_watch_publishes_after_listener_and_rechecks_local_repair() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let input = Pipe(pair.0);
    let out = Pipe(pair.1);
    let next = |kind| {
        let mut b = [0; SIZE];
        loop {
            assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
            let (tag, k, data) = Tag::decode(&b).unwrap();
            if k == kind {
                return (tag, data.to_vec());
            }
        }
    };
    let mut w = transport::Watch::new().unwrap();
    let history = |w: &transport::Watch| {
        let mut text = String::new();
        w.describe(true, &mut text);
        text
    };
    w.poll(Console).unwrap();
    let (old, _) = next(OFFER);
    assert_eq!(out.info().unwrap().available, 0);
    input.write_all(&old.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    next(PUBLISH);
    assert!(!reap(old.pid + 1));
    assert!(reap(old.pid));
    w.poll(Console).unwrap();
    world(|w| {
        assert!(w.serial.contains("SSH TRANSPORT OFFLINE reaped\n"));
        assert!(
            w.serial
                .contains("SSH stopped. Remote session cleanup is pending.")
        );
    });
    assert!(history(&w).contains("cleanup_pending"));
    assert!(!history(&w).contains("ended="));
    input
        .write_all(&old.encode(FENCED, &2u64.to_le_bytes()))
        .unwrap();
    input.write_all(&old.encode(SEALED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(!history(&w).contains("ended="));
    input.write_all(&old.encode(PROCESSES, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(history(&w).contains("ended=2"));
    world(|w| w.now = 1000);
    w.poll(Console).unwrap();
    let (_, stale) = next(CHECK);
    let mut r = service_control::Request {
        id: 9,
        action: service_control::Action::Stop,
        session: 0,
        service: 1,
        generation: 1,
        pid: old.pid,
    };
    world(|w| w.serial.clear());
    w.change(&r).unwrap();
    w.poll(Console).unwrap();
    world(|w| assert!(w.serial.is_empty(), "{}", w.serial));
    r.action = service_control::Action::Start;
    r.id = 10;
    w.change(&r).unwrap();
    w.poll(Console).unwrap();
    let (_, fresh) = next(CHECK);
    input.write_all(&old.encode(ADMIT, &stale)).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(transport::pid(), 0);
    input.write_all(&old.encode(ADMIT, &fresh)).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    let (new, _) = next(OFFER);
    assert_eq!(new.generation, 2);
    world(|w| assert!(w.spawned[0].iter().all(|h| !w.spawned[1].contains(h))));
    input.write_all(&old.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(out.info().unwrap().available, 0);
    // A current tag alone cannot publish a listener.
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(!history(&w).contains("listener=yes"));
    assert_eq!(out.info().unwrap().available, 0, "early availability");
    input.write_all(&new.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    next(PUBLISH);
    assert!(!history(&w).contains("listener=yes"));
    let announcement = std::format!(
        "SSH TRANSPORT LISTENING generation={} pid={}\n",
        new.generation,
        new.pid
    );
    world(|w| {
        assert!(
            !w.framed
                .iter()
                .any(|line| line.starts_with("SSH TRANSPORT LISTENING"))
        )
    });
    input.write_all(&old.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    world(|w| {
        assert!(
            !w.framed
                .iter()
                .any(|line| line.starts_with("SSH TRANSPORT LISTENING"))
        )
    });

    for _ in 0..2 {
        input.write_all(&new.encode(ACTIVE, &[])).unwrap();
        w.poll(Console).unwrap();
    }
    world(|w| {
        assert_eq!(
            w.framed
                .iter()
                .filter(|line| **line == announcement)
                .count(),
            1
        )
    });
    assert!(history(&w).contains("id=10 action=start transition=started replaces=1 listener=yes"));
    let (_, notice) = next(NOTICE);
    assert!(notice.starts_with(b"SSH is available again."));
    // A repair must also terminate when the owner cannot take CHECK.
    assert!(reap(new.pid));
    input
        .write_all(&new.encode(FENCED, &0u64.to_le_bytes()))
        .unwrap();
    input.write_all(&old.encode(SEALED, &[])).unwrap();
    input.write_all(&new.encode(PROCESSES, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(history(&w).matches("reason=settled").count(), 1);
    input.write_all(&new.encode(SEALED, &[])).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    out.write_all(&std::vec![0;out.info().unwrap().space as usize])
        .unwrap();
    world(|w| w.now = 3000);
    w.poll(Console).unwrap();
    world(|w| w.now = 13000);
    w.poll(Console).unwrap();
    let mut status = String::new();
    w.describe(false, &mut status);
    assert!(status.contains("state=offline generation=2"), "{status}");
    // An unanswered CHECK is a failure, even though it also clears enabled.
    world(|w| {
        assert!(
            w.serial
                .contains("SSH is offline. Check svc status sshd locally.")
        )
    });
    assert_eq!(transport::pid(), 0);
    // The successor never opened sessions. Reap is still mandatory,
    // but no new FSD cut can exist for this attempt.
    assert_eq!(out.read_timeout(&mut [0; 1024], 1), Ok(1024));
    r.generation = new.generation;
    r.pid = new.pid;
    r.id += 1;
    w.change(&r).unwrap();
    w.poll(Console).unwrap();
    let (_, query) = next(CHECK);
    input.write_all(&new.encode(ADMIT, &query)).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    let (refused, _) = next(OFFER);
    input.write_all(&refused.encode(UNADMITTED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(transport::pid(), refused.pid);
    assert!(!history(&w).contains("reason=successor_unconfirmed"));
    assert!(reap(refused.pid));
    w.poll(Console).unwrap();
    // Even a long scheduler gap after wait cannot turn an empty
    // attempt into a missing settlement.
    world(|w| w.now += 30001);
    w.poll(Console).unwrap();
    assert!(history(&w).contains("reason=successor_unconfirmed"));
    let mut status = String::new();
    w.describe(false, &mut status);
    assert!(status.contains("state=offline generation=3"), "{status}");
    assert_eq!(transport::pid(), 0);
    world(|w| {
        assert!(
            w.serial
                .contains("SSH is offline. The file server did not confirm the new start.")
        )
    });
    // A later repair can be declined for a different reason.
    r.generation = refused.generation;
    r.pid = refused.pid;
    r.id += 1;
    w.change(&r).unwrap();
    w.poll(Console).unwrap();
    next(CHECK);
    input.write_all(&refused.encode(DISABLE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(
        history(&w).matches("reason=successor_unconfirmed").count(),
        1
    );
    assert!(
        history(&w)
            .lines()
            .last()
            .unwrap()
            .contains("reason=offline")
    );
    transport::finish(Console).unwrap();

    // Retiring while CLOSE cannot yet fit must stop both directions.
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let input = Pipe(pair.0);
    let out = Pipe(pair.1);
    let mut w = transport::Watch::new().unwrap();
    w.poll(Console).unwrap();
    let mut b = [0; SIZE];
    assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
    let (tag, _, _) = Tag::decode(&b).unwrap();
    let commands = Pipe(world(|w| w.spawned.last().unwrap()[1]));
    input.write_all(&tag.encode(DATA, b"live")).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(commands.info().unwrap().available, 8 + 4);
    out.write_all(&[0; 1024]).unwrap();
    input.write_all(&tag.encode(DISABLE, &[])).unwrap();
    w.poll(Console).unwrap();
    input.write_all(&tag.encode(DATA, b"too late")).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(input.info().unwrap().available, 0);
    assert_eq!(
        commands.info().unwrap().available,
        8 + 4,
        "retiring child got DATA"
    );
    assert!(reap(tag.pid));
    transport::finish(Console).unwrap();

    // A full data relay must still leave the managed terminal its
    // pending-cleanup notice. Withhold just the FSD completion.
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let mut w = transport::Watch::new().unwrap();
    let mut b = [0; SIZE];
    let out = Pipe(pair.1);
    w.poll(Console).unwrap();
    assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
    let (tag, kind, _) = Tag::decode(&b).unwrap();
    assert_eq!(kind, OFFER);
    let events = world(|w| w.spawned.last().unwrap()[2]);
    Pipe(events).write_all(&[1; 1024]).unwrap();
    w.poll(Console).unwrap();
    assert!(reap(tag.pid));
    w.poll(Console).unwrap();
    let mut pending = false;
    while out.read_timeout(&mut b, 1) == Ok(SIZE) {
        let (_, kind, data) = Tag::decode(&b).unwrap();
        pending |= kind == NOTICE && data.starts_with(b"SSH stopped.");
    }
    assert!(pending, "data starved the managed notice");
    let input = Pipe(pair.0);
    input
        .write_all(&tag.encode(FENCED, &0u64.to_le_bytes()))
        .unwrap();
    input.write_all(&tag.encode(PROCESSES, &[])).unwrap();
    world(|w| w.now += 30000);
    w.poll(Console).unwrap();
    assert!(history(&w).contains("reason=settlement_held"));
    assert!(!history(&w).contains("ended="));
    let mut status = String::new();
    w.describe(false, &mut status);
    assert!(
        status.contains("state=held") && status.contains("pid=0") && status.contains("deadline=0"),
        "{status}"
    );
    assert_eq!(transport::pid(), 0);
    for action in [
        service_control::Action::Start,
        service_control::Action::Stop,
        service_control::Action::Kill,
    ] {
        let request = service_control::Request {
            id: 20,
            action,
            session: 0,
            service: 1,
            generation: tag.generation,
            pid: tag.pid,
        };
        assert!(matches!(
            w.change(&request),
            Err(service_control::Reason::CustodyUnknown)
        ));
    }
    let spawned = world(|w| w.spawned.len());
    world(|w| w.now += 30000);
    w.poll(Console).unwrap();
    assert_eq!(world(|w| w.spawned.len()), spawned);
    let local =
        std::env::temp_dir().join(std::format!("absd-settlement-held-{}", std::process::id()));
    std::fs::write(&local, b"local files remain available").unwrap();
    assert_eq!(
        std::fs::read(&local).unwrap(),
        b"local files remain available"
    );
    std::fs::remove_file(local).unwrap();
    Console
        .write_str("local console remains available\n")
        .unwrap();
    world(|w| {
        assert!(
            w.serial
                .contains("The file server did not confirm release of the old sessions.")
        );
        assert!(w.serial.contains("local console remains available"));
    });

    input.write_all(&tag.encode(SEALED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(history(&w).contains("reason=settled"));
    assert_eq!(world(|w| w.spawned.len()), spawned);
    world(|w| w.now += 1000);
    w.poll(Console).unwrap();
    let (_, query) = loop {
        let mut b = [0; SIZE];
        assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
        let (_, kind, data) = Tag::decode(&b).unwrap();
        if kind == CHECK {
            break ((), data.to_vec());
        }
    };
    input.write_all(&tag.encode(ADMIT, &query)).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    let new = loop {
        let mut b = [0; SIZE];
        assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
        let (tag, kind, _) = Tag::decode(&b).unwrap();
        if kind == OFFER {
            break tag;
        }
    };
    assert_eq!(new.generation, tag.generation + 1);
    assert_eq!(world(|w| w.spawned.len()), spawned + 1);
    transport::finish(Console).unwrap();
}

/// The bounded automatic restart (7740d719) after the bootstrap gate has
/// closed: each unexpected exit, once exactly reaped and settled, gets one
/// successor under the kernel's replacement rule, and nothing more.
#[test]
fn automatic_restart_builds_successors_under_the_replacement_rule() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let input = Pipe(pair.0);
    let out = Pipe(pair.1);
    let next = |kind| {
        let mut b = [0; SIZE];
        loop {
            assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
            let (tag, k, data) = Tag::decode(&b).unwrap();
            if k == kind {
                return (tag, data.to_vec());
            }
        }
    };
    let mut w = transport::Watch::new().unwrap();
    w.poll(Console).unwrap();
    let (mut old, _) = next(OFFER);
    for generation in 2..=3 {
        input.write_all(&old.encode(ROUTED, &[])).unwrap();
        w.poll(Console).unwrap();
        // Before the exact wait nothing may be admitted.
        assert!(!world(|w| w
            .admission
            .permits(absd_abi::program::SSH_TRANSPORT, 9434)));
        #[cfg(feature = "fault-qualification")]
        {
            assert_eq!(next(PUBLISH).0, old);
            let before = world(|world| world.killed.len());
            w.inject_transport_fault(Console);
            assert_eq!(
                world(|world| world.killed.len()),
                before,
                "unconfirmed listener"
            );
            input.write_all(&old.encode(ACTIVE, &[])).unwrap();
            w.poll(Console).unwrap();
            w.inject_transport_fault(Console);
            w.inject_transport_fault(Console);
            world(|world| {
                assert_eq!(&world.killed[before..], &[old.handle]);
                assert!(world.framed.contains(&std::format!(
                    "SSH TRANSPORT INJECTION REQUESTED generation={} pid={}\n",
                    old.generation,
                    old.pid,
                )));
            });
        }
        // The transport dies unexpectedly; init waits for it exactly.
        assert!(reap(old.pid));
        #[cfg(feature = "fault-qualification")]
        {
            let before = world(|world| world.killed.len());
            w.inject_transport_fault(Console);
            world(|world| {
                assert_eq!(world.killed.len(), before, "no live child after exact reap");
                assert!(world.framed.contains(&std::format!(
                    "SSH TRANSPORT INJECTION REAP pid={} killed=1\n",
                    old.pid,
                )));
            });
        }
        w.poll(Console).unwrap();
        input
            .write_all(&old.encode(FENCED, &0u64.to_le_bytes()))
            .unwrap();
        input.write_all(&old.encode(SEALED, &[])).unwrap();
        input.write_all(&old.encode(PROCESSES, &[])).unwrap();
        w.poll(Console).unwrap();
        // Init's terminal drains the managed notices; a full pipe refuses CHECK.
        while out.read_timeout(&mut [0; SIZE], 1) == Ok(SIZE) {}
        // Wait out the restart backoff, which grows with each attempt.
        for _ in 0..1000 {
            world(|w| w.now += 1000);
            w.poll(Console).unwrap();
            if out.info().unwrap().available != 0 {
                break;
            }
        }
        let (_, query) = next(CHECK);
        input.write_all(&old.encode(ADMIT, &query)).unwrap();
        w.poll(Console).unwrap();
        w.poll(Console).unwrap();
        let (new, _) = next(OFFER);
        assert_eq!(new.generation, generation);
        assert_eq!(transport::pid(), new.pid);
        // The grant was consumed by this successor.
        assert!(!world(|w| w
            .admission
            .permits(absd_abi::program::SSH_TRANSPORT, 9434)));
        old = new;
    }
    assert_eq!(world(|w| w.refused), 0);
    world(|w| {
        assert!(
            !w.serial.contains("SSH TRANSPORT SPAWN REFUSED"),
            "{}",
            w.serial
        )
    });
    transport::finish(Console).unwrap();
}

/// Without the kernel's settlement of the exact reap there is no grant:
/// the successor is refused, as the current refusal reports.
#[test]
fn automatic_restart_is_refused_when_the_reap_did_not_release_frames() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let input = Pipe(pair.0);
    let out = Pipe(pair.1);
    let next = |kind| {
        let mut b = [0; SIZE];
        loop {
            assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
            let (tag, k, data) = Tag::decode(&b).unwrap();
            if k == kind {
                return (tag, data.to_vec());
            }
        }
    };
    let mut w = transport::Watch::new().unwrap();
    w.poll(Console).unwrap();
    let (old, _) = next(OFFER);
    input.write_all(&old.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    world(|w| w.admission.reaped(old.pid, false));
    assert!(transport::reaped(
        Console,
        old.pid,
        #[cfg(feature = "fault-qualification")]
        Outcome::Killed,
    ));
    w.poll(Console).unwrap();
    input
        .write_all(&old.encode(FENCED, &0u64.to_le_bytes()))
        .unwrap();
    input.write_all(&old.encode(SEALED, &[])).unwrap();
    input.write_all(&old.encode(PROCESSES, &[])).unwrap();
    w.poll(Console).unwrap();
    // Init's terminal drains the managed notices; a full pipe refuses CHECK.
    while out.read_timeout(&mut [0; SIZE], 1) == Ok(SIZE) {}
    world(|w| w.now += 1000);
    w.poll(Console).unwrap();
    let (_, query) = next(CHECK);
    input.write_all(&old.encode(ADMIT, &query)).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(world(|w| w.refused), 1);
    world(|w| {
        assert!(
            w.serial
                .contains("SSH TRANSPORT SPAWN REFUSED spawn refused"),
            "{}",
            w.serial
        )
    });
    transport::finish(Console).unwrap();
}

/// The first frame of `kind` on init's outbound relay, skipping others.
fn next_of(out: &Pipe, kind: u8) -> (crate::ssh_bridge::Tag, Vec<u8>) {
    use crate::ssh_bridge::*;
    let mut b = [0; SIZE];
    loop {
        assert_eq!(out.read_timeout(&mut b, 1), Ok(SIZE));
        let (tag, k, data) = Tag::decode(&b).unwrap();
        if k == kind {
            return (tag, data.to_vec());
        }
    }
}

#[test]
fn disabled_transport_cleanup_leaves_the_sign_in_prompt_alone() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    for (local_stop, early_reap) in [(false, false), (false, true), (true, false)] {
        boot();
        let pair = transport::connect(Console).unwrap();
        let (input, out) = (Pipe(pair.0), Pipe(pair.1));
        let mut watch = transport::Watch::new().unwrap();
        watch.poll(Console).unwrap();
        let (tag, _) = next_of(&out, OFFER);
        world(|w| w.serial.clear());
        if local_stop {
            watch
                .change(&service_control::Request {
                    id: 1,
                    action: service_control::Action::Stop,
                    session: 0,
                    service: 1,
                    generation: tag.generation,
                    pid: tag.pid,
                })
                .unwrap();
        } else {
            input.write_all(&tag.encode(DISABLE, &[])).unwrap();
        }
        if early_reap {
            assert!(reap(tag.pid));
        }
        watch.poll(Console).unwrap();
        if !early_reap {
            assert!(reap(tag.pid));
            watch.poll(Console).unwrap();
        }
        input
            .write_all(&tag.encode(FENCED, &0u64.to_le_bytes()))
            .unwrap();
        input.write_all(&tag.encode(SEALED, &[])).unwrap();
        input.write_all(&tag.encode(PROCESSES, &[])).unwrap();
        watch.poll(Console).unwrap();
        let mut history = String::new();
        watch.describe(true, &mut history);
        assert!(history.contains("cleanup_pending") && history.contains("reason=offline"));
        if local_stop {
            assert!(history.contains("transition=stopped reaped=yes settlement=complete"));
        }
        world(|w| assert!(w.serial.is_empty(), "{}", w.serial));
        let mut frame = [0; SIZE];
        while out.read_timeout(&mut frame, 1) == Ok(SIZE) {
            assert_ne!(Tag::decode(&frame).unwrap().1, NOTICE);
        }
        transport::finish(Console).unwrap();
    }
}

/// A fresh boot's generation-1 transport, published and confirmed ACTIVE:
/// every injection gate is open.
fn confirmed() -> (transport::Watch, crate::ssh_bridge::Tag, Pipe, Pipe) {
    use crate::ssh_bridge::*;
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let (input, out) = (Pipe(pair.0), Pipe(pair.1));
    let mut w = transport::Watch::new().unwrap();
    w.poll(Console).unwrap();
    let (old, _) = next_of(&out, OFFER);
    input.write_all(&old.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(next_of(&out, PUBLISH).0, old);
    input.write_all(&old.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    (w, old, input, out)
}

/// Crash a published transport and settle both sessions before retry.
fn crashed() -> (transport::Watch, crate::ssh_bridge::Tag, Pipe, Pipe) {
    use crate::ssh_bridge::*;
    boot();
    let pair = transport::connect(Console).unwrap();
    ready();
    let (input, out) = (Pipe(pair.0), Pipe(pair.1));
    let mut w = transport::Watch::new().unwrap();
    w.poll(Console).unwrap();
    let (old, _) = next_of(&out, OFFER);
    input.write_all(&old.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(next_of(&out, PUBLISH).0, old);
    // Unexpected crash of an enabled transport.
    assert!(reap(old.pid));
    w.poll(Console).unwrap();
    input
        .write_all(&old.encode(FENCED, &2u64.to_le_bytes()))
        .unwrap();
    input.write_all(&old.encode(SEALED, &[])).unwrap();
    input.write_all(&old.encode(PROCESSES, &[])).unwrap();
    w.poll(Console).unwrap();
    (w, old, input, out)
}

fn check_repair(w: &mut transport::Watch, out: &Pipe) -> Vec<u8> {
    world(|w| w.now = 1000);
    w.poll(Console).unwrap();
    next_of(out, crate::ssh_bridge::CHECK).1
}

fn assert_refusal_reported(w: &transport::Watch, out: &Pipe) {
    use crate::ssh_bridge::*;
    let mut status = String::new();
    w.describe(false, &mut status);
    assert!(status.contains("state=offline"), "{status}");
    let offline = "SSH is offline. Check svc status sshd locally.";
    world(|w| {
        assert!(w.serial.contains("Retrying in"), "{}", w.serial);
        assert_eq!(w.serial.lines().last(), Some(offline), "{}", w.serial);
    });
    let mut frame = [0; SIZE];
    let mut notices = 0;
    while out.read_timeout(&mut frame, 1) == Ok(SIZE) {
        let (_, kind, data) = Tag::decode(&frame).unwrap();
        if kind == NOTICE && data == offline.as_bytes() {
            notices += 1;
        }
    }
    assert_eq!(notices, 1);
}

#[test]
fn refused_repair_after_crash_is_reported() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    let (mut w, old, input, out) = crashed();
    check_repair(&mut w, &out);
    input
        .write_all(&old.encode(crate::ssh_bridge::DISABLE, &[]))
        .unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    assert_refusal_reported(&w, &out);
    transport::finish(Console).unwrap();
}

#[test]
fn disable_during_backoff_does_not_hide_failure() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    let (mut w, old, input, out) = crashed();
    input
        .write_all(&old.encode(crate::ssh_bridge::DISABLE, &[]))
        .unwrap();
    w.poll(Console).unwrap();
    assert_refusal_reported(&w, &out);
    transport::finish(Console).unwrap();
}

fn offered_successor() -> (transport::Watch, crate::ssh_bridge::Tag, Pipe, Pipe) {
    use crate::ssh_bridge::*;
    let (mut w, old, input, out) = crashed();
    let query = check_repair(&mut w, &out);
    input.write_all(&old.encode(ADMIT, &query)).unwrap();
    w.poll(Console).unwrap();
    w.poll(Console).unwrap();
    let (new, _) = next_of(&out, OFFER);
    assert_eq!(new.generation, 2);
    (w, new, input, out)
}

#[test]
fn refused_successor_offer_after_crash_is_reported() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    let (mut w, new, input, out) = offered_successor();
    input.write_all(&new.encode(DISABLE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(reap(new.pid));
    w.poll(Console).unwrap();
    input
        .write_all(&new.encode(FENCED, &0u64.to_le_bytes()))
        .unwrap();
    input.write_all(&new.encode(SEALED, &[])).unwrap();
    input.write_all(&new.encode(PROCESSES, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_refusal_reported(&w, &out);
    transport::finish(Console).unwrap();
}

/// A generation-2 successor after an unexpected exit of generation 1,
/// published but not yet ACTIVE.
fn successor() -> (transport::Watch, crate::ssh_bridge::Tag, Pipe, Pipe) {
    use crate::ssh_bridge::*;
    let (mut w, new, input, out) = offered_successor();
    input.write_all(&new.encode(ROUTED, &[])).unwrap();
    w.poll(Console).unwrap();
    assert_eq!(next_of(&out, PUBLISH).0, new);
    (w, new, input, out)
}

fn announced() -> bool {
    world(|w| {
        w.framed.iter().any(|line| {
            line.starts_with("SSH TRANSPORT LISTENING")
                || line.starts_with("SSH is available again.")
        })
    })
}

/// One gate shut, every other gate open: the injection is refused, the
/// child and the injection record are left alone, and the normal exact
/// reap still releases the child.
#[cfg(feature = "fault-qualification")]
fn injection_refused_with(gate: transport::Gate) {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    let (mut w, old, _input, _out) = confirmed();
    w.hold_for_tests(gate);
    let before = world(|world| world.killed.len());
    w.inject_transport_fault(Console);
    world(|world| {
        assert!(
            world.killed.len() == before
                && world.framed.last().map(String::as_str)
                    == Some("SSH TRANSPORT INJECTION REFUSED\n"),
            "refused injection reached kill ({gate:?})"
        )
    });
    assert_eq!(transport::pid(), old.pid, "refusal touched the child");
    assert!(reap(old.pid));
    world(|world| {
        assert!(
            !world
                .framed
                .iter()
                .any(|line| line.starts_with("SSH TRANSPORT INJECTION REAP")),
            "refusal left an injection record"
        )
    });
    assert_eq!(transport::pid(), 0);
    transport::finish(Console).unwrap();
}

#[cfg(feature = "fault-qualification")]
#[test]
fn injection_refuses_when_policy_is_not_online() {
    injection_refused_with(transport::Gate::Offline);
}

#[cfg(feature = "fault-qualification")]
#[test]
fn injection_refuses_when_disabled() {
    injection_refused_with(transport::Gate::Disabled);
}

#[cfg(feature = "fault-qualification")]
#[test]
fn injection_refuses_when_ending() {
    injection_refused_with(transport::Gate::Ending);
}

#[cfg(feature = "fault-qualification")]
#[test]
fn injection_refuses_after_close() {
    injection_refused_with(transport::Gate::Closed);
}

#[cfg(feature = "fault-qualification")]
#[test]
fn injection_refuses_with_pending_request() {
    injection_refused_with(transport::Gate::Pending);
}

/// The injected child exits normally before the kill lands: the REAP frame
/// reports the actual wait outcome.
#[cfg(feature = "fault-qualification")]
#[test]
fn normal_exit_after_injection_is_reported_as_not_killed() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    let (w, old, _input, _out) = confirmed();
    w.inject_transport_fault(Console);
    world(|world| assert_eq!(world.killed.last(), Some(&old.handle)));
    world(|w| w.admission.reaped(old.pid, true));
    assert!(transport::reaped(Console, old.pid, Outcome::Exited(0)));
    world(|world| {
        assert!(
            world.framed.contains(&std::format!(
                "SSH TRANSPORT INJECTION REAP pid={} killed=0\n",
                old.pid
            )),
            "exact injected reap outcome"
        )
    });
    transport::finish(Console).unwrap();
}

/// A reap with no injection, killed or exiting normally, has no
/// qualification frame.
#[cfg(feature = "fault-qualification")]
#[test]
fn reap_without_injection_has_no_injection_frame() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    for outcome in [Outcome::Killed, Outcome::Exited(0)] {
        let (_w, old, _input, _out) = confirmed();
        world(|w| w.admission.reaped(old.pid, true));
        assert!(transport::reaped(Console, old.pid, outcome));
        world(|world| {
            assert!(
                !world
                    .framed
                    .iter()
                    .any(|line| line.starts_with("SSH TRANSPORT INJECTION")),
                "uninjected reap produced a qualification frame"
            )
        });
        transport::finish(Console).unwrap();
    }
}

/// Generation 1 keeps its original announcement path: its ACTIVE never
/// produces the successor notice.
#[test]
fn first_generation_active_does_not_announce_replacement() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    let (_w, old, _input, _out) = confirmed();
    assert!(!announced(), "ineligible ACTIVE announced availability");
    assert!(reap(old.pid));
    transport::finish(Console).unwrap();
}

/// Control for the successor cases below: an eligible ACTIVE announces once.
#[test]
fn eligible_successor_active_announces_once() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    let (mut w, new, input, _out) = successor();
    assert!(!announced());
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    let line = std::format!("SSH TRANSPORT LISTENING generation=2 pid={}\n", new.pid);
    world(|world| assert_eq!(world.framed.iter().filter(|l| **l == line).count(), 1));
    assert!(reap(new.pid));
    transport::finish(Console).unwrap();
}

#[test]
fn late_active_after_reap_does_not_announce_replacement() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    let (mut w, new, input, _out) = successor();
    assert!(reap(new.pid));
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(!announced(), "ineligible ACTIVE announced availability");
    transport::finish(Console).unwrap();
}

#[test]
fn active_while_disabled_does_not_announce_replacement() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    let (mut w, new, input, _out) = successor();
    input.write_all(&new.encode(DISABLE, &[])).unwrap();
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(!announced(), "ineligible ACTIVE announced availability");
    assert!(reap(new.pid));
    transport::finish(Console).unwrap();
}

#[test]
fn active_while_ending_does_not_announce_replacement() {
    let _serial = TRANSPORT.lock().unwrap_or_else(|e| e.into_inner());
    use crate::ssh_bridge::*;
    let (mut w, new, input, _out) = successor();
    input.write_all(&new.encode(END, &[])).unwrap();
    input.write_all(&new.encode(ACTIVE, &[])).unwrap();
    w.poll(Console).unwrap();
    assert!(!announced(), "ineligible ACTIVE announced availability");
    assert!(reap(new.pid));
    transport::finish(Console).unwrap();
}
