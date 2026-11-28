#![allow(dead_code)]
extern crate alloc;
#[path = "../fsd/tests/common/mod.rs"]
mod common;
#[path = "../runtime/src/fsd.rs"]
mod fsd_runtime;
#[path = "../runtime/src/wire_kind.rs"]
mod wire_kind;
#[path = "../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;
fn sim_enter() {}
fn sim_exit() {}
use absd_fs::{Device, OpenFlags};
use absd_fsd::proto::{self, op};
use absd_fsd::{CONTROL, Server};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
static CLOCK: AtomicU64 = AtomicU64::new(0);
fn ticks() -> u64 {
    CLOCK.fetch_add(1, Ordering::Relaxed)
}
struct Backend {
    server: Server<common::Disk>,
    request: Vec<u8>,
    out: VecDeque<u8>,
    mode: &'static str,
    writes: usize,
    write_budgets: Vec<u64>,
    reads: usize,
    ended: bool,
}
thread_local! {static BACKEND:RefCell<Option<Backend>>=const{RefCell::new(None)};}
fn request(bytes: &[u8]) -> Result<usize, i64> {
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        b.writes += 1;
        b.request.extend_from_slice(bytes);
        if b.request.len() < proto::HEADER { return Ok(bytes.len()); }
        let (len, seq) = proto::parse_header(&b.request).unwrap();
        if b.request.len() < proto::HEADER + len + proto::TRAILER { return Ok(bytes.len()); }
        let frame = core::mem::take(&mut b.request);
        assert_eq!(
            frame[proto::HEADER],
            if b.mode == "admission" { op::VERSION } else { op::SPACE }
        );
        let mut reply = b.server.dispatch(
            CONTROL,
            &frame[proto::HEADER..proto::HEADER + len],
            &|_| None,
            ticks(),
        );
        if b.mode == "bad-reserved" {
            reply[proto::HEADER + 8 + 12] = 1;
        }
        proto::stamp_seq(&mut reply, seq);
        if b.mode == "stale" {
            let mut old = reply.clone();
            proto::stamp_seq(&mut old, seq - 1);
            b.out.extend(old);
        }
        b.out.extend(reply);
        Ok(bytes.len())
    })
}
fn write_within(_: u64, bytes: &[u8], budget: u64) -> Result<usize, i64> {
    let (mode, call) = BACKEND.with_borrow_mut(|s| {
        let b = s.as_mut().unwrap();
        b.write_budgets.push(budget);
        (b.mode, b.write_budgets.len())
    });
    let limit = if mode == "admission" { absd_fsd::version::ANSWER_TICKS } else { 5000 };
    assert!((1..=limit).contains(&budget));
    if mode == "write-stall" || (mode == "partial-expire" && call > 1) {
        CLOCK.fetch_add(budget, Ordering::Relaxed);
        return Err(-110);
    }
    if mode == "partial-expire" {
        CLOCK.fetch_add(budget / 2, Ordering::Relaxed);
        return request(&bytes[..bytes.len().min(7)]);
    }
    if mode == "partial" { return request(&bytes[..bytes.len().min(7)]); }
    request(bytes)
}
fn read_within(_: u64, bytes: &mut [u8], budget: u64) -> Result<usize, i64> {
    // The landed runtime uses quiet-boundary slices within the unchanged
    // absolute request deadline, including during checked VERSION admission.
    assert!((1..=10).contains(&budget));
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        b.reads += 1;
        if b.mode == "read-stall" {
            CLOCK.fetch_add(budget, Ordering::Relaxed);
            return Err(-110);
        }
        let count = bytes.len().min(b.out.len()).min(13);
        for byte in &mut bytes[..count] {
            *byte = b.out.pop_front().unwrap();
        }
        Ok(count)
    })
}
unsafe fn syscall3(number: u64, _handle: u64, address: u64, length: u64) -> i64 {
    match number {
        4 => 7,
        9 => 0,
        13 => 90,
        19 => {
            let data = unsafe { &mut *(address as *mut [u64; 4]) };
            data[3] = BACKEND.with_borrow(|s| if s.as_ref().unwrap().ended { 2 } else { 0 });
            0
        }
        1 => request(unsafe { std::slice::from_raw_parts(address as *const u8, length as usize) })
            .map(|n| n as i64)
            .unwrap_or_else(|e| e),
        15 => {
            let data =
                unsafe { std::slice::from_raw_parts_mut(address as *mut u8, length as usize) };
            read_within(102, data, 10)
                .map(|n| n as i64)
                .unwrap_or_else(|e| e)
        }
        21 => {
            let [address, transfer_length, budget] = unsafe { core::ptr::read(address as *const [u64; 3]) };
            if length == 1 {
                let bytes = unsafe { std::slice::from_raw_parts(address as *const u8, transfer_length as usize) };
                write_within(101, bytes, budget)
            } else {
                let bytes = unsafe { std::slice::from_raw_parts_mut(address as *mut u8, transfer_length as usize) };
                read_within(102, bytes, budget)
            }
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
        }
        _ => panic!("unexpected syscall {number}"),
    }
}
unsafe fn __absd_std_stderr_write(_: *const u8, _: usize) -> isize {
    panic!("unexpected startup diagnostic")
}
fn __absd_std_exit(_: i32) -> ! {
    panic!("unexpected startup exit")
}
fn admit_installed_server() {
    let previous = BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        assert!(b.request.is_empty());
        let previous = b.mode;
        b.mode = "admission";
        previous
    });
    // The real CRT admits VERSION before ordinary clients enter main.
    // Exercise the same checked runtime path and real server dispatcher;
    // never mark the channel admitted from the fixture itself.
    assert_eq!(
        fsd_runtime::check_server(0, false).unwrap(),
        absd_fsd::version::compiled()
    );
    BACKEND.with_borrow_mut(|slot| slot.as_mut().unwrap().mode = previous);
}
#[test]
fn actual_space_producer_transport_deadline_strictness_and_lent_fence() {
    let disk = common::image();
    let before = disk.copy();
    BACKEND.with_borrow_mut(|slot| {
        *slot = Some(Backend {
            server: common::server(&disk, 1),
            request: Vec::new(),
            out: VecDeque::new(),
            mode: "happy",
            writes: 0,
            write_budgets: Vec::new(),
            reads: 0,
            ended: false,
        })
    });
    fsd_runtime::install(&[(101, 102)]);
    admit_installed_server();
    let first = fsd_runtime::space_within(1000).unwrap();
    assert!(first.free_blocks > 0);
    assert_eq!(first.block_bytes, 4096);
    assert_eq!(first.filesystem_id, 7);
    for sector in 0..disk.sectors() {
        let mut a = [0; 512];
        let mut b = [0; 512];
        disk.clone().read(sector, &mut a).unwrap();
        before.clone().read(sector, &mut b).unwrap();
        assert_eq!(a, b, "SPACE changed device");
    }
    BACKEND.with_borrow_mut(|slot| slot.as_mut().unwrap().mode = "stale");
    assert_eq!(fsd_runtime::space_within(1000).unwrap(), first);
    BACKEND.with_borrow_mut(|slot| slot.as_mut().unwrap().mode = "bad-reserved");
    assert_eq!(fsd_runtime::space_within(1000), Err(-22));
    assert!(fsd_runtime::space().is_ok(), "legacy contract changed");
    let reinstall = || {
        BACKEND.with_borrow_mut(|slot| { let b=slot.as_mut().unwrap(); b.mode="happy"; b.request.clear(); b.out.clear(); });
        fsd_runtime::install(&[(101,102)]);
        admit_installed_server();
    };
    for mode in ["read-stall", "write-stall"] {
        reinstall();
        BACKEND.with_borrow_mut(|slot| {
            let b = slot.as_mut().unwrap();
            b.mode = mode;
            b.reads = 0;
            b.writes = 0;
            b.write_budgets.clear();
            b.request.clear();
            b.out.clear();
        });
        let start = ticks();
        assert_eq!(fsd_runtime::space_within(1000), Err(-110));
        assert!(ticks() - start <= 1010);
        BACKEND.with_borrow(|s| {
            let b = s.as_ref().unwrap();
            assert!(b.writes <= 1);
            assert!(b.reads <= 100);
        });
    }
    // The production runtime must retain one deadline after a partial write.
    // Host pipe adapters consume that remaining budget; no FSD process or
    // kernel scheduler is represented by this in-process test.
    for mode in ["partial", "partial-expire"] {
        reinstall();
        BACKEND.with_borrow_mut(|slot| {
            let b = slot.as_mut().unwrap();
            b.mode = mode;
            b.request.clear();
            b.out.clear();
            b.write_budgets.clear();
        });
        let start = ticks();
        let observed = fsd_runtime::space_within(1000);
        assert!(ticks() - start <= 1010);
        if mode == "partial" { assert_eq!(observed, Ok(first)); }
        else { assert_eq!(observed, Err(-110)); }
        BACKEND.with_borrow(|slot| {
            let b = slot.as_ref().unwrap();
            assert!(b.write_budgets.len() >= 2);
            assert!(b.write_budgets.windows(2).all(|p| p[0] > p[1]));
            if mode == "partial-expire" {
                assert_eq!(b.write_budgets.len(), 2, "request retried after expiry");
                assert_eq!(b.request.len(), 7, "partial request silently completed");
                assert!(b.out.is_empty(), "server answered an incomplete request");
            }
        });
    }
    fsd_runtime::install(&[]);
    assert_eq!(fsd_runtime::space_within(1000), Err(-2));
    fsd_runtime::install(&[(101, 102)]);
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        b.mode = "happy";
        // Fixture server discards the timed-out incomplete request at this
        // external boundary; the client does not retry or claim resync.
        b.request.clear();
    });
    admit_installed_server();
    let plan = fsd_runtime::plan_child().unwrap();
    fsd_runtime::child_started(&plan, 99);
    let writes = BACKEND.with_borrow(|s| s.as_ref().unwrap().writes);
    assert_eq!(fsd_runtime::space_within(1000), Err(-11));
    assert_eq!(BACKEND.with_borrow(|s| s.as_ref().unwrap().writes), writes);
    BACKEND.with_borrow_mut(|slot| slot.as_mut().unwrap().ended = true);
    assert!(fsd_runtime::space_within(1000).is_ok());
    // A bounded fixture write drives the real producer to exactly zero free
    // data blocks; it is not a fabricated metadata-ENOSPC observation.
    BACKEND.with_borrow_mut(|slot| {
        let b = slot.as_mut().unwrap();
        let fs = &mut b.server.fs;
        let handle = fs
            .open(
                b"/home/operator/alibi-full",
                OpenFlags {
                    write: true,
                    create: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut offset = 0;
        let limit = fs.geometry().data_blocks;
        for _ in 0..=limit {
            match fs.write_at(handle, offset, &[0x41; 4096]) {
                Ok(4096) => offset += 4096,
                Err(absd_fs::Error::NoSpace) => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(fs.free_blocks(), 0);
        fs.close(handle).unwrap();
    });
    assert_eq!(fsd_runtime::space_within(1000).unwrap().free_blocks, 0);
}
