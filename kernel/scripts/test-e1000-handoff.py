#!/usr/bin/env python3
"""Run the actual e1000 probe with PCI/MMIO stubs, without privileged I/O.

Also counts the driver's register reads per timer tick on the receive paths
(`poll_tests`): the scheduler pass against a caller's own receive.
"""
from pathlib import Path
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
source = (ROOT / "src/e1000.rs").read_text()
# Only the hardware read/write boundary is replaced; probe is unchanged.
start = source.index("fn read32(")
end = source.index("\nfn rx_ring()", start)
source = source[:start] + """
fn read32(_: u64, offset: u64) -> u32 { crate::read(offset) }
fn write32(_: u64, offset: u64, value: u32) { crate::write(offset, value) }
""" + source[end:]
source += r'''
#[cfg(test)] mod handoff_tests {
    use super::*;
    fn run(scenario: u8, inherited_bme: bool) {
        crate::reset(scenario, inherited_bme);
        unsafe { *core::ptr::addr_of_mut!(NIC) = None; }
        let result = probe();
        crate::STATE.with(|s| {
            let s = s.borrow();
            if scenario == 0 {
                assert!(result.is_ok(), "{result:?}");
                assert!(present());
                assert_eq!(s.arms, 1);
                assert!(s.command & 4 != 0);
            } else {
                assert!(result.is_err(), "must refuse scenario {scenario}");
                assert!(!present());
                assert_eq!(s.arms, usize::from(scenario == 6));
                if scenario != 1 { assert_eq!(s.command & 4, 0); }
                if scenario == 1 { assert_eq!(s.mmio_reads, 0); }
            }
            if scenario != 1 {
                assert_eq!(s.log.matches("E1000 HANDOFF ").count(), 1);
                assert!(s.log.contains(if (2..=4).contains(&scenario) {
                    "outcome=refused"
                } else { "outcome=stopped" }));
            }
        });
    }
    #[test] fn foreign_rings_bme_off() { run(0, false); }
    #[test] fn foreign_rings_bme_on() { run(0, true); }
    #[test] fn bus_master_fence_refused() { run(1, true); }
    #[test] fn reset_stuck() { run(2, false); }
    #[test] fn receiver_survives_reset() { run(3, false); }
    #[test] fn transmitter_survives_reset() { run(4, false); }
    #[test] fn no_mac_stays_unarmed() { run(5, false); }
    #[test] fn dma_policy_refused_after_safe_install() { run(6, false); }
}
#[cfg(test)] mod poll_tests {
    use super::*;
    use absd_kernel::poll_gate::{STALL_CYCLES, STALL_PASSES};
    const BAD: u32 = RX_DESCRIPTORS as u32 + 3;
    /// Scheduler passes per tick as an idle served guest produces them.
    const PASSES: [u32; 8] = [1, 3, 4, 3, 5, 1, 43, 4];
    fn start() {
        crate::reset(0, false);
        unsafe { *core::ptr::addr_of_mut!(NIC) = None; }
        probe().unwrap();
        crate::STATE.with(|s| { let mut s = s.borrow_mut(); s.running = true; s.trace.clear(); });
        tick(1000);
        cycle(0);
    }
    fn tick(now: u64) { crate::timer_ticks.store(now, Ordering::Relaxed); }
    fn cycle(now: u64) { crate::cycle_counter.store(now, Ordering::Relaxed); }
    fn set(offset: u64, value: u32) { crate::STATE.with(|s| { s.borrow_mut().regs.insert(offset, value); }); }
    /// Register accesses since the last call: (offset, was a write).
    fn trace() -> Vec<(u64, bool)> { crate::STATE.with(|s| core::mem::take(&mut s.borrow_mut().trace)) }
    /// Head reads since the last call; nothing else may have been touched.
    fn head_reads() -> usize {
        let trace = trace();
        assert!(trace.iter().all(|(offset, write)| !write && [RDH, TDH].contains(offset)), "{trace:x?}");
        trace.len()
    }
    /// The device completes one broadcast frame of 60 bytes at `index`.
    fn complete(index: usize) {
        unsafe {
            core::ptr::write_bytes(rx_buffer(index), 0xff, 60);
            core::ptr::write_volatile(rx_ring().add(2 * index + 1), 60 | (3 << 32));
        }
    }
    fn none(_: &[u8]) -> bool { panic!("nothing may be delivered") }

    #[test] fn exit_allows_only_a_fenced_82540_without_claiming_idle() {
        use crate::contain;
        contain::fresh_boot();
        start();
        shutdown();
        assert!(disabled());
        assert!(contain::allows_exit());
        assert!(!contain::stops_complete());
        crate::STATE.with(|s| {
            let s = s.borrow();
            assert_eq!(s.command & 4, 0);
            assert!(s.log.contains("DMA drain unconfirmed"));
            assert!(s.log.contains("DMA STOP pci=02:11.3 path=e1000-exit outcome=stop-unconfirmed bme=clear r4=attempted-unconfirmed step=device-stop\nNIC DISABLED reason=exit latch=software-disabled rx-tx-stop=requested bme-readback=clear\n"), "{}", s.log);
        });
        assert!(trace().ends_with(&[(STATUS,false),(RCTL,false),(TCTL,false)]));
        shutdown();
        assert!(trace().is_empty());

        // A different failed stop must still veto the exit, in either order.
        contain::stop_incomplete();
        assert!(!contain::allows_exit());
        start();
        shutdown();
        assert!(!contain::allows_exit());
    }
    #[test] fn exit_requires_control_and_bus_master_readback() {
        // BME stuck, RX or TX stuck, all-ones status, changed PCI
        // identity.
        for scenario in [1,3,4,7,8] {
            crate::contain::fresh_boot();
            start();
            crate::STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.scenario = scenario;
            });
            shutdown();
            let accesses = trace();
            if scenario == 8 {
                assert!(accesses.is_empty(), "access after identity loss");
                crate::STATE.with(|s| assert_ne!(s.borrow().command & 4, 0));
            } else {
                assert!(accesses.contains(&(STATUS,false)), "no flush {scenario}");
            }
            assert!(!crate::contain::allows_exit(), "accepted {scenario}");
            assert!(!crate::contain::stops_complete());
        }
    }
    #[test] fn a_blocked_domain_allows_exit_without_clearing_bme_or_claiming_idle() {
        for bme in [true, false] {
            crate::contain::fresh_boot();
            start();
            crate::STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.scenario = 9;
                if !bme { s.command &= !4; }
            });
            shutdown();
            assert!(crate::contain::allows_exit());
            assert!(!crate::contain::stops_complete());
            crate::STATE.with(|s| {
                let s = s.borrow();
                assert_eq!(s.command & 4 != 0, bme);
                assert!(s.log.contains("IOMMU domain blocked, DMA drain unconfirmed"), "{}", s.log);
                assert!(s.log.contains("path=e1000-exit outcome=blocked-unresolved"));
                assert!(s.log.contains("isolation=not-restored r3=confirmed r4=attempted-unconfirmed"));
            });
        }
    }
    #[test] fn fault_disable_retains_the_fence_and_never_restarts_the_nic() {
        for scenario in [0,9,1,3,4,7] {
            for reason in [Disabled::RxHead(BAD), Disabled::TxHead(BAD), Disabled::TxTimeout] {
                crate::contain::fresh_boot();
                start();
                crate::STATE.with(|s| s.borrow_mut().scenario = scenario);
                match reason {
                    Disabled::RxHead(_) => set(RDH, BAD),
                    Disabled::TxHead(_) => set(TDH, BAD),
                    _ => (),
                }
                assert_eq!(send(60, |_| true), Err(SendError::Disabled));
                assert_eq!(nic().unwrap().disabled, Some(reason));
                let allowed = matches!(scenario, 0 | 9);
                assert_eq!(crate::contain::allows_exit(), allowed, "{scenario} {reason:?}");
                assert!(!crate::contain::stops_complete());
                crate::STATE.with(|s| {
                    let s = s.borrow();
                    assert!(s.log.contains(if scenario == 9 { "path=e1000-disable outcome=blocked-unresolved" } else { "path=e1000-disable outcome=stop-unconfirmed" }));
                    assert_eq!(s.log.contains("DMA drain unconfirmed"), allowed);
                    assert_eq!(s.command & 4 != 0, matches!(scenario, 1 | 9));
                });
                trace();
                shutdown();
                assert!(send(60, |_| panic!()).is_err());
                assert!(take_frame(none).is_err());
                assert!(trace().is_empty());
                assert_eq!(crate::contain::allows_exit(), allowed);
            }
        }
    }
    #[test] fn controls_off_requires_matching_custody_blocked_outcome_and_e1000_path() {
        use crate::{contain, stop_authority::{authorize, Custody, Outcome, Settled}};
        let blocked = Custody::Enforced(Settled { exposed:true, unit_usable:true, dte_blocked:true });
        // Issue a real token, then vary custody *at use*. In particular an
        // unenforced token still finishes StopUnconfirmed after a change of basis.
        for (path, basis, scenario, expected, allowed) in [
            (Path::E1000Exit, Custody::Unenforced, 9, Outcome::StopUnconfirmed, false),
            (Path::E1000Exit, blocked, 10, Outcome::Lost, false),
            (Path::I219Exit, Custody::Unenforced, 0, Outcome::StopUnconfirmed, false),
            (Path::I219Exit, blocked, 9, Outcome::Blocked, false),
            (Path::E1000Disable, blocked, 9, Outcome::Blocked, true),
        ] {
            contain::fresh_boot();
            start();
            let f = nic().unwrap().identity.pci;
            let token = authorize(path, pci::requester(f), basis).unwrap();
            crate::STATE.with(|s| {
                let mut s = s.borrow_mut();
                s.scenario = scenario;
                s.command &= !4;
            });
            let result = contain::run_halt(token, f, || contain::Halt::E1000ControlsOff);
            assert_eq!(result, (expected, None));
            assert_eq!(contain::allows_exit(), allowed, "{path:?} {basis:?} {scenario}");
            assert!(!contain::stops_complete());
        }
    }
    #[test] fn an_empty_ring_costs_two_head_reads_a_tick_on_the_scheduler_pass() {
        // Before: what every pass did, and what a caller's receive still does.
        start();
        for (now, passes) in PASSES.iter().enumerate() {
            tick(2000 + now as u64);
            for _ in 0..*passes { assert_eq!(take_frame(none), Ok(None)); }
            assert_eq!(head_reads(), 2 * *passes as usize);
        }
        // After: the scheduler pass.
        start();
        for (now, passes) in PASSES.iter().enumerate() {
            tick(2000 + now as u64);
            for _ in 0..*passes { assert_eq!(poll_frame(none), Ok(None)); }
            assert_eq!(head_reads(), 2, "tick {now} passes {passes}");
        }
    }
    #[test] fn a_frame_is_delivered_on_the_pass_that_finds_it_after_a_fresh_head_read() {
        start();
        assert_eq!(poll_frame(none), Ok(None));
        assert_eq!(head_reads(), 2);
        // Two frames land later in the same tick; two receivers are waiting.
        complete(0);
        complete(1);
        for index in 0..2u32 {
            let mut seen = 0;
            assert_eq!(poll_frame(|frame| { seen = frame.len(); true }), Ok(Some(60)));
            assert_eq!(seen, 60);
            // Both heads are read before the tail moves, for each frame.
            assert_eq!(trace(), [(RDH, false), (TDH, false), (RDT, true)], "frame {index}");
        }
        assert_eq!(poll_frame(none), Ok(None));
        assert_eq!(head_reads(), 0);
    }
    #[test] fn a_head_gone_bad_since_the_ticks_read_is_never_consumed_past() {
        for (register, reads) in [(RDH, 1), (TDH, 2)] {
            start();
            assert_eq!(poll_frame(none), Ok(None));
            trace();
            set(register, BAD);
            complete(0);
            assert!(poll_frame(none).is_err());
            assert!(disabled());
            let found = trace();
            // The reads that found it, then only the disable; no tail write.
            assert_eq!(&found[reads..], &[(RCTL,true),(TCTL,true),(IMC,true),
                                          (STATUS,false),(RCTL,false),(TCTL,false)]);
            assert!(found.iter().all(|(offset, write)| !write || [RCTL, TCTL, IMC].contains(offset)), "{found:x?}");
            // Disabled is cached: no register is consulted again.
            assert!(poll_frame(none).is_err() && take_frame(none).is_err());
            assert!(trace().is_empty());
        }
    }
    #[test] fn a_bad_head_on_an_empty_ring_is_found_within_a_tick_or_at_once_by_a_caller() {
        start();
        assert_eq!(poll_frame(none), Ok(None));
        set(RDH, BAD);
        for _ in 0..5 { assert_eq!(poll_frame(none), Ok(None)); }
        assert!(!disabled());
        tick(1001);
        assert_eq!(poll_frame(none), Err(Disabled::RxHead(BAD)));
        // A caller's receive or send does not wait for the tick.
        start();
        assert_eq!(poll_frame(none), Ok(None));
        set(RDH, BAD);
        assert_eq!(take_frame(none), Err(Disabled::RxHead(BAD)));
        start();
        assert_eq!(poll_frame(none), Ok(None));
        set(TDH, BAD);
        assert_eq!(send(60, |_| panic!("nothing may be sent")), Err(SendError::Disabled));
    }
    #[test] fn a_stalled_tick_still_finds_a_bad_head() {
        // The cycle counter runs: the first pass after the bound reads.
        start();
        assert_eq!(poll_frame(none), Ok(None));
        set(RDH, BAD);
        cycle(STALL_CYCLES);
        assert_eq!(poll_frame(none), Ok(None));
        cycle(STALL_CYCLES + 1);
        assert_eq!(poll_frame(none), Err(Disabled::RxHead(BAD)));
        // The cycle counter is stuck too: the pass count gets there.
        start();
        assert_eq!(poll_frame(none), Ok(None));
        set(RDH, BAD);
        trace();
        let found = (1..=STALL_PASSES).find(|_| poll_frame(none).is_err());
        assert_eq!(found, Some(STALL_PASSES));
        assert_eq!(trace().iter().filter(|(reg, write)| !write && *reg == RDH).count(), 1);
    }
}
'''
harness = r'''
#![allow(dead_code, non_upper_case_globals)]
extern crate self as absd_kernel;
#[path="NIC"] pub mod nic;
#[path="GATE"] pub mod poll_gate;
#[path="RING"] pub mod e1000_ring;
#[path="SOURCE"]
mod authority_source {
    pub mod stop_authority;
}
pub use authority_source::stop_authority;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
static timer_ticks: AtomicU64 = AtomicU64::new(0);
static cycle_counter: AtomicU64 = AtomicU64::new(0);
#[derive(Default)] struct State {
    scenario: u8, command: u16, regs: BTreeMap<u64,u32>,
    fenced: bool, reset: bool, arms: usize, mmio_reads: usize, log: String,
    running: bool, trace: Vec<(u64,bool)>,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
fn reset(scenario: u8, bme: bool) {
    let mut s = State { scenario, command: if bme {4} else {0}, ..Default::default() };
    for (reg,value) in [(0x100,2),(0x400,2),(0x2800,0xdead0000),(0x2804,1),
        (0x2808,512),(0x2810,3),(0x2818,9),(0x3800,0xbeef0000),(0x3804,2),
        (0x3808,256),(0x3810,4),(0x3818,10),(0x5400,0x33221102),
        (0x5404,if scenario==5 {0} else {0x80005544}),(8,2)] {
        s.regs.insert(reg,value);
    }
    STATE.with(|state| *state.borrow_mut()=s);
    timer_ticks.store(0, Ordering::Relaxed);
}
fn read(offset:u64)->u32 {
    STATE.with(|s| {let mut s=s.borrow_mut();
        assert!(s.command & 2 != 0, "MMIO decode must precede register access");
        s.mmio_reads+=1;
        s.trace.push((offset,false));
        if s.scenario==7 && offset==8 { return u32::MAX; }
        *s.regs.get(&offset).unwrap_or(&0)
    })
}
fn write(offset:u64,value:u32) {
    STATE.with(|s| {let mut s=s.borrow_mut();
        assert!(s.command & 2 != 0);
        if [0x100,0x400].contains(&offset) && value & 2 != 0 {
            assert_eq!(s.arms,1,"RX/TX enabled before DMA admission");
        }
        s.trace.push((offset,true));
        if s.running {
            // After the probe only the tails and the disable may be written.
            assert!([0x2818,0x3818,0x100,0x400,0xd8].contains(&offset),"write {offset:x} while running");
        } else if (0x2800..=0x2818).contains(&offset) || (0x3800..=0x3818).contains(&offset) {
            assert!(s.fenced && s.reset,"ring replacement before stop/reset");
            assert_eq!(s.command & 4,0,"ring replacement with BME on");
        }
        if s.running && matches!((s.scenario,offset),(3,0x100)|(4,0x400)) { return; }
        s.regs.insert(offset,value);
        if offset==0 && value & (1<<26)!=0 {
            assert!(s.fenced,"reset before bus-master fence");
            assert_eq!(s.command & 4,0);
            if s.scenario!=2 {
                s.reset=true;
                s.regs.insert(0,value & !(1<<26));
                // Preserve foreign bases: reset alone must not be relied on.
                for reg in [0x2808,0x2810,0x2818,0x3808,0x3810,0x3818] {
                    s.regs.insert(reg,0);
                }
                let scenario=s.scenario;
                s.regs.insert(0x100,if scenario==3 {2} else {0});
                s.regs.insert(0x400,if scenario==4 {2} else {0});
            }
        }
    })
}
mod kernel_lock {
    #[derive(Clone,Copy)] pub enum WaitSite {NicProbe,NicSend}
    pub fn assert_bsp_device_access() {}
    pub fn poll_for_tick(_:WaitSite)->bool { crate::timer_ticks.fetch_add(1000,crate::Ordering::Relaxed); true }
    pub fn cycles()->u64 { crate::cycle_counter.load(crate::Ordering::Relaxed) }
}
mod smp_startup {pub fn enabled()->bool{false} pub fn first_poll(_:crate::kernel_lock::WaitSite){}}
mod smp_fixture {pub fn device_first_poll(_:crate::kernel_lock::WaitSite){}}
mod mmio {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct MapError;
    pub enum Cache {Uncached}
    pub fn map(_:u64,_:u64,_:Cache)->Result<u64,MapError>{Ok(0x100000)}
}
mod pci {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct Function { pub bus:u8, pub device:u8, pub function:u8 }
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct ClaimError;
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct BarError;
    pub fn memory_enabled(f:Function)->bool { command(f) & 2 != 0 }
    pub fn ids(_:Function)->(u16,u16){
        crate::STATE.with(|s| if s.borrow().scenario==8 { (0xffff,0xffff) } else { (0x8086,0x100e) })
    }
    pub fn find_id(_:u16,_:u16)->Option<Function>{Some(Function{bus:2,device:17,function:3})}
    pub fn claim(_:Function,_:&'static str)->Result<(),ClaimError>{Ok(())}
    pub fn memory_bar(_:Function,_:u8)->Result<u64,BarError>{Ok(0x100000)}
    pub struct Assigned; impl Assigned {pub fn keep(self){}}
    pub fn memory_bar_or_assign(f:Function,i:u8,_:&'static str)->Result<(u64,Option<Assigned>),BarError>{memory_bar(f,i).map(|b|(b,None))}
    pub fn command(_:Function)->u16{crate::STATE.with(|s|s.borrow().command)}
    pub fn bus_master(f:Function)->bool{command(f)&4!=0}
    pub fn disable_dma(_:Function){crate::STATE.with(|s|{let mut s=s.borrow_mut();
        s.fenced=true; if s.scenario!=1 {s.command &= !4;}
    })}
    pub fn clear_bus_master(f:Function,quiet:crate::stop_authority::Quiet)->bool {
        assert_eq!(quiet.requester(), requester(f));
        disable_dma(f);
        !bus_master(f)
    }
    pub fn requester(f: Function)->u16 { (u16::from(f.bus)<<8)|(u16::from(f.device)<<3)|u16::from(f.function) }
    pub fn enable_memory(_:Function){crate::STATE.with(|s|s.borrow_mut().command |= 2|0x400)}
}
pub mod dma_policy {
    pub struct Declaration { pub owner: &'static str }
    pub const E1000: Declaration = Declaration { owner: "e1000" };
}
mod bind_admit {
    use crate::pci::Function;

    pub enum Choice { Today, Bind(Function), Absent, Refused }
}
mod bind {
    use crate::{bind_admit::Choice, pci};

    pub fn choose(owner: &'static str) -> Choice {
        assert_eq!(owner, "e1000");
        // The planner admits the one emulated 82540 in this fixture.
        match pci::find_id(0x8086, 0x100e) {
            Some(function) => Choice::Bind(function),
            None => Choice::Absent,
        }
    }
}
mod contain {
    use crate::{pci, stop_authority::{self, Custody, Outcome, Path, Reclaim, Stop}};

    use crate::stop_authority as authority;
    use crate::pci::Function;
    use std::sync::atomic::{AtomicBool, Ordering};
    fn unit() -> authority::Unit { authority::Unit::Failed }
    fn custody_now(_:Path,_:pci::Function)->Custody {
        let scenario = crate::STATE.with(|s|s.borrow().scenario);
        if matches!(scenario, 9 | 10) {
            Custody::Enforced(authority::Settled { exposed:true, unit_usable:true, dte_blocked:scenario == 9 })
        } else {
            Custody::Unenforced
        }
    }
    pub fn stop(path: Path, f: pci::Function) -> Result<Stop, Outcome> {
        assert!(matches!(path, Path::E1000Disable | Path::E1000Exit));
        stop_authority::authorize(path, pci::requester(f), custody_now(path,f))
    }
    STOP_STATE
    pub fn fresh_boot() {
        STOP_INCOMPLETE.store(false, Ordering::Release);
        E1000_DRAIN_UNCONFIRMED.store(false, Ordering::Release);
        assert!(stops_complete());
    }
    STOP_RUN
    pub fn allows_exit()->bool { EXIT_CHECK }

}
mod dma {
    #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct Refused;
    pub fn arm(_:crate::pci::Function,_:&'static crate::dma_policy::Declaration)->Result<(),Refused>{
        crate::STATE.with(|s| {let mut s=s.borrow_mut();
            assert!(s.fenced && s.reset,"arm before inherited rings stopped");
            assert_eq!(s.command & 4,0);
            assert_eq!(s.regs[&0x100]&2,0);
            assert_eq!(s.regs[&0x400]&2,0);
            for (base,high,foreign) in [(0x2800,0x2804,0x1dead0000u64),(0x3800,0x3804,0x2beef0000)] {
                let address=u64::from(s.regs[&base]) | (u64::from(s.regs[&high])<<32);
                assert_ne!(address,foreign,"foreign base at arm");
                assert_ne!(address,0);
                assert_ne!(unsafe{core::ptr::read_volatile(address as *const u64)},0,"owned buffers not installed");
            }
            for (reg,value) in [(0x2808,512),(0x2810,0),(0x2818,31),
                               (0x3808,256),(0x3810,0),(0x3818,0)] {
                assert_eq!(s.regs[&reg],value,"ring register {reg:x} at arm");
            }
            s.arms+=1;
            if s.scenario==6 {return Err(Refused);}
            s.command |= 4;
            Ok(())
        })
    }
}
mod serial {
    pub struct Serial;
    impl std::fmt::Write for Serial {
        fn write_str(&mut self,s:&str)->std::fmt::Result { write(s); Ok(()) }
    }
    pub fn write(s:&str){crate::STATE.with(|state|state.borrow_mut().log.push_str(s))}
    pub fn decimal(v:u64){write(&format!("{v}"))}
    pub fn hex_digits(v:u64,n:usize){write(&format!("{v:0n$x}"))}
}
#[path="DRIVER"] mod e1000;
'''
# Exercise the kernel's actual sticky state, R4 and final exit check.
contain = (ROOT / "src/contain.rs").read_text()
ending = (ROOT / "src/main.rs").read_text().split("fn orderly_end(")[1]
harness = harness.replace("STOP_STATE", contain[contain.index("static STOP_INCOMPLETE"):contain.index("pub fn on_vtd")])
harness = harness.replace("STOP_RUN", contain[contain.index("pub fn run(\n"):contain.index("/// A stop whose device")])
harness = harness.replace("EXIT_CHECK", ending.split("let devices = ")[1].split(";")[0].removeprefix("contain::"))
with tempfile.TemporaryDirectory(prefix="e1000-handoff-") as temporary:
    work = Path(temporary)
    (work / "e1000.rs").write_text(source)
    for token, path in {"NIC": ROOT / "abi/src/nic.rs", "RING": ROOT / "src/e1000_ring.rs",
                        "GATE": ROOT / "src/poll_gate.rs",
                        "SOURCE": ROOT / "src",
                        "DRIVER": work / "e1000.rs"}.items():
        harness = harness.replace('"' + token + '"', '"' + str(path) + '"')
    (work / "test.rs").write_text(harness)
    subprocess.run(["rustc", "--edition=2024", "--test", str(work / "test.rs"),
                    "-o", str(work / "test")],
                   env=dict(os.environ, CARGO_MANIFEST_DIR=str(ROOT)), check=True)
    # Driver statics represent a single NIC; keep probe cases serial.
    subprocess.run([str(work / "test"), "e1000::", "--test-threads=1"], check=True)
