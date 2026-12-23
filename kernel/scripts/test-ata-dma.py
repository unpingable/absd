#!/usr/bin/env python3
"""Run the actual ATA driver with port/PCI stubs; no privileged I/O executes."""
import pathlib
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parents[1]
source = (root / 'src/ata.rs').read_text()
start = source.index('unsafe fn outl(')
end = source.index('\nfn dma_transfer', start)
# The only driver substitution replaces privileged OUTL with its inert port stub.
source = source[:start] + 'unsafe fn outl(port:u16,value:u32) { crate::io_outl(port,value); }\n' + source[end:]
source += r'''
#[cfg(test)] mod lifecycle {
    use super::*;
    #[test] fn actual_dma_lifecycle() {
        for scenario in 0..5 {
            crate::MOCK.with(|state| *state.borrow_mut() = crate::Mock { scenario, ..Default::default() });
            unsafe {
                core::ptr::write(core::ptr::addr_of_mut!(DEVICE), Some(Device {
                    sectors: 32, dma: Some(Dma {function: crate::pci::Function {bus:0,device:1,function:1},base:0xc000}), failed:false
                }));
                (*core::ptr::addr_of_mut!(BOUNCE)).0.fill(0x5a);
            }
            let mut output = [0xa5;512];
            let result = read_sectors(0, &mut output);
            if scenario == 0 {
                assert!(result.is_ok());
                assert_eq!(output, [0x5a;512]);
                assert!(!device().unwrap().failed);
                assert_eq!(crate::MOCK.with(|s| s.borrow().disabled), 0);
            } else {
                if scenario == 3 { assert!(matches!(result, Err(BlockError::Timeout))); }
                else { assert!(matches!(result, Err(BlockError::Device))); }
                assert_eq!(output, [0xa5;512], "partial bounce must not publish");
                assert!(device().unwrap().failed);
                assert_eq!(crate::MOCK.with(|s| s.borrow().disabled), 1);
                let starts = crate::MOCK.with(|s| s.borrow().starts);
                assert!(read_sectors(0, &mut output).is_err());
                assert!(write_sectors(0, &[1;512]).is_err());
                assert!(flush().is_err());
                assert_eq!(crate::MOCK.with(|s| s.borrow().starts), starts, "poison forbids subsequent DMA");
            }
            assert!(crate::MOCK.with(|s| s.borrow().stops) > 0);
        }
    }
    fn arm(scenario: u8, dma: bool) {
        crate::MOCK.with(|state| *state.borrow_mut() = crate::Mock { scenario, ..Default::default() });
        unsafe {
            core::ptr::write(core::ptr::addr_of_mut!(DEVICE), Some(Device {
                sectors: 1024, dma: dma.then_some(Dma {function: crate::pci::Function {bus:0,device:1,function:1},base:0xc000}), failed:false
            }));
            for (index, byte) in (*core::ptr::addr_of_mut!(BOUNCE)).0.iter_mut().enumerate() {
                *byte = (index / 512) as u8 ^ (index as u8).wrapping_mul(3);
            }
            (*core::ptr::addr_of_mut!(PRDT)).0.fill(0xff);
        }
    }
    #[test] fn lost_device_and_pit_interrupts_end_the_request() {
        arm(5, false);
        assert!(matches!(wait_not_busy(), Err(BlockError::Timeout)));
        assert_eq!(crate::MOCK.with(|s| s.borrow().waits), 1);
        arm(5, false);
        assert!(matches!(wait_data_request(), Err(BlockError::Timeout)));
        assert_eq!(crate::MOCK.with(|s| s.borrow().waits), 1);

        arm(6, true);
        let mut output = [0xa5; 512];
        assert!(matches!(read_sectors(0, &mut output), Err(BlockError::Timeout)));
        assert_eq!(output, [0xa5; 512]);
        assert!(device().unwrap().failed);
        crate::MOCK.with(|s| {
            let s = s.borrow();
            // Initial command-register setup and terminal stop both write START=0.
            assert_eq!((s.starts, s.waits, s.stops, s.disabled), (1, 1, 2, 1));
            assert!(!s.running);
        });
    }
    fn prd(index: usize) -> [u32; 2] {
        let table = core::ptr::addr_of!(PRDT).cast::<u32>();
        unsafe { [table.add(2 * index).read(), table.add(2 * index + 1).read()] }
    }
    #[test] fn long_dma_read_is_one_command_and_all_or_nothing() {
        let bounce = core::ptr::addr_of!(BOUNCE) as u64;
        for sectors in [9usize, 23, 128] {
            arm(0, true);
            let mut output = vec![0xa5u8; sectors * 512];
            assert!(read_sectors(7, &mut output).is_ok());
            let expected: Vec<u8> = (0..sectors * 512).map(|i| (i / 512) as u8 ^ (i as u8).wrapping_mul(3)).collect();
            assert_eq!(output, expected);
            // One bus-master start, one task-file count, EOT on the last PRD only.
            assert_eq!(crate::MOCK.with(|s| s.borrow().starts), 1);
            assert_eq!(crate::MOCK.with(|s| s.borrow().counts.clone()), vec![sectors as u8]);
            assert_eq!(crate::MOCK.with(|s| s.borrow().commands.clone()), vec![0xc8], "one READ DMA");
            let pages = (sectors * 512).div_ceil(4096);
            let mut total = 0usize;
            for index in 0..pages {
                let entry = prd(index);
                assert_eq!(u64::from(entry[0]), bounce + index as u64 * 4096);
                assert_eq!(entry[1] >> 31 == 1, index + 1 == pages);
                total += (entry[1] & 0xffff) as usize;
            }
            assert_eq!(total, sectors * 512);
            assert_eq!(prd(pages), [0xffff_ffff; 2], "nothing written past the table in use");
        }
        // Every failure of a long read publishes nothing and poisons the backend.
        for scenario in 1..5 {
            arm(scenario, true);
            let mut output = vec![0xa5u8; 128 * 512];
            assert!(read_sectors(0, &mut output).is_err());
            assert!(output.iter().all(|byte| *byte == 0xa5), "partial bounce must not publish");
            assert!(device().unwrap().failed && !long_reads());
            assert_eq!(crate::MOCK.with(|s| s.borrow().disabled), 1);
        }
    }
    #[test] fn long_requests_outside_dma_reads_issue_nothing() {
        // One past the longest read, a long write, and a long PIO read.
        // Nothing reached the device: no bus-master start, no task-file
        // count, no command-register write. Checked after every case.
        fn untouched(case: &str) {
            let seen = crate::MOCK.with(|s| { let s = s.borrow(); (s.starts, s.counts.len(), s.commands.len()) });
            assert_eq!(seen, (0, 0, 0), "{case}");
            assert!(!device().unwrap().failed, "{case}");
        }
        arm(0, true);
        assert!(long_reads());
        let mut output = vec![0xa5u8; 129 * 512];
        assert!(matches!(read_sectors(0, &mut output), Err(BlockError::OutOfRange)));
        assert!(output.iter().all(|byte| *byte == 0xa5));
        untouched("one past the longest read");
        assert!(matches!(write_sectors(0, &vec![0u8; 9 * 512]), Err(BlockError::OutOfRange)));
        untouched("long write");
        output.truncate(128 * 512);
        assert!(matches!(read_sectors(1024 - 127, &mut output), Err(BlockError::OutOfRange)));
        assert!(output.iter().all(|byte| *byte == 0xa5));
        untouched("long read straddling the device's end");
        arm(0, false);
        assert!(!long_reads());
        let mut output = vec![0xa5u8; 9 * 512];
        assert!(matches!(read_sectors(0, &mut output), Err(BlockError::OutOfRange)));
        assert!(output.iter().all(|byte| *byte == 0xa5));
        untouched("long PIO read");
    }
}
'''
harness = r'''
#![allow(dead_code)]
extern crate self as absd_kernel;
#[path="RULES"] pub mod ata_dma;
pub mod syscall { pub const BLOCK_SECTOR_BYTES:usize=512; }
#[derive(Default)] struct Mock {scenario:u8, starts:usize, stops:usize, disabled:usize, waits:usize, running:bool, counts:Vec<u8>, commands:Vec<u8>}
thread_local! {static MOCK: std::cell::RefCell<Mock> = Default::default();}
fn io_outl(_:u16,_:u32) {}
mod kernel_lock {#[derive(Clone,Copy)] pub enum WaitSite {Ata} pub fn assert_bsp_device_access(){} pub fn current_stop_requested()->bool{false}}
mod block {
 #[derive(Debug)] pub enum BlockError {Absent,Timeout,Device,OutOfRange,ReadOnly}
 pub const WRITES_BUILT:bool=true;
 pub fn wait_for_interrupt(_:crate::kernel_lock::WaitSite) -> bool {
    crate::MOCK.with(|s| {
        let mut s = s.borrow_mut();
        s.waits += 1;
        let advanced = s.scenario < 5;
        assert!(advanced || s.waits == 1, "ATA polled again after its interrupt wait expired");
        advanced
    })
 }
 pub const MAX_READ_SECTORS:usize=128;
 pub fn transfer_sectors(bytes:usize)->Result<usize,BlockError>{read_transfer_sectors(bytes,8)}
 pub fn read_transfer_sectors(bytes:usize,limit:usize)->Result<usize,BlockError>{if bytes==0||bytes>limit*512||bytes%512!=0{Err(BlockError::OutOfRange)}else{Ok(bytes/512)}}
}
mod serial {
 pub fn write(_: &str){} pub fn hex(_:u64){}
 pub unsafe fn outb(port:u16,value:u8){if port==0x1f2{crate::MOCK.with(|s|s.borrow_mut().counts.push(value))} if port==0x1f7{crate::MOCK.with(|s|s.borrow_mut().commands.push(value))} if port==0xc000{crate::MOCK.with(|s|{let mut s=s.borrow_mut();s.running=value&1!=0;if s.running{s.starts+=1}else{s.stops+=1}})}}
 pub unsafe fn inb(port:u16)->u8{crate::MOCK.with(|s|{let s=s.borrow();match port {
  0x1f7=>match s.scenario {2=>1, 5=>0x80, _=>0x40},
  0xc002=>match s.scenario{0=>4,1=>2,2|3|5|6=>0,4=>if s.running{4}else{1},_=>unreachable!()},
  _=>0,
 }})}
}
mod pci {
 #[derive(Clone,Copy,Debug,Eq,PartialEq)] pub struct Function{pub bus:u8,pub device:u8,pub function:u8}
 pub fn find_id(_:u16,_:u16)->Option<Function>{None} pub fn read32(_:Function,_:u8)->u32{0}
 pub fn claim(_:Function,_: &'static str)->Result<(),()>{Ok(())}
 pub fn command(_:Function)->u16{crate::MOCK.with(|s|if s.borrow().disabled == 0 {5} else {1})}
 pub fn disable_dma(_:Function){crate::MOCK.with(|s|s.borrow_mut().disabled+=1)}
}
pub mod dma_policy {
    pub struct Declaration { pub owner: &'static str }
    pub const ATA_BMIDE: Declaration = Declaration { owner: "ata-bmide" };
}
mod bind {
    pub fn permit(owner: &'static str, _: crate::pci::Function) -> bool {
        assert_eq!(owner, "ata-bmide");
        // PCI discovery finds no function. Tests install the armed backend directly.
        false
    }
}
mod stop_authority {
    #[derive(Debug, PartialEq, Eq)]
    pub enum Path { AtaFailure }
}
mod contain {
    use crate::{pci, stop_authority::Path};

    pub fn fence(path: Path, function: pci::Function, _idle: bool) -> bool {
        assert_eq!(path, Path::AtaFailure);
        // On legacy IDE the BME bit is the fence, even without an idle report.
        pci::disable_dma(function);
        pci::command(function) & 4 == 0
    }
}
mod dma {pub fn arm_ide(_:crate::pci::Function,_: &'static crate::dma_policy::Declaration)->Result<(),()>{Ok(())}}
mod smp_fixture {pub fn device_first_poll(_:crate::kernel_lock::WaitSite){}}
mod smp_startup {pub fn first_poll(_:crate::kernel_lock::WaitSite){}}
#[path="DRIVER"] mod ata;
'''
with tempfile.TemporaryDirectory(prefix='ata-dma-host-') as tmp:
    tmp = pathlib.Path(tmp)
    (tmp/'ata.rs').write_text(source)
    (tmp/'test.rs').write_text(harness.replace('RULES', str(root/'src/ata_dma.rs')).replace('DRIVER', str(tmp/'ata.rs')))
    subprocess.run(['rustc','--edition=2024','--test','-C','relocation-model=static','-C','link-arg=-no-pie',str(tmp/'test.rs'),'-o',str(tmp/'test')],check=True)
    # The driver's statics are shared: one case at a time.
    subprocess.run([str(tmp/'test'),'--test-threads=1'],check=True)
