//! Host tests of the session against a model of remapping units that
//! translate: each unit walks the root, context and second-level tables in
//! the shared model memory, keeps a context cache and an IOTLB that only an
//! invalidation empties, records faults, and implements both invalidation
//! interfaces. The model also notes what a real unit would not report: a
//! translation enable before the root pointer latched or before both caches
//! were invalidated, and register invalidation beside the queue.
//!
//! The model is this file's reading of the specification, not an emulator.
//! A pass says the session does what was intended against that reading; it
//! does not say a unit or QEMU accepts the sequence.

extern crate std;
use super::super::select::{
    Facts, GraphicsPolicy, Live, POLICY, Policy, RegionPolicy, UnitRefusal, admit_unit, plan_under,
};
use super::super::unit::{
    BUSY, CAPABILITY, COMMAND_QIE, COMMAND_SRTP, COMMAND_TE, CONTEXT_COMMAND, EXTENDED_CAPABILITY,
    GLOBAL_COMMAND, PROTECTED_MEMORY, QUEUE_ADDRESS, QUEUE_HEAD, QUEUE_TAIL, ROOT_TABLE, VERSION,
};
use super::*;
use crate::dmar::tests::{bdf, client, drhd, rmrr, scope, table};
use crate::dmar::{self, Buses};
use std::boxed::Box;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
/// An Intel client's INCLUDE_PCI_ALL unit, with four fault records: 48-bit
/// tables only, queued invalidation offered, no caching mode.
const CLIENT_CAP: u64 = 0x00d2_008c_4066_0462 | (3 << 40);
const CLIENT_ECAP: u64 = 0x00f0_50da;
const QI: u64 = 1 << 1;
const SAGAW_39: u64 = 1 << 9;
const SAGAW_48: u64 = 1 << 10;
const CM: u64 = 1 << 7;
const RWBF: u64 = 1 << 4;
const STATUS_RTPS: u32 = 1 << 30;
const FAULTS: u64 = 0x400;
const IOTLB: u64 = 0x508;
const POLLS: u32 = 8;

/// The processor's view of table memory (`frames`, what software reads and
/// writes, caches included) and RAM's (`ram`). A unit without ECAP.C walks
/// `ram`; a write reaches it only when written back. `dirty` holds the
/// entries written since their last write-back.
struct Mem {
    frames: BTreeMap<u64, Box<[u64; 512]>>,
    ram: BTreeMap<u64, Box<[u64; 512]>>,
    dirty: BTreeSet<(u64, usize)>,
    next: u64,
    left: usize,
    /// The processor has CLFLUSH.
    clflush: bool,
}

#[derive(Clone)]
struct Memory(Rc<RefCell<Mem>>);

impl Memory {
    fn new(left: usize) -> Memory {
        Memory(Rc::new(RefCell::new(Mem {
            frames: BTreeMap::new(),
            ram: BTreeMap::new(),
            dirty: BTreeSet::new(),
            clflush: true,
            next: 0x0100_0000,
            left,
        })))
    }

    fn word(&self, address: u64) -> u64 {
        self.read(address & !4095, ((address & 4095) / 8) as usize)
    }

    fn allocated(&self) -> usize {
        self.0.borrow().frames.len()
    }

    /// What a unit reads: RAM, unless it snoops the caches.
    fn walk(&self, coherent: bool, table: u64, index: usize) -> u64 {
        let mem = self.0.borrow();
        let view = if coherent { &mem.frames } else { &mem.ram };
        view.get(&table).map_or(0, |f| f[index])
    }

    /// A unit's own write (a wait status): to RAM, and the processor's
    /// copy of the line is invalidated by the snoop.
    fn device_write(&self, table: u64, index: usize, value: u64) {
        let mem = &mut *self.0.borrow_mut();
        for view in [&mut mem.frames, &mut mem.ram] {
            view.get_mut(&table).expect("device write to no frame")[index] = value;
        }
    }

    fn unflushed(&self) -> usize {
        self.0.borrow().dirty.len()
    }
}

impl TableMemory for Memory {
    fn allocate(&mut self) -> Option<u64> {
        let mut mem = self.0.borrow_mut();
        if mem.left == 0 {
            return None;
        }
        mem.left -= 1;
        let address = mem.next;
        mem.next += 4096;
        mem.frames.insert(address, Box::new([0; 512]));
        // The kernel writes a new frame's zeroes back as it hands it out.
        mem.ram.insert(address, Box::new([0; 512]));
        Some(address)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        self.0.borrow().frames.get(&table).map_or(0, |f| f[index])
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        let mut mem = self.0.borrow_mut();
        mem.frames
            .get_mut(&table)
            .expect("write to a frame never allocated")[index] = value;
        mem.dirty.insert((table, index));
    }

    fn can_write_back(&self) -> bool {
        self.0.borrow().clflush
    }

    fn write_back(&mut self, table: u64, index: usize) {
        let mut mem = self.0.borrow_mut();
        assert!(mem.clflush, "CLFLUSH on a processor without it faults");
        // A cache line is 64 bytes: eight entries go back together.
        let first = index & !7;
        for entry in first..first + 8 {
            let value = mem.frames[&table][entry];
            mem.ram.get_mut(&table).expect("write-back of no frame")[entry] = value;
            mem.dirty.remove(&(table, entry));
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Script {
    Healthy,
    RootStalls,
    EnableStalls,
    /// Enables never read back clear.
    DisableStuck,
    /// The queue takes the tail and processes nothing.
    QueueStalls,
    /// The first descriptor raises an invalidation queue error.
    QueueError,
    /// The queue enable never reads back.
    QueueEnableStalls,
    QueueWrongBase,
    QueueTailStuck,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Dma {
    /// Reached this physical address.
    Passed(u64),
    Blocked,
}

/// What the model unit cached for one (requester, page): the translation, or
/// that there was none.
type Cached = Option<(u64, bool, bool)>;

struct Chip {
    script: Script,
    cap: u64,
    ecap: u64,
    memory: Memory,
    status: u32,
    fault_control: u32,
    fault_status: u32,
    root_written: u64,
    root: u64,
    context_command: u64,
    iotlb: u64,
    queue_address: u64,
    queue_head: u64,
    queue_tail: u64,
    /// Reserved bits the unit returns set in its queue head register.
    head_noise: u64,
    /// Source id to (DomainID, second-level top, levels); `None` cached
    /// only in caching mode.
    context_cache: BTreeMap<u16, Option<(u16, u64, u8)>>,
    iotlb_cache: BTreeMap<(u16, u64), Cached>,
    stale_context: bool,
    stale_iotlb: bool,
    records: Vec<(u64, u64)>,
    /// Every register write: (offset, value).
    writes: Vec<(u64, u64)>,
    violations: Vec<&'static str>,
    /// (requester, address) pairs tried at the instant translation comes on.
    probes: Vec<(Bdf, u64)>,
    probed: Vec<Dma>,
}

impl Chip {
    fn new(script: Script, cap: u64, ecap: u64, memory: &Memory) -> Chip {
        Chip {
            script,
            cap,
            ecap,
            memory: memory.clone(),
            status: 0,
            fault_control: 0,
            fault_status: 0,
            root_written: 0,
            root: 0,
            context_command: 0,
            iotlb: 0,
            queue_address: 0,
            queue_head: 0,
            queue_tail: 0,
            head_noise: 0,
            // What firmware's own translations would have left behind.
            context_cache: BTreeMap::new(),
            iotlb_cache: BTreeMap::new(),
            stale_context: false,
            stale_iotlb: false,
            records: vec![(0, 0); (((cap >> 40) & 255) + 1) as usize],
            writes: Vec::new(),
            violations: Vec::new(),
            probes: Vec::new(),
            probed: Vec::new(),
        }
    }

    fn coherent(&self) -> bool {
        self.ecap & 1 != 0
    }

    /// Any register write may let the unit look at its tables: a unit that
    /// does not snoop must find every table write already in RAM.
    fn check_ram(&mut self) {
        if !self.coherent() && self.memory.unflushed() != 0 {
            self.violations.push("table-write-not-in-ram");
        }
    }

    fn fault(&mut self, source: u16, address: u64, write: bool, reason: u8) {
        self.fault_status |= 1 << 1;
        let high =
            (1 << 63) | (u64::from(!write) << 62) | (u64::from(reason) << 32) | u64::from(source);
        match self.records.iter_mut().find(|(_, high)| high >> 63 == 0) {
            Some(record) => *record = (address & !4095, high),
            None => self.fault_status |= 1,
        }
    }

    fn context(&mut self, source: u16) -> Option<(u16, u64, u8)> {
        if let Some(cached) = self.context_cache.get(&source) {
            return *cached;
        }
        let (memory, coherent) = (&self.memory, self.coherent());
        let root = memory.walk(coherent, self.root, usize::from(source >> 8) * 2);
        let found = if root & 1 == 0 {
            None
        } else {
            let index = usize::from(source & 0xff) * 2;
            let (low, high) = (
                memory.walk(coherent, root & ADDRESS, index),
                memory.walk(coherent, root & ADDRESS, index + 1),
            );
            (low & 1 != 0).then(|| {
                let levels = match high & 7 {
                    1 => 3,
                    2 => 4,
                    other => panic!("address width {other}"),
                };
                ((high >> 8) as u16, low & ADDRESS, levels)
            })
        };
        if found.is_some() || self.cap & CM != 0 {
            self.context_cache.insert(source, found);
        }
        found
    }

    fn leaf(&mut self, source: u16, top: u64, levels: u8, page: u64) -> Option<(u64, bool, bool)> {
        if let Some(cached) = self.iotlb_cache.get(&(source, page)) {
            return *cached;
        }
        let (memory, coherent) = (&self.memory, self.coherent());
        let mut found = None;
        if page >> (12 + 9 * u32::from(levels)) == 0 {
            let mut table = top;
            let mut present = true;
            for level in (1..u32::from(levels)).rev() {
                let entry =
                    memory.walk(coherent, table, ((page >> (12 + 9 * level)) & 511) as usize);
                if entry & 3 == 0 {
                    present = false;
                    break;
                }
                table = entry & ADDRESS;
            }
            if present {
                let entry = memory.walk(coherent, table, ((page >> 12) & 511) as usize);
                if entry & 3 != 0 {
                    found = Some((entry & ADDRESS, entry & 1 != 0, entry & 2 != 0));
                }
            }
        }
        if found.is_some() || self.cap & CM != 0 {
            self.iotlb_cache.insert((source, page), found);
        }
        found
    }

    /// One request from `function`: a device read of memory, or a write.
    fn dma(&mut self, function: Bdf, address: u64, write: bool) -> Dma {
        if self.status & STATUS_TES == 0 {
            return Dma::Passed(address);
        }
        let source = requester(function);
        let Some((_, top, levels)) = self.context(source) else {
            self.fault(source, address, write, 2);
            return Dma::Blocked;
        };
        match self.leaf(source, top, levels, address & !4095) {
            Some((frame, read, allowed)) if (write && allowed) || (!write && read) => {
                Dma::Passed(frame | (address & 4095))
            }
            _ => {
                self.fault(source, address, write, if write { 5 } else { 6 });
                Dma::Blocked
            }
        }
    }

    fn run_queue(&mut self) {
        if self.script == Script::QueueStalls {
            return;
        }
        while self.queue_head != self.queue_tail {
            if self.script == Script::QueueError {
                self.fault_status |= 1 << 4;
                return;
            }
            let index = (self.queue_head >> 4) as usize * 2;
            let (low, high) = (
                self.memory.walk(self.coherent(), self.queue_address, index),
                self.memory
                    .walk(self.coherent(), self.queue_address, index + 1),
            );
            match low & 0xf {
                1 => {
                    assert_eq!((low >> 4) & 3, 1, "context invalidation is global");
                    self.context_cache.clear();
                    self.stale_context = false;
                }
                2 => {
                    assert_eq!((low >> 4) & 3, 1, "IOTLB invalidation is global");
                    self.iotlb_cache.clear();
                    self.stale_iotlb = false;
                }
                5 => {
                    assert_eq!(low & (1 << 5), 1 << 5, "a wait writes its status");
                    self.memory
                        .device_write(high & !4095, ((high & 4095) / 8) as usize, low >> 32);
                }
                other => panic!("descriptor type {other}"),
            }
            self.queue_head = (self.queue_head + 16) % 4096;
        }
    }
}

#[derive(Clone)]
struct Handle(Rc<RefCell<Chip>>);

impl Handle {
    fn new(script: Script, cap: u64, ecap: u64, memory: &Memory) -> Handle {
        Handle(Rc::new(RefCell::new(Chip::new(script, cap, ecap, memory))))
    }

    fn dma(&self, function: Bdf, address: u64, write: bool) -> Dma {
        self.0.borrow_mut().dma(function, address, write)
    }

    fn status(&self) -> u32 {
        self.0.borrow().status
    }

    fn wrote(&self, offset: u64) -> Vec<u64> {
        let chip = self.0.borrow();
        chip.writes
            .iter()
            .filter(|(at, _)| *at == offset)
            .map(|&(_, value)| value)
            .collect()
    }

    fn written(&self) -> usize {
        self.0.borrow().writes.len()
    }

    fn violations(&self) -> Vec<&'static str> {
        self.0.borrow().violations.clone()
    }
}

impl Registers for Handle {
    fn read32(&mut self, offset: u64) -> u32 {
        let chip = self.0.borrow();
        match offset {
            VERSION => 0x10,
            GLOBAL_STATUS => chip.status,
            FAULT_CONTROL => chip.fault_control,
            FAULT_STATUS => chip.fault_status,
            PROTECTED_MEMORY => 0,
            other => panic!("read32 of {other:#x}"),
        }
    }

    fn read64(&mut self, offset: u64) -> u64 {
        let chip = self.0.borrow();
        match offset {
            CAPABILITY => chip.cap,
            EXTENDED_CAPABILITY => chip.ecap,
            ROOT_TABLE => chip.root_written,
            CONTEXT_COMMAND => chip.context_command,
            IOTLB => chip.iotlb,
            QUEUE_HEAD => chip.queue_head | chip.head_noise,
            QUEUE_TAIL if chip.script == Script::QueueTailStuck => 16,
            QUEUE_TAIL => chip.queue_tail,
            // A unit that exposes only the address latched by enable.
            QUEUE_ADDRESS if chip.status & STATUS_QIES == 0 => 0,
            QUEUE_ADDRESS => chip.queue_address,
            other => {
                let (low, high) = chip.records[((other - FAULTS) / 16) as usize];
                if (other - FAULTS).is_multiple_of(16) {
                    low
                } else {
                    high
                }
            }
        }
    }

    fn write32(&mut self, offset: u64, value: u32) {
        let mut chip = self.0.borrow_mut();
        chip.check_ram();
        chip.writes.push((offset, u64::from(value)));
        match offset {
            GLOBAL_COMMAND => {
                let stuck = chip.script == Script::DisableStuck;
                if value & COMMAND_SRTP != 0 && chip.script != Script::RootStalls {
                    chip.root = chip.root_written;
                    chip.status |= STATUS_RTPS;
                    // Whatever was cached came from another root table.
                    chip.stale_context = true;
                    chip.stale_iotlb = true;
                }
                // The enables are level-triggered: a command that does not
                // carry one turns it off.
                if value & COMMAND_QIE != 0 {
                    if chip.script != Script::QueueEnableStalls {
                        chip.status |= STATUS_QIES;
                    }
                } else if !stuck {
                    chip.status &= !STATUS_QIES;
                }
                if value & COMMAND_TE != 0 {
                    if chip.status & STATUS_TES == 0 && chip.script != Script::EnableStalls {
                        if chip.status & STATUS_RTPS == 0 {
                            chip.violations.push("translation-before-root-pointer");
                        }
                        if chip.stale_context || chip.stale_iotlb {
                            chip.violations.push("translation-before-invalidation");
                        }
                        chip.status |= STATUS_TES;
                        for (function, address) in chip.probes.clone() {
                            let seen = chip.dma(function, address, false);
                            chip.probed.push(seen);
                        }
                        // The probes are the test's, not a device's.
                        chip.context_cache.clear();
                        chip.iotlb_cache.clear();
                        chip.fault_status = 0;
                        chip.records.iter_mut().for_each(|record| *record = (0, 0));
                    }
                } else if !stuck {
                    chip.status &= !STATUS_TES;
                }
            }
            FAULT_CONTROL => chip.fault_control = value,
            FAULT_STATUS => chip.fault_status &= !value,
            other => panic!("write32 of {other:#x}"),
        }
    }

    fn write64(&mut self, offset: u64, value: u64) {
        let mut chip = self.0.borrow_mut();
        chip.check_ram();
        chip.writes.push((offset, value));
        match offset {
            ROOT_TABLE => chip.root_written = value,
            CONTEXT_COMMAND | IOTLB => {
                if chip.status & STATUS_QIES != 0 {
                    chip.violations.push("register-invalidation-beside-queue");
                }
                if offset == CONTEXT_COMMAND {
                    assert_eq!((value >> 61) & 3, 1, "context invalidation is global");
                    chip.context_cache.clear();
                    chip.stale_context = false;
                    chip.context_command = (value & !BUSY & !(3 << 59)) | (1 << 59);
                } else {
                    assert_eq!((value >> 60) & 3, 1, "IOTLB invalidation is global");
                    chip.iotlb_cache.clear();
                    chip.stale_iotlb = false;
                    chip.iotlb = (value & !BUSY & !(3 << 57)) | (1 << 57);
                }
            }
            QUEUE_ADDRESS => {
                if chip.script != Script::QueueWrongBase {
                    chip.queue_address = value
                }
            }
            QUEUE_TAIL => {
                chip.queue_tail = value;
                if value != 0 || chip.status & STATUS_QIES != 0 {
                    if chip.status & STATUS_QIES == 0 {
                        chip.violations.push("tail-moved-with-queue-off");
                    }
                    chip.run_queue();
                }
            }
            other => {
                assert_eq!((other - FAULTS) % 16, 8, "only the F half is written");
                chip.records[((other - FAULTS) / 16) as usize].1 &= !value;
            }
        }
    }
}

struct Machine {
    bridges: Vec<(Bdf, (u8, u8))>,
    displays: Vec<Bdf>,
    /// Conventional PCI functions; every other one is a PCI Express
    /// endpoint, or a root port where it is a bridge.
    conventional: Vec<Bdf>,
}

impl Buses for Machine {
    fn bridge(&self, at: Bdf) -> Option<(u8, u8)> {
        self.bridges.iter().find(|(f, _)| *f == at).map(|&(_, b)| b)
    }

    fn upstream(&self, bus: u8) -> Option<Bdf> {
        let mut claims = self.bridges.iter().filter(|(_, (first, _))| *first == bus);
        let (bridge, _) = claims.next()?;
        claims.next().is_none().then_some(*bridge)
    }
}

impl Facts for Machine {
    fn display(&self, at: Bdf) -> bool {
        self.displays.contains(&at)
    }

    fn reserved(&self, base: u64, limit: u64) -> bool {
        0x7a00_0000 <= base && limit <= 0x7fff_ffff
    }

    fn device_memory(&self, _base: u64, _limit: u64) -> bool {
        false
    }

    fn physical_bits(&self) -> u8 {
        39
    }

    fn each_function(&self, visit: &mut dyn FnMut(Bdf)) {
        self.conventional
            .iter()
            .for_each(|&function| visit(function));
    }

    fn phantom_bits(&self, _at: Bdf) -> u8 {
        0
    }

    fn header_type(&self, at: Bdf) -> u8 {
        u8::from(self.bridge(at).is_some())
    }

    fn hotplug_capable(&self, _at: Bdf) -> bool {
        false
    }

    fn other_segment(&self) -> Option<u16> {
        None
    }

    fn express_type(&self, at: Bdf) -> Option<u8> {
        if self.conventional.contains(&at) {
            None
        } else if self.bridges.iter().any(|(f, _)| *f == at) {
            Some(if at.bus == 0 { 4 } else { 7 })
        } else {
            Some(0)
        }
    }
}

fn gpu() -> Bdf {
    bdf(0, 2, 0)
}
fn xhci() -> Bdf {
    bdf(0, 20, 0)
}
fn port() -> Bdf {
    bdf(0, 28, 4)
}
fn nvme() -> Bdf {
    bdf(4, 0, 0)
}
fn nic() -> Bdf {
    bdf(0, 31, 6)
}

fn machine() -> Machine {
    Machine {
        bridges: vec![(port(), (4, 4))],
        displays: vec![gpu()],
        conventional: vec![],
    }
}

fn parsed(bytes: &[u8]) -> Box<Table> {
    let mut table = Box::new(Table::EMPTY);
    dmar::parse(bytes, &mut table).unwrap();
    table
}

const USB_REGION: (u64, u64) = (0x7a50_0000, 0x7a51_ffff);
const GPU_REGION: (u64, u64) = (0x7d00_0000, 0x7f7f_ffff);
const A: u64 = 0xfed9_0000;
const B: u64 = 0xfed9_1000;

/// Two units that are both enabled: `A` for everything below the root port
/// (the NVMe function), `B` for the rest. No regions.
fn split() -> Box<Table> {
    parsed(&table(
        39,
        &[drhd(0, A, &[scope(2, 0, 0, &[(28, 4)])]), drhd(1, B, &[])],
    ))
}

struct Rig {
    table: Box<Table>,
    memory: Memory,
    chips: Vec<Handle>,
}

impl Rig {
    fn new(table: Box<Table>, chips: &[(Script, u64, u64)]) -> Rig {
        let memory = Memory::new(256);
        let chips = chips
            .iter()
            .map(|&(script, cap, ecap)| Handle::new(script, cap, ecap, &memory))
            .collect();
        Rig {
            table,
            memory,
            chips,
        }
    }

    fn healthy(table: Box<Table>) -> Rig {
        Rig::new(table, &[(Script::Healthy, CLIENT_CAP, CLIENT_ECAP); 2])
    }

    fn bring_up(&mut self, policy: &Policy, targets: &[Bdf]) -> Result<Session<Handle>, Failure> {
        self.bring_up_on(&machine(), policy, targets)
    }

    fn bring_up_on(
        &mut self,
        machine: &Machine,
        policy: &Policy,
        targets: &[Bdf],
    ) -> Result<Session<Handle>, Failure> {
        let plan = plan_under(policy, &self.table, machine, targets).unwrap();
        let chips = self.chips.clone();
        Session::bring_up(
            &self.table,
            &plan,
            |index, _| Some(chips[usize::from(index)].clone()),
            &mut self.memory,
            POLLS,
        )
    }

    /// The unit that governs `function` on the client and split shapes.
    fn chip_of(&self, function: Bdf) -> &Handle {
        let first = function == gpu() || (function.bus == 4 && self.table.rmrrs().is_empty());
        &self.chips[usize::from(!first)]
    }

    fn dma(&self, function: Bdf, address: u64, write: bool) -> Dma {
        self.chip_of(function).dma(function, address, write)
    }
}

fn expect_refusal<R: Registers>(result: Result<Session<R>, Failure>) -> Failure {
    match result {
        Ok(_) => panic!("brought up"),
        Err(failure) => failure,
    }
}

#[test]
fn a_region_behind_a_pci_bridge_reaches_its_device_under_the_bridge_alias() {
    // Codex vtd-contain round 2, item 1. 07:01.0 is a conventional device
    // behind the PCI Express to PCI bridge 06:00.0: what it sends reaches
    // the unit as 07:00.0, so a context for 07:01.0 alone keeps nothing.
    let (legacy, alias) = (bdf(7, 1, 0), bdf(7, 0, 0));
    let mut machine = machine();
    machine
        .bridges
        .extend([(bdf(0, 29, 0), (6, 7)), (bdf(6, 0, 0), (7, 7))]);
    machine.conventional.push(legacy);
    let region = (0x7a52_0000u64, 0x7a52_ffffu64);
    let mut rig = Rig::healthy(parsed(&table(
        39,
        &[
            drhd(0, A, &[scope(1, 0, 0, &[(2, 0)])]),
            drhd(1, B, &[]),
            rmrr(region.0, region.1, &[scope(1, 0, 7, &[(1, 0)])]),
        ],
    )));
    let session = rig.bring_up_on(&machine, &POLICY, &[nvme()]).unwrap();
    let unit = &rig.chips[1];
    assert_eq!(unit.dma(alias, region.0, true), Dma::Passed(region.0));
    assert_eq!(unit.dma(alias, region.1, false), Dma::Passed(region.1));
    assert_eq!(unit.dma(legacy, region.0, true), Dma::Passed(region.0));
    assert_eq!(unit.dma(alias, region.1 + 1, true), Dma::Blocked);
    assert_eq!(unit.dma(bdf(7, 2, 0), region.0, true), Dma::Blocked);
    assert_eq!(session.kept().count(), 2);
    assert_eq!(unit.violations(), [] as [&str; 0]);
}

#[test]
fn a_unit_that_does_not_snoop_finds_every_table_write_in_ram_before_it_looks() {
    // Codex vtd-contain round 2, item 2. The client unit's ECAP.C is clear:
    // it walks RAM, and an entry still in a processor cache is not there.
    assert_eq!(CLIENT_ECAP & 1, 0);
    let page = 0x0020_0000;
    for ecap in [CLIENT_ECAP, CLIENT_ECAP & !QI] {
        let mut rig = Rig::new(parsed(&client()), &[(Script::Healthy, CLIENT_CAP, ecap); 2]);
        let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
        // The kept region's root, context and page-table entries are in RAM
        // when translation comes on.
        assert_eq!(
            rig.dma(xhci(), USB_REGION.0, true),
            Dma::Passed(USB_REGION.0)
        );
        session
            .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
            .unwrap();
        assert_eq!(rig.dma(nvme(), page, true), Dma::Passed(page));
        session.revoke(&mut rig.memory, nvme()).unwrap();
        // The cached grant is invalidated and the walk that follows reads
        // the withdrawn context from RAM, not the old one.
        assert_eq!(rig.dma(nvme(), page, true), Dma::Blocked);
        assert_eq!(rig.memory.unflushed(), 0, "{ecap:#x}");
        for chip in &rig.chips {
            assert_eq!(chip.violations(), [] as [&str; 0], "{ecap:#x}");
        }
    }
}

#[test]
fn tables_are_complete_before_translation_and_every_other_requester_is_blocked() {
    let mut rig = Rig::healthy(parsed(&client()));
    // At the instant translation comes on, firmware's USB handling must
    // already reach its region and nothing else may reach anything.
    rig.chips[1].0.borrow_mut().probes = vec![
        (xhci(), USB_REGION.0),
        (xhci(), USB_REGION.1),
        (nic(), 0x10_0000),
        (nvme(), USB_REGION.0),
    ];
    let session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
    assert_eq!(
        rig.chips[1].0.borrow().probed,
        [
            Dma::Passed(USB_REGION.0),
            Dma::Passed(USB_REGION.1),
            Dma::Blocked,
            Dma::Blocked
        ]
    );
    assert_eq!(rig.chips[1].violations(), [] as [&str; 0]);
    assert_eq!(rig.chips[1].status() & STATUS_TES, STATUS_TES);
    // OQ-2 default: the graphics-only unit is not written at all, and the
    // display stays an uncontained requester.
    assert_eq!(rig.chips[0].written(), 0);
    assert_eq!(rig.dma(gpu(), 0x1234_5000, true), Dma::Passed(0x1234_5000));
    let reports: Vec<UnitReport> = session.units().collect();
    assert_eq!(reports[0].enabled, None);
    assert_eq!(reports[1].enabled.unwrap().1, "queued");
    // Every requester behind the enabled unit is blocked, the targets too
    // (no grant yet), at any address.
    for function in [
        nvme(),
        nic(),
        port(),
        bdf(0, 31, 0),
        bdf(0, 31, 3),
        bdf(9, 3, 1),
    ] {
        for address in [0, 0x10_0000, USB_REGION.0, GPU_REGION.0, (1 << 39) - 4096] {
            for write in [false, true] {
                assert_eq!(rig.dma(function, address, write), Dma::Blocked);
            }
        }
    }
    // OQ-1 default: the non-target with a region reaches exactly that
    // region, read and write, and nothing on either side of it.
    let kept: Vec<Kept> = session.kept().collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        (kept[0].function, kept[0].unit, kept[0].domain),
        (xhci(), 1, 1)
    );
    for write in [false, true] {
        assert_eq!(
            rig.dma(xhci(), USB_REGION.0 + 8, write),
            Dma::Passed(USB_REGION.0 + 8)
        );
        assert_eq!(
            rig.dma(xhci(), USB_REGION.1, write),
            Dma::Passed(USB_REGION.1)
        );
        assert_eq!(rig.dma(xhci(), USB_REGION.0 - 1, write), Dma::Blocked);
        assert_eq!(rig.dma(xhci(), USB_REGION.1 + 1, write), Dma::Blocked);
        assert_eq!(rig.dma(xhci(), GPU_REGION.0, write), Dma::Blocked);
    }
}

#[test]
fn every_enabled_unit_blocks_its_requesters_whether_or_not_it_has_a_target() {
    for targets in [&[][..], &[nic()]] {
        let mut rig = Rig::healthy(split());
        rig.bring_up(&POLICY, targets).unwrap();
        for chip in &rig.chips {
            assert_eq!(chip.status() & STATUS_TES, STATUS_TES);
            assert_eq!(chip.violations(), [] as [&str; 0]);
        }
        // Unit A governs no target in either boot and still blocks.
        assert_eq!(rig.dma(nvme(), 0x10_0000, false), Dma::Blocked);
        assert_eq!(rig.dma(bdf(0, 31, 0), 0x10_0000, true), Dma::Blocked);
    }
}

#[test]
fn a_grant_reaches_exactly_its_pages_and_only_from_its_function() {
    for (cap, levels) in [
        (CLIENT_CAP, 4),
        (CLIENT_CAP | SAGAW_39, 4),
        ((CLIENT_CAP & !SAGAW_48) | SAGAW_39, 3),
    ] {
        let mut rig = Rig::new(parsed(&client()), &[(Script::Healthy, cap, CLIENT_ECAP); 2]);
        let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
        assert_eq!(
            session.units().nth(1).unwrap().enabled.unwrap().0.levels,
            levels
        );
        let (read, write, both) = (0x0040_0000, 0x0040_1000, 0x7_4000_3000);
        let granted = session.grant(
            &mut rig.memory,
            nvme(),
            &[
                (read, Perm::Read),
                (write, Perm::Write),
                (both, Perm::ReadWrite),
            ],
        );
        // DomainID 1 is the function keeping the USB region.
        assert_eq!(granted, Ok((1, 2)));
        assert_eq!(
            rig.dma(nvme(), read + 0x10, false),
            Dma::Passed(read + 0x10)
        );
        assert_eq!(rig.dma(nvme(), read, true), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), write, true), Dma::Passed(write));
        assert_eq!(rig.dma(nvme(), write, false), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), both, true), Dma::Passed(both));
        assert_eq!(rig.dma(nvme(), both, false), Dma::Passed(both));
        // Outside the grant: the neighbouring pages, the kept region, zero.
        for outside in [read - 4096, write + 4096, both + 4096, USB_REGION.0, 0] {
            assert_eq!(rig.dma(nvme(), outside, false), Dma::Blocked);
        }
        // No other requester gains anything from the grant: the other
        // target, the bridge above, another function of the same device.
        for other in [nic(), port(), bdf(4, 0, 1), bdf(4, 1, 0), xhci()] {
            assert_eq!(rig.dma(other, read, false), Dma::Blocked, "{other:?}");
            assert_eq!(rig.dma(other, both, true), Dma::Blocked, "{other:?}");
        }
        assert_eq!(rig.chips[1].violations(), [] as [&str; 0]);
        assert_eq!(
            session.grant(&mut rig.memory, nvme(), &[(read, Perm::Read)]),
            Err(Refusal::AlreadyGranted)
        );
        assert_eq!(
            session.grant(&mut rig.memory, xhci(), &[(read, Perm::Read)]),
            Err(Refusal::NotPlanned)
        );
        // A second target gets its own domain and none of the first's.
        assert_eq!(
            session.grant(&mut rig.memory, nic(), &[(0x0050_0000, Perm::ReadWrite)]),
            Ok((1, 3))
        );
        assert_eq!(rig.dma(nic(), 0x0050_0000, true), Dma::Passed(0x0050_0000));
        assert_eq!(rig.dma(nic(), read, false), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), 0x0050_0000, false), Dma::Blocked);
    }
}

#[test]
fn a_fault_is_recorded_attributed_and_cleared() {
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::Read)])
        .unwrap();
    assert_eq!(rig.dma(nvme(), 0x0099_9000, true), Dma::Blocked);
    assert_eq!(rig.dma(nic(), 0x0040_0000, false), Dma::Blocked);
    let mut seen = Vec::new();
    let summary = session.drain(|unit, fault| seen.push((unit, fault)));
    assert_eq!((summary.records, summary.overflow), (2, false));
    assert_eq!(
        seen[0],
        (
            1,
            Fault {
                requester: 0x0400,
                reason: 5,
                address: 0x0099_9000,
                write: true
            }
        )
    );
    // The target's fault names the target; the other requester's does not.
    assert_eq!(session.fault_target(1, &seen[0].1), Some(nvme()));
    assert_eq!(session.fault_target(0, &seen[0].1), None);
    assert_eq!((seen[1].1.requester, seen[1].1.write), (0x00fe, false));
    assert_eq!(session.fault_target(1, &seen[1].1), None);
    assert_eq!(session.drain(|_, _| panic!("cleared")).records, 0);
    // More faults than records: reported as overflow, never dropped quietly.
    for page in 0..6 {
        assert_eq!(rig.dma(nic(), page << 12, false), Dma::Blocked);
    }
    let summary = session.drain(|_, _| {});
    assert_eq!((summary.records, summary.overflow), (4, true));
    assert!(!session.drain(|_, _| {}).overflow);
    assert_eq!(session.lost(), None);
    // Once revoked the function is one more blocked requester: its later
    // faults are not a live target's, so nothing is revoked twice for them.
    session.revoke(&mut rig.memory, nvme()).unwrap();
    assert_eq!(rig.dma(nvme(), 0x0040_0000, false), Dma::Blocked);
    let mut late = Vec::new();
    session.drain(|unit, fault| late.push((unit, fault)));
    assert_eq!((late.len(), late[0].1.requester), (1, 0x0400));
    assert_eq!(session.fault_target(late[0].0, &late[0].1), None);
}

#[test]
fn a_revoked_target_reaches_nothing_even_through_what_the_unit_cached() {
    for ecap in [CLIENT_ECAP, CLIENT_ECAP & !QI] {
        let mut rig = Rig::new(parsed(&client()), &[(Script::Healthy, CLIENT_CAP, ecap); 2]);
        let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
        let page = 0x0040_0000;
        session
            .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
            .unwrap();
        session
            .grant(&mut rig.memory, nic(), &[(0x0050_0000, Perm::ReadWrite)])
            .unwrap();
        // The unit now holds the translation in its caches.
        assert_eq!(rig.dma(nvme(), page, true), Dma::Passed(page));
        assert_eq!(session.revoke(&mut rig.memory, nvme()), Ok(()));
        assert_eq!(rig.dma(nvme(), page, true), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), page, false), Dma::Blocked);
        // The other target is untouched, translation stayed on throughout,
        // and the function is not granted again this boot.
        assert_eq!(rig.dma(nic(), 0x0050_0000, true), Dma::Passed(0x0050_0000));
        assert_eq!(rig.chips[1].status() & STATUS_TES, STATUS_TES);
        assert_eq!(
            session.revoke(&mut rig.memory, nvme()),
            Err(Refusal::NotGranted)
        );
        assert_eq!(
            session.grant(&mut rig.memory, nvme(), &[(page, Perm::Read)]),
            Err(Refusal::AlreadyGranted)
        );
        assert_eq!(rig.chips[1].violations(), [] as [&str; 0]);
    }
}

#[test]
fn a_fault_overflow_withdraws_every_grant_even_where_bus_mastering_stays_on() {
    // Codex vtd-contain round 2, item 6. Overflow hides whether the target
    // faulted, so it is terminal; a target whose bus mastering reads back on
    // must then reach nothing, cached translation included.
    use super::super::service::{Next, after_read_out};
    for ecap in [CLIENT_ECAP, CLIENT_ECAP & !QI] {
        let mut rig = Rig::new(parsed(&client()), &[(Script::Healthy, CLIENT_CAP, ecap); 2]);
        let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
        let page = 0x0040_0000;
        session
            .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
            .unwrap();
        assert_eq!(rig.dma(nvme(), page, true), Dma::Passed(page));
        // A blocked master faults past the unit's four records.
        for attempt in 0..6 {
            assert_eq!(rig.dma(port(), 0x1000 * attempt, true), Dma::Blocked);
        }
        let summary = session.drain(|_, _| {});
        assert!(summary.overflow);
        assert_eq!(
            after_read_out(summary.overflow, false),
            Next::Terminal("fault-overflow")
        );
        assert_eq!(
            session.withdraw_all(&mut rig.memory),
            Withdrawal {
                withdrawn: 1,
                unconfirmed: 0
            }
        );
        // The target's next request, though the unit had it cached, and
        // translation stayed on throughout.
        assert_eq!(rig.dma(nvme(), page, true), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), page, false), Dma::Blocked);
        assert_eq!(rig.chips[1].status() & STATUS_TES, STATUS_TES);
        // The kept region stays.
        assert_eq!(
            rig.dma(xhci(), USB_REGION.0, true),
            Dma::Passed(USB_REGION.0)
        );
        assert_eq!(
            session.revoke(&mut rig.memory, nvme()),
            Err(Refusal::NotGranted)
        );
        assert_eq!(rig.chips[1].violations(), [] as [&str; 0]);
    }
    // A unit already lost takes no command: the context is still withdrawn
    // from memory, and the withdrawal is reported unconfirmed.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::ReadWrite)])
        .unwrap();
    session.units[1].as_mut().unwrap().lost = Some(SequenceRefusal::QueueFault);
    assert_eq!(
        session.withdraw_all(&mut rig.memory),
        Withdrawal {
            withdrawn: 0,
            unconfirmed: 1
        }
    );
    let root = session.units[1].as_ref().unwrap().root;
    assert_eq!(rig.memory.read(root, 2 * 4) & 1, 1);
    let context = rig.memory.read(root, 2 * 4) & ADDRESS;
    assert_eq!(rig.memory.read(context, 0), 0);
}

#[test]
fn a_revocation_the_unit_did_not_confirm_is_never_reported_withdrawn() {
    // Codex vtd-contain round 3, item 6: a revoke whose invalidation fails,
    // then the terminal transition. The unit may still serve the cached
    // grant, so the terminal must not say every context is withdrawn.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    let page = 0x0040_0000;
    session
        .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
        .unwrap();
    assert_eq!(rig.dma(nvme(), page, true), Dma::Passed(page));
    rig.chips[1].0.borrow_mut().script = Script::QueueStalls;
    assert!(matches!(
        session.revoke(&mut rig.memory, nvme()),
        Err(Refusal::Sequence { unit: 1, .. })
    ));
    // Why it matters: the cached translation still serves.
    assert_eq!(rig.dma(nvme(), page, true), Dma::Passed(page));
    assert_eq!(
        session.withdraw_all(&mut rig.memory),
        Withdrawal {
            withdrawn: 0,
            unconfirmed: 1
        }
    );
    // A confirmed revoke is not counted at all.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
        .unwrap();
    assert_eq!(session.revoke(&mut rig.memory, nvme()), Ok(()));
    assert_eq!(session.withdraw_all(&mut rig.memory), Withdrawal::default());
    // A revoke on a unit already lost withdraws in memory and is counted.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
        .unwrap();
    session.units[1].as_mut().unwrap().lost = Some(SequenceRefusal::QueueFault);
    assert_eq!(
        session.revoke(&mut rig.memory, nvme()),
        Err(Refusal::UnitLost { unit: 1 })
    );
    let root = session.units[1].as_ref().unwrap().root;
    let context = rig.memory.read(root, 2 * 4) & ADDRESS;
    assert_eq!(rig.memory.read(context, 0), 0);
    assert_eq!(session.withdraw_all(&mut rig.memory).unconfirmed, 1);
}

/// Codex review r1 #1: each grant's record after the terminal withdrawal
/// says what the unit confirmed. A context gone from memory on a unit that
/// did not complete the invalidation is recorded gone but unconfirmed,
/// never withdrawn. Does not compile at 8f187308 (no per-grant record).
#[test]
fn a_terminal_withdrawal_is_recorded_as_the_unit_confirmed_it() {
    let page = 0x0040_0000;
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
        .unwrap();
    assert_eq!(session.withdrawal(nvme()), Some((false, false)));
    session.units[1].as_mut().unwrap().lost = Some(SequenceRefusal::QueueFault);
    assert_eq!(session.withdraw_all(&mut rig.memory).unconfirmed, 1);
    assert_eq!(session.withdrawal(nvme()), Some((true, false)));
    // The same grant on a unit that completes the invalidation.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    session
        .grant(&mut rig.memory, nvme(), &[(page, Perm::ReadWrite)])
        .unwrap();
    assert_eq!(session.withdraw_all(&mut rig.memory).withdrawn, 1);
    assert_eq!(session.withdrawal(nvme()), Some((true, true)));
}

#[test]
fn a_grant_the_unit_did_not_confirm_is_never_reported_withdrawn() {
    // Codex vtd-contain round 4, item 4: the first grant publishes its
    // context, then its invalidation fails. The unit may have cached the
    // context, so the terminal transition must count it unconfirmed.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    rig.chips[1].0.borrow_mut().script = Script::QueueStalls;
    assert!(matches!(
        session.grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::ReadWrite)]),
        Err(Refusal::Sequence { unit: 1, .. })
    ));
    // Withdrawn in memory, and never granted again.
    let root = session.units[1].as_ref().unwrap().root;
    let context = rig.memory.read(root, 2 * 4) & ADDRESS;
    assert_eq!(rig.memory.read(context, 0), 0);
    assert_eq!(
        session.grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::ReadWrite)]),
        Err(Refusal::AlreadyGranted)
    );
    assert_eq!(
        session.withdraw_all(&mut rig.memory),
        Withdrawal {
            withdrawn: 0,
            unconfirmed: 1
        }
    );
}

#[test]
fn a_unit_that_does_not_snoop_is_refused_where_the_processor_cannot_write_back() {
    // Codex vtd-contain round 3, item 3: CLFLUSH is a CPUID feature. Without
    // it a unit with ECAP.C clear is refused before anything is written; a
    // unit that snoops needs no write-back and comes up.
    let mut rig = Rig::healthy(parsed(&client()));
    rig.memory.0.borrow_mut().clflush = false;
    let failure = expect_refusal(rig.bring_up(&POLICY, &[nvme()]));
    assert_eq!(
        failure.refusal,
        Refusal::Unit {
            unit: 1,
            refusal: UnitRefusal::NoWriteBack
        }
    );
    assert_eq!(failure.refusal.word(), "cpu-cannot-write-back");
    assert_eq!(failure.rollback, Rollback::default());
    assert_eq!(rig.memory.allocated(), 0);
    let mut rig = Rig::new(
        parsed(&client()),
        &[(Script::Healthy, CLIENT_CAP, CLIENT_ECAP | 1); 2],
    );
    rig.memory.0.borrow_mut().clflush = false;
    assert!(rig.bring_up(&POLICY, &[nvme()]).is_ok());
}

#[test]
fn a_unit_firmware_left_enabled_refuses_the_boot_before_any_write() {
    for (status, refusal) in [
        (STATUS_TES, UnitRefusal::TranslationActive),
        (STATUS_QIES, UnitRefusal::QueuedInvalidationActive),
        (1 << 25, UnitRefusal::InterruptRemappingActive),
    ] {
        // The second unit is the one found enabled: the first is admissible
        // and must still not be written.
        let mut rig = Rig::healthy(split());
        rig.chips[1].0.borrow_mut().status = status;
        let failure = expect_refusal(rig.bring_up(&POLICY, &[nic()]));
        assert_eq!(failure.refusal, Refusal::Unit { unit: 1, refusal });
        assert_eq!(failure.rollback, Rollback::default());
        // Not "off": the refusal is that firmware left something on.
        assert_eq!(failure.rollback.translation(), "as-found");
        assert_eq!((rig.chips[0].written(), rig.chips[1].written()), (0, 0));
        assert_eq!(rig.chips[1].status(), status);
        // No table frame was taken either.
        assert_eq!(rig.memory.allocated(), 0);
    }
    // A unit that does not answer is the same refusal shape.
    let mut rig = Rig::healthy(split());
    let plan = plan_under(&POLICY, &rig.table, &machine(), &[]).unwrap();
    let chips = rig.chips.clone();
    let failure = expect_refusal(Session::bring_up(
        &rig.table,
        &plan,
        |index, _| (index == 0).then(|| chips[0].clone()),
        &mut rig.memory,
        POLLS,
    ));
    assert_eq!(failure.refusal, Refusal::Window { unit: 1 });
    assert_eq!(rig.chips[0].written(), 0);
}

#[test]
fn a_unit_needing_write_buffer_flushes_refuses_the_boot_before_any_write() {
    // The second unit reports CAP.RWBF; the first is admissible and must
    // still not be written.
    let mut rig = Rig::new(
        split(),
        &[
            (Script::Healthy, CLIENT_CAP, CLIENT_ECAP),
            (Script::Healthy, CLIENT_CAP | RWBF, CLIENT_ECAP),
        ],
    );
    let failure = expect_refusal(rig.bring_up(&POLICY, &[nic()]));
    assert_eq!(
        failure.refusal,
        Refusal::Unit {
            unit: 1,
            refusal: UnitRefusal::WriteBuffer
        }
    );
    assert_eq!(failure.refusal.word(), "write-buffer-flush-unverified");
    assert_eq!(failure.rollback, Rollback::default());
    assert_eq!((rig.chips[0].written(), rig.chips[1].written()), (0, 0));
    assert_eq!(rig.memory.allocated(), 0);
    // Only a boot that wrote nothing may be reported as found.
    assert_eq!(
        (failure.rollback.translation(), failure.rollback.left()),
        ("as-found", "nothing")
    );
    let stuck = Rollback {
        written: 2,
        stuck: 1,
    };
    assert_eq!(stuck.translation(), "NOT-CONFIRMED-OFF");
    assert_eq!(stuck.left(), "root-pointer,queue-address,fault-log");
}

#[test]
fn a_caching_mode_unit_keeps_the_register_interface_though_it_offers_a_queue() {
    // Review F3: the reference leaves the queue off under caching mode.
    let mut rig = Rig::new(
        split(),
        &[
            (Script::Healthy, CLIENT_CAP | CM, CLIENT_ECAP),
            (Script::Healthy, CLIENT_CAP, CLIENT_ECAP),
        ],
    );
    let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
    let words: Vec<&str> = session.units().map(|u| u.enabled.unwrap().1).collect();
    assert_eq!(words, ["register", "queued"]);
    assert_eq!(rig.dma(nvme(), 0x0040_0000, false), Dma::Blocked);
    session
        .grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::Read)])
        .unwrap();
    assert_eq!(
        rig.dma(nvme(), 0x0040_0000, false),
        Dma::Passed(0x0040_0000)
    );
    let caching = &rig.chips[0];
    assert_eq!(caching.status() & STATUS_QIES, 0);
    assert_eq!(
        caching.wrote(QUEUE_TAIL).len() + caching.wrote(QUEUE_ADDRESS).len(),
        0
    );
    assert_eq!(
        caching.wrote(GLOBAL_COMMAND),
        [u64::from(COMMAND_SRTP), u64::from(COMMAND_TE)]
    );
    assert_eq!(caching.wrote(CONTEXT_COMMAND).len(), 2);
    assert_eq!(caching.violations(), [] as [&str; 0]);
}

#[test]
fn the_queue_wraps_and_ignores_reserved_head_bits() {
    let memory = Memory::new(8);
    let mut chip = Handle::new(Script::Healthy, CLIENT_CAP, CLIENT_ECAP, &memory);
    // Bits outside 18:4 of the head register are reserved: a unit that
    // returns some of them set is still at the offset the field holds.
    chip.0.borrow_mut().head_noise = (1 << 19) | 0xf | (1 << 63);
    let caps = admit_unit(
        &Live {
            version: 0x10,
            cap: CLIENT_CAP,
            ecap: CLIENT_ECAP,
            status: 0,
            protected: 0,
        },
        39,
        4096,
        1,
    )
    .unwrap();
    // The client unit does not snoop: descriptors are written back.
    let mut shared = memory.clone();
    let mut visible = Visible::new(&mut shared, &caps);
    let mut queue = Queue::open(&mut chip, &mut visible, &caps, POLLS).unwrap();
    // 256 descriptors of 16 bytes; each batch is three. 200 batches pass
    // the end of the page twice, and every one is completed by its wait.
    for batch in 1..=200u64 {
        assert_eq!(
            queue.invalidate_all(&mut chip, &mut visible, &caps, POLLS),
            Ok(()),
            "batch {batch}"
        );
        let tail = (batch * 3 % 256) << 4;
        assert_eq!(chip.wrote(QUEUE_TAIL).last(), Some(&tail));
        assert_eq!(chip.0.borrow().queue_head, tail);
        assert_eq!(memory.word(queue.frames()[1]) as u32, batch as u32);
    }
    // The tail register never left the page.
    assert!(chip.wrote(QUEUE_TAIL).iter().all(|tail| *tail < 4096));
    // A head that is really elsewhere is still refused.
    chip.0.borrow_mut().queue_head ^= 0x10;
    assert_eq!(
        queue.invalidate_all(&mut chip, &mut visible, &caps, POLLS),
        Err(SequenceRefusal::QueueBusy)
    );
}

#[test]
fn a_failed_step_turns_off_everything_this_boot_turned_on() {
    for (script, refusal) in [
        (Script::RootStalls, SequenceRefusal::RootPointerTimeout),
        (Script::EnableStalls, SequenceRefusal::EnableTimeout),
        (Script::QueueStalls, SequenceRefusal::QueueTimeout),
        (Script::QueueError, SequenceRefusal::QueueFault),
        (
            Script::QueueWrongBase,
            SequenceRefusal::QueueAddressReadback,
        ),
        (Script::QueueTailStuck, SequenceRefusal::QueueTailNonzero),
        (
            Script::QueueEnableStalls,
            SequenceRefusal::QueueEnableTimeout,
        ),
    ] {
        let mut rig = Rig::new(
            split(),
            &[
                (Script::Healthy, CLIENT_CAP, CLIENT_ECAP),
                (script, CLIENT_CAP, CLIENT_ECAP),
            ],
        );
        // Firmware left the fault event interrupt unmasked on the first.
        rig.chips[0].0.borrow_mut().fault_control = 0;
        rig.chips[1].0.borrow_mut().fault_control = 0x4000_0000;
        let failure = expect_refusal(rig.bring_up(&POLICY, &[nic()]));
        assert_eq!(
            failure.refusal,
            Refusal::Sequence { unit: 1, refusal },
            "{script:?}"
        );
        assert_eq!(
            failure.rollback,
            Rollback {
                written: 2,
                stuck: 0
            },
            "{script:?}"
        );
        for chip in &rig.chips {
            // Translation and the queue are off again, the fault mask is as
            // found, and requests pass as they did before this boot.
            assert_eq!(chip.status() & (STATUS_TES | STATUS_QIES), 0, "{script:?}");
            let last = *chip.wrote(GLOBAL_COMMAND).last().unwrap() as u32;
            assert_eq!(last & (COMMAND_TE | COMMAND_QIE), 0, "{script:?}");
            assert_eq!(chip.dma(nic(), 0x10_0000, true), Dma::Passed(0x10_0000));
        }
        assert_eq!(rig.chips[0].0.borrow().fault_control, 0);
        assert_eq!(rig.chips[1].0.borrow().fault_control, 0x4000_0000);
        // Review F11: off, but not as found. The first unit still holds
        // this boot's root table address, and the report says so.
        assert_ne!(rig.chips[0].0.borrow().root_written, 0);
        assert_eq!(
            (failure.rollback.translation(), failure.rollback.left()),
            ("off", "root-pointer,queue-address,fault-log")
        );
        // A translation enable that timed out is still withdrawn: the last
        // command follows the request and does not carry it.
        if script == Script::EnableStalls {
            let commands = rig.chips[1].wrote(GLOBAL_COMMAND);
            let asked = commands
                .iter()
                .position(|value| *value as u32 & COMMAND_TE != 0)
                .unwrap();
            assert!(asked < commands.len() - 1);
        }
    }
    // An enable that will not read back clear is reported, not hidden.
    let mut rig = Rig::new(
        split(),
        &[
            (Script::DisableStuck, CLIENT_CAP, CLIENT_ECAP),
            (Script::RootStalls, CLIENT_CAP, CLIENT_ECAP),
        ],
    );
    let failure = expect_refusal(rig.bring_up(&POLICY, &[]));
    assert_eq!(
        failure.rollback,
        Rollback {
            written: 2,
            stuck: 1
        }
    );
    // No frame: refused with no register written.
    let mut rig = Rig::healthy(split());
    rig.memory.0.borrow_mut().left = 1;
    let failure = expect_refusal(rig.bring_up(&POLICY, &[]));
    assert_eq!(failure.refusal, Refusal::Memory);
    assert_eq!((rig.chips[0].written(), rig.chips[1].written()), (0, 0));
}

#[test]
fn the_queue_is_used_where_offered_and_the_registers_where_not() {
    let mut rig = Rig::new(
        split(),
        &[
            (Script::Healthy, CLIENT_CAP, CLIENT_ECAP),
            (Script::Healthy, CLIENT_CAP | CM, CLIENT_ECAP & !QI),
        ],
    );
    let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
    let words: Vec<&str> = session.units().map(|u| u.enabled.unwrap().1).collect();
    assert_eq!(words, ["queued", "register"]);
    // Caching mode: the unit now remembers that the function had no entry,
    // so the grant below is visible only because it invalidates.
    assert_eq!(rig.dma(nic(), 0x0040_0000, false), Dma::Blocked);
    for function in [nvme(), nic()] {
        session
            .grant(&mut rig.memory, function, &[(0x0040_0000, Perm::Read)])
            .unwrap();
    }
    let (queued, register) = (&rig.chips[0], &rig.chips[1]);
    // Queued: the root pointer and its two register invalidations come
    // first, with the queue still off (the reference's order); then the
    // queue, proven by one batch; then translation. Each batch is two
    // invalidations and a wait (the proof, then the grant), and once the
    // queue is on neither invalidation register is written again.
    let commands = queued.wrote(GLOBAL_COMMAND);
    assert_eq!(
        commands,
        [
            u64::from(COMMAND_SRTP),
            u64::from(COMMAND_QIE),
            u64::from(COMMAND_QIE | COMMAND_TE),
        ]
    );
    assert_eq!(queued.wrote(QUEUE_TAIL), [0, 3 << 4, 6 << 4]);
    let offsets: Vec<u64> = queued.0.borrow().writes.iter().map(|w| w.0).collect();
    let first_queue = offsets.iter().position(|o| *o == QUEUE_TAIL).unwrap();
    for register in [CONTEXT_COMMAND, IOTLB] {
        assert_eq!(queued.wrote(register).len(), 1);
        let at = offsets.iter().position(|o| *o == register).unwrap();
        assert!(at < first_queue);
    }
    let base = queued.wrote(QUEUE_ADDRESS)[0];
    let descriptor = |index: u64| {
        (
            rig.memory.word(base + index * 16),
            rig.memory.word(base + index * 16 + 8),
        )
    };
    assert_eq!(descriptor(0), (0x11, 0));
    // Global IOTLB invalidation draining reads and writes (DRD and DWD).
    assert_eq!(descriptor(1), (0xd2, 0));
    let (wait, status) = descriptor(2);
    assert_eq!(wait, 0x25 | (1 << 32));
    assert_eq!(
        rig.memory.word(status) as u32,
        2,
        "the second wait's status"
    );
    // Register: both global requests per batch, and no queue register.
    assert_eq!(register.wrote(CONTEXT_COMMAND).len(), 2);
    assert_eq!(register.wrote(IOTLB).len(), 2);
    assert_eq!(
        register.wrote(QUEUE_TAIL).len() + register.wrote(QUEUE_ADDRESS).len(),
        0
    );
    for chip in &rig.chips {
        assert_eq!(chip.violations(), [] as [&str; 0]);
        assert_eq!(chip.status() & STATUS_TES, STATUS_TES);
    }
    assert_eq!(
        rig.dma(nvme(), 0x0040_0000, false),
        Dma::Passed(0x0040_0000)
    );
    assert_eq!(rig.dma(nic(), 0x0040_0000, false), Dma::Passed(0x0040_0000));
}

#[test]
fn a_unit_that_stops_completing_invalidations_is_lost_and_grants_nothing() {
    for (script, refusal) in [
        (Script::QueueStalls, SequenceRefusal::QueueTimeout),
        (Script::QueueError, SequenceRefusal::QueueFault),
    ] {
        let mut rig = Rig::healthy(parsed(&client()));
        let mut session = rig.bring_up(&POLICY, &[nvme(), nic()]).unwrap();
        rig.chips[1].0.borrow_mut().script = script;
        assert_eq!(
            session.grant(&mut rig.memory, nvme(), &[(0x0040_0000, Perm::Read)]),
            Err(Refusal::Sequence { unit: 1, refusal })
        );
        assert_eq!(session.lost(), Some((1, refusal)));
        // The context entry was withdrawn: the function is still blocked,
        // and the unit takes no further grant.
        assert_eq!(rig.dma(nvme(), 0x0040_0000, false), Dma::Blocked);
        assert_eq!(
            session.grant(&mut rig.memory, nic(), &[(0x0050_0000, Perm::Read)]),
            Err(Refusal::UnitLost { unit: 1 })
        );
    }
    // A queue error seen at a fault read-out loses the unit too.
    let mut rig = Rig::healthy(parsed(&client()));
    let mut session = rig.bring_up(&POLICY, &[nvme()]).unwrap();
    rig.chips[1].0.borrow_mut().fault_status |= 1 << 6;
    session.drain(|_, _| {});
    assert_eq!(session.lost(), Some((1, SequenceRefusal::QueueFault)));
}

#[test]
fn oq2_alternative_a_graphics_unit_enabled_blocks_the_display_but_for_its_region() {
    let policy = Policy {
        graphics: GraphicsPolicy::DenyByDefault,
        ..POLICY
    };
    let mut rig = Rig::healthy(parsed(&client()));
    let session = rig.bring_up(&policy, &[nic()]).unwrap();
    assert!(session.units().all(|unit| unit.enabled.is_some()));
    assert_eq!(rig.chips[0].status() & STATUS_TES, STATUS_TES);
    assert_eq!(rig.dma(gpu(), 0x1234_5000, true), Dma::Blocked);
    assert_eq!(
        rig.dma(gpu(), GPU_REGION.0, true),
        Dma::Passed(GPU_REGION.0)
    );
    assert_eq!(
        rig.dma(gpu(), GPU_REGION.1, false),
        Dma::Passed(GPU_REGION.1)
    );
    assert_eq!(rig.dma(gpu(), GPU_REGION.1 + 1, false), Dma::Blocked);
    assert_eq!(rig.dma(gpu(), USB_REGION.0, false), Dma::Blocked);
    let kept: Vec<(Bdf, u8)> = session.kept().map(|k| (k.function, k.unit)).collect();
    assert_eq!(kept, [(xhci(), 1), (gpu(), 0)]);
}

#[test]
fn oq1_alternative_any_region_refuses_the_plan() {
    let policy = Policy {
        regions: RegionPolicy::RefuseAny,
        ..POLICY
    };
    assert_eq!(
        plan_under(&policy, &parsed(&client()), &machine(), &[nic()]),
        Err(select::Refusal::RegionsPresent)
    );
    assert_eq!(
        plan_under(&policy, &parsed(&client()), &machine(), &[]),
        Err(select::Refusal::RegionsPresent)
    );
    // A table without regions is unaffected by the policy.
    let plan = plan_under(&policy, &split(), &machine(), &[nic()]).unwrap();
    assert_eq!(
        Ok(plan),
        plan_under(&POLICY, &split(), &machine(), &[nic()])
    );
}

#[test]
fn a_kept_region_larger_than_the_bound_refuses_before_any_write() {
    let huge = parsed(&table(
        39,
        &[
            drhd(1, B, &[]),
            rmrr(
                0x7a00_0000,
                0x7a00_0000 + (REGION_PAGES + 1) * 4096 - 1,
                &[scope(1, 0, 0, &[(20, 0)])],
            ),
        ],
    ));
    let mut rig = Rig::healthy(huge);
    let failure = expect_refusal(rig.bring_up(&POLICY, &[]));
    assert_eq!(failure.refusal, Refusal::RegionSize { region: 0 });
    assert_eq!(rig.chips[0].written(), 0);
}

#[test]
fn refusal_words_are_named() {
    assert_eq!(Refusal::Window { unit: 0 }.word(), "unit-window");
    assert_eq!(
        Refusal::Unit {
            unit: 3,
            refusal: UnitRefusal::TranslationActive
        }
        .word(),
        "translation-already-enabled"
    );
    assert_eq!(
        Refusal::Sequence {
            unit: 3,
            refusal: SequenceRefusal::QueueTimeout
        }
        .word(),
        "queue-wait-timeout"
    );
    assert_eq!(Refusal::UnitLost { unit: 3 }.unit(), Some(3));
    assert_eq!(Refusal::Memory.unit(), None);
}

#[test]
fn trusted_console_keeps_only_its_reserved_memory_after_withdrawal() {
    for terminal in [false, true] {
        let mut rig = Rig::healthy(parsed(&client()));
        let targets = [nvme(), xhci()];
        assert!(matches!(
            select::plan(&rig.table, &machine(), &targets),
            Err(select::Refusal::RmrrTarget { .. })
        ));
        let plan = select::console_plan(&rig.table, &machine(), &targets, xhci()).unwrap();
        let mut session = Session::bring_up(
            &rig.table,
            &plan,
            |index, _| Some(rig.chips[index as usize].clone()),
            &mut rig.memory,
            POLLS,
        )
        .unwrap();
        let page = 0x0040_0000;
        assert_eq!(
            rig.dma(xhci(), USB_REGION.0, true),
            Dma::Passed(USB_REGION.0)
        );
        assert_eq!(rig.dma(xhci(), page, true), Dma::Blocked);
        session
            .grant(&mut rig.memory, nvme(), &[(page + 4096, Perm::ReadWrite)])
            .unwrap();
        session
            .grant(&mut rig.memory, xhci(), &[(page, Perm::ReadWrite)])
            .unwrap();
        assert_eq!(rig.dma(xhci(), page, true), Dma::Passed(page));
        assert_eq!(
            rig.dma(xhci(), USB_REGION.1, true),
            Dma::Passed(USB_REGION.1)
        );
        assert_eq!(rig.dma(xhci(), page + 4096, true), Dma::Blocked);
        assert_eq!(rig.dma(nvme(), USB_REGION.0, true), Dma::Blocked);
        if terminal {
            assert_eq!(session.withdraw_all(&mut rig.memory).withdrawn, 2);
        } else {
            session.revoke(&mut rig.memory, xhci()).unwrap();
            assert_eq!(rig.dma(nvme(), page + 4096, true), Dma::Passed(page + 4096));
        }
        assert_eq!(rig.dma(xhci(), page, true), Dma::Blocked);
        assert_eq!(
            rig.dma(xhci(), USB_REGION.0, true),
            Dma::Passed(USB_REGION.0)
        );
        assert_eq!(rig.dma(xhci(), USB_REGION.1 + 1, true), Dma::Blocked);
        assert_eq!(rig.memory.unflushed(), 0);
    }
}

#[test]
fn a_failed_console_grant_never_publishes_partial_pages_on_retry() {
    for stall in [false, true] {
        let mut rig = Rig::healthy(parsed(&client()));
        let plan = select::console_plan(&rig.table, &machine(), &[xhci()], xhci()).unwrap();
        let mut session = Session::bring_up(
            &rig.table,
            &plan,
            |index, _| Some(rig.chips[index as usize].clone()),
            &mut rig.memory,
            POLLS,
        )
        .unwrap();
        let page = 0x0040_0000;
        if stall {
            rig.chips[1].0.borrow_mut().script = Script::QueueStalls;
            assert!(matches!(
                session.grant(&mut rig.memory, xhci(), &[(page, Perm::ReadWrite)]),
                Err(Refusal::Sequence { .. })
            ));
            assert_eq!(session.withdraw_all(&mut rig.memory).unconfirmed, 1);
        } else {
            assert_eq!(
                session.grant(
                    &mut rig.memory,
                    xhci(),
                    &[(page, Perm::ReadWrite), (USB_REGION.0, Perm::Read)]
                ),
                Err(Refusal::Map(MapRefusal::Mapped))
            );
        }
        assert!(
            session
                .grant(&mut rig.memory, xhci(), &[(page + 4096, Perm::Read)])
                .is_err()
        );
        // Read the actual in-memory root regardless of stale hardware caches.
        let kept = session.kept().find(|k| k.function == xhci()).unwrap();
        let root = session.units[1].as_ref().unwrap().root;
        let context = rig.memory.read(root, 0) & ADDRESS;
        assert_eq!(rig.memory.read(context, 20 * 16) & ADDRESS, kept.top);
        if !stall {
            assert_eq!(
                rig.dma(xhci(), USB_REGION.0, true),
                Dma::Passed(USB_REGION.0)
            );
            assert_eq!(rig.dma(xhci(), page, true), Dma::Blocked);
        }
    }
}

#[test]
fn queue_open_diagnoses_failures_before_first_submission() {
    let caps = admit_unit(
        &Live {
            version: 0x10,
            cap: CLIENT_CAP,
            ecap: CLIENT_ECAP,
            status: 0,
            protected: 0,
        },
        39,
        4096,
        1,
    )
    .unwrap();
    for (left, base, head, expected) in [
        (1, 4096, 0, "queue-allocation"),
        (2, 4097, 0, "queue-frame-address"),
        (2, (1 << 39) - 4096, 0, "queue-frame-address"),
        (2, 8192, 0, "queue-iqa-readback"),
        (2, 8192, 0, "queue-iqt-nonzero"),
        (2, 4096, 16, "queue-iqh-nonzero"),
    ] {
        let mut memory = Memory::new(left);
        memory.0.borrow_mut().next = base;
        let mut chip = Handle::new(Script::Healthy, CLIENT_CAP, CLIENT_ECAP, &memory);
        chip.0.borrow_mut().queue_head = head;
        chip.0.borrow_mut().script = match expected {
            "queue-iqa-readback" => Script::QueueWrongBase,
            "queue-iqt-nonzero" => Script::QueueTailStuck,
            _ => Script::Healthy,
        };
        assert_eq!(
            Queue::open(&mut chip, &mut memory, &caps, POLLS)
                .unwrap_err()
                .word(),
            expected
        );
        assert!(chip.wrote(QUEUE_TAIL).iter().all(|tail| *tail == 0));
        if expected == "queue-iqa-readback" {
            assert_eq!(chip.wrote(GLOBAL_COMMAND), [u64::from(COMMAND_QIE)]);
        } else {
            assert!(chip.wrote(GLOBAL_COMMAND).is_empty());
        }
    }
}

#[test]
fn every_named_target_can_coexist_and_retire_independently() {
    let mut functions = vec![
        nvme(),
        nic(),
        xhci(),
        bdf(0, 23, 0),
        bdf(0, 31, 3),
        bdf(0, 25, 0),
    ];
    assert_eq!(functions.len(), crate::dma_contain::Name::ALL.len());
    for bank in 1..crate::amdvi::USB_BANKS {
        functions.push(bdf(0, 5 + bank as u8, 0));
    }
    for bank in 1..crate::amdvi::STORAGE_BANKS {
        functions.push(bdf(0, 10 + bank as u8, 0));
    }
    for bank in 1..crate::amdvi::STORAGE_BANKS {
        functions.push(bdf(0, 14 + bank as u8, 0));
    }
    assert_eq!(functions.len(), MAX_TARGETS);
    let page = |index: usize| 0x0040_0000 + (index as u64) * 4096;
    for _ in 0..functions.len() {
        functions.rotate_left(1);
        let mut rig = Rig::healthy(split());
        let mut session = rig.bring_up(&POLICY, &functions).unwrap();
        for (i, &function) in functions.iter().enumerate() {
            session
                .grant(&mut rig.memory, function, &[(page(i), Perm::ReadWrite)])
                .unwrap();
        }
        for (i, &function) in functions.iter().enumerate() {
            assert_eq!(rig.dma(function, page(i), true), Dma::Passed(page(i)));
            for j in 0..functions.len() {
                if i != j {
                    assert_eq!(rig.dma(function, page(j), false), Dma::Blocked);
                }
            }
        }
        session.revoke(&mut rig.memory, functions[0]).unwrap();
        assert_eq!(
            session.grant(&mut rig.memory, functions[0], &[(page(0), Perm::Read)]),
            Err(Refusal::AlreadyGranted)
        );
        assert_eq!(rig.dma(functions[0], page(0), true), Dma::Blocked);
        for (i, &function) in functions.iter().enumerate().skip(1) {
            assert_eq!(rig.dma(function, page(i), true), Dma::Passed(page(i)));
        }
    }
}
