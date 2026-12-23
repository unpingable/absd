//! One remapping unit's register sequence and tables, behind seams (#117).
//! Pure: the kernel supplies [`Registers`] over the unit's MMIO window and
//! [`TableMemory`] over frames (src/vtd_contain.rs); host tests supply a
//! model. The installer also exercises this path on an emulated unit.
//!
//! Original implementation, written from memory of Intel D51397-016
//! revision 4.1 and not from the document: root and
//! context entries 9.1 and 9.3, second-level entries 9.8, register-based
//! invalidation 6.5.1, Global Command 11.4.4, Global Status 11.4.5, Root
//! Table Address 11.4.6, Context Command 11.4.7, IOTLB Invalidate 11.4.8,
//! Fault Status 11.4.9, Fault Event Control 11.4.10 and Fault Recording
//! 11.4.14. No QEMU or Linux implementation is incorporated. These section
//! numbers, and every one in this file, were written from memory and have
//! NOT been checked against the document (HOLES). The queued invalidation
//! interface below (queue registers at 80h, 88h and 90h, descriptor types
//! 1, 2 and 5, QIE/QIES bit 26, fault status IQE/ICE/ITE bits 4 to 6) is
//! likewise the author's reading and cites no section. An independent
//! review compared the constants and the order with FreeBSD's BSD-licensed
//! driver (sys/x86/iommu); where this file follows that driver's order or
//! masks it says so, and no text of it is incorporated.
//!
//! Every wait is a bounded number of status reads. A refusal names the step
//! that did not complete; translation is enabled only after the root
//! pointer and both global invalidations completed and read back.

use super::select::{CAP_PHMR, CAP_PLMR, Live, STATUS_TES, UnitCaps};
use super::{Fault, Perm};
use crate::dmar::Bdf;

pub const VERSION: u64 = 0x00;
pub const CAPABILITY: u64 = 0x08;
pub const EXTENDED_CAPABILITY: u64 = 0x10;
pub const GLOBAL_COMMAND: u64 = 0x18;
pub const GLOBAL_STATUS: u64 = 0x1c;
pub const ROOT_TABLE: u64 = 0x20;
pub const CONTEXT_COMMAND: u64 = 0x28;
pub const FAULT_STATUS: u64 = 0x34;
pub const FAULT_CONTROL: u64 = 0x38;
pub const PROTECTED_MEMORY: u64 = 0x64;

pub const COMMAND_TE: u32 = 1 << 31;
pub const COMMAND_SRTP: u32 = 1 << 30;
pub const COMMAND_QIE: u32 = 1 << 26;
pub const QUEUE_HEAD: u64 = 0x80;
pub const QUEUE_TAIL: u64 = 0x88;
pub const QUEUE_ADDRESS: u64 = 0x90;
/// One 4 KiB page of 128-bit descriptors (queue size field 0).
pub const QUEUE_ENTRIES: u16 = 256;
const DESCRIPTOR_CONTEXT: u64 = 1;
const DESCRIPTOR_IOTLB: u64 = 2;
const DESCRIPTOR_WAIT: u64 = 5;
/// Granularity field 01b in both invalidation descriptors: global.
const DESCRIPTOR_GLOBAL: u64 = 1 << 4;
const DESCRIPTOR_IOTLB_DRAIN_WRITES: u64 = 1 << 6;
const DESCRIPTOR_IOTLB_DRAIN_READS: u64 = 1 << 7;
/// Wait descriptor: write the status data to the status address.
const DESCRIPTOR_WAIT_STATUS: u64 = 1 << 5;
/// Invalidation queue error, completion error, time-out.
pub const FAULT_STATUS_QUEUE: u32 = 0x70;
const STATUS_RTPS: u32 = 1 << 30;
/// GSTS with the one-shot status bits (RTPS, FLS, WBFS, IRTPS) cleared:
/// what 11.4.4 says to carry into a Global Command write.
const STATUS_PERSISTENT: u32 = 0x96ff_ffff;
pub const FAULT_INTERRUPT_MASK: u32 = 1 << 31;
/// PFO, PPF, AFO, APF, IQE, ICE, ITE.
pub const FAULT_STATUS_ANY: u32 = 0x7f;
pub const FAULT_STATUS_OVERFLOW: u32 = 1;
pub const BUSY: u64 = 1 << 63;
/// Context Command CIRG and IOTLB IIRG: global invalidation.
const CONTEXT_GLOBAL: u64 = 1 << 61;
const IOTLB_GLOBAL: u64 = 1 << 60;
const IOTLB_DRAIN_READS: u64 = 1 << 49;
const IOTLB_DRAIN_WRITES: u64 = 1 << 48;
const RECORD_FAULT: u64 = 1 << 63;

/// A unit's register window. Offsets are from the DRHD base.
pub trait Registers {
    fn read32(&mut self, offset: u64) -> u32;
    fn read64(&mut self, offset: u64) -> u64;
    fn write32(&mut self, offset: u64, value: u32);
    fn write64(&mut self, offset: u64, value: u64);
}

/// The registers `select::admit_unit` judges. Reads only.
pub fn read_live(registers: &mut impl Registers) -> Live {
    let cap = registers.read64(CAPABILITY);
    Live {
        version: registers.read32(VERSION),
        cap,
        ecap: registers.read64(EXTENDED_CAPABILITY),
        status: registers.read32(GLOBAL_STATUS),
        protected: if cap & (CAP_PLMR | CAP_PHMR) != 0 && cap != u64::MAX {
            registers.read32(PROTECTED_MEMORY)
        } else {
            0
        },
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceRefusal {
    /// Translation was on (or came on) where this sequence needs it off, or
    /// the reverse.
    TranslationState,
    /// The root table address is not a 4 KiB aligned address in the width.
    RootAddress,
    /// The fault event interrupt mask did not read back set.
    FaultMask,
    /// Fault records or status left from before this boot would not clear.
    StaleFaults,
    RootReadback,
    RootPointerTimeout,
    /// An invalidation was already in flight.
    InvalidationBusy,
    ContextTimeout,
    /// The unit reported a narrower context invalidation than asked.
    ContextGranularity,
    IotlbTimeout,
    IotlbGranularity,
    EnableTimeout,
    QueueAllocation,
    QueueFrameAddress,
    QueueAddressReadback,
    QueueHeadNonzero,
    QueueTailNonzero,
    QueueEnableTimeout,
    /// The unit's head is not where this code left the tail.
    QueueBusy,
    /// Fault status reports a queue error, completion error or time-out.
    QueueFault,
    /// The wait descriptor's status was not written inside the bound.
    QueueTimeout,
    /// Translation or the queue did not read back off.
    DisableTimeout,
}

impl SequenceRefusal {
    pub fn word(&self) -> &'static str {
        match self {
            SequenceRefusal::TranslationState => "translation-state",
            SequenceRefusal::RootAddress => "root-address",
            SequenceRefusal::FaultMask => "fault-mask",
            SequenceRefusal::StaleFaults => "preexisting-fault-status",
            SequenceRefusal::RootReadback => "root-readback",
            SequenceRefusal::RootPointerTimeout => "root-pointer-timeout",
            SequenceRefusal::InvalidationBusy => "invalidation-busy",
            SequenceRefusal::ContextTimeout => "context-invalidation-timeout",
            SequenceRefusal::ContextGranularity => "context-granularity",
            SequenceRefusal::IotlbTimeout => "iotlb-invalidation-timeout",
            SequenceRefusal::IotlbGranularity => "iotlb-granularity",
            SequenceRefusal::EnableTimeout => "translation-enable-timeout",
            SequenceRefusal::QueueAllocation => "queue-allocation",
            SequenceRefusal::QueueFrameAddress => "queue-frame-address",
            SequenceRefusal::QueueAddressReadback => "queue-iqa-readback",
            SequenceRefusal::QueueHeadNonzero => "queue-iqh-nonzero",
            SequenceRefusal::QueueTailNonzero => "queue-iqt-nonzero",
            SequenceRefusal::QueueEnableTimeout => "queue-enable-timeout",
            SequenceRefusal::QueueBusy => "queue-busy",
            SequenceRefusal::QueueFault => "queue-fault",
            SequenceRefusal::QueueTimeout => "queue-wait-timeout",
            SequenceRefusal::DisableTimeout => "disable-timeout",
        }
    }
}

/// The queue head register's offset field (bits 18:4); the rest is reserved
/// and is not compared (the BSD reference masks the same field,
/// DMAR_IQH_MASK in intel_reg.h).
const QUEUE_OFFSET_MASK: u64 = 0x7fff0;

fn queue_head(registers: &mut impl Registers) -> u64 {
    registers.read64(QUEUE_HEAD) & QUEUE_OFFSET_MASK
}

/// At most `polls` evaluations of `ready`.
fn wait<R: Registers>(
    registers: &mut R,
    polls: u32,
    mut ready: impl FnMut(&mut R) -> bool,
) -> bool {
    for _ in 0..polls {
        if ready(registers) {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Sets one Global Command bit, carrying the persistent enables (11.4.4).
fn command(registers: &mut impl Registers, bit: u32) {
    let status = registers.read32(GLOBAL_STATUS);
    let carried = if cfg!(absd_mutant_vtd_command_carries_one_shot) {
        status
    } else {
        status & STATUS_PERSISTENT
    };
    registers.write32(GLOBAL_COMMAND, carried | bit);
}

/// Invalidates the whole context cache and the whole IOTLB, in that order.
/// No write-buffer flush: a unit that needs one (CAP.RWBF) is refused at
/// admission (`select::UnitRefusal::WriteBuffer`). (11.4.4 SRTP: both
/// global invalidations follow a root pointer change; 6.5.1: context cache
/// before IOTLB). Used after every table change: nothing here relies on
/// selective invalidation.
pub fn invalidate_all(
    registers: &mut impl Registers,
    caps: &UnitCaps,
    polls: u32,
) -> Result<(), SequenceRefusal> {
    if registers.read64(CONTEXT_COMMAND) & BUSY != 0
        || registers.read64(caps.iotlb_offset) & BUSY != 0
    {
        return Err(SequenceRefusal::InvalidationBusy);
    }
    registers.write64(CONTEXT_COMMAND, BUSY | CONTEXT_GLOBAL);
    if !wait(registers, polls, |r| r.read64(CONTEXT_COMMAND) & BUSY == 0) {
        return Err(SequenceRefusal::ContextTimeout);
    }
    // CAIG (60:59) reports what was done: 01b is global.
    if (registers.read64(CONTEXT_COMMAND) >> 59) & 3 != 1
        && !cfg!(absd_mutant_vtd_granularity_unchecked)
    {
        return Err(SequenceRefusal::ContextGranularity);
    }
    let drain = if caps.drd { IOTLB_DRAIN_READS } else { 0 }
        | if caps.dwd { IOTLB_DRAIN_WRITES } else { 0 };
    registers.write64(caps.iotlb_offset, BUSY | IOTLB_GLOBAL | drain);
    if !wait(registers, polls, |r| {
        r.read64(caps.iotlb_offset) & BUSY == 0
    }) {
        return Err(SequenceRefusal::IotlbTimeout);
    }
    // IAIG (58:57), likewise.
    if (registers.read64(caps.iotlb_offset) >> 57) & 3 != 1
        && !cfg!(absd_mutant_vtd_granularity_unchecked)
    {
        return Err(SequenceRefusal::IotlbGranularity);
    }
    Ok(())
}

/// The queued invalidation interface of one unit: one page of descriptors
/// and one page holding the wait descriptor's status word, both retained
/// for the boot. Only this code moves the tail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Queue {
    base: u64,
    status: u64,
    tail: u16,
    sequence: u32,
}

impl Queue {
    /// Enable an empty queue. Some units expose only the address latched
    /// by enable. Check the active address before the first submission.
    /// The session owns rollback even if enable or readback fails.
    pub fn open(
        registers: &mut impl Registers,
        memory: &mut impl TableMemory,
        caps: &UnitCaps,
        polls: u32,
    ) -> Result<Queue, SequenceRefusal> {
        let base = memory.allocate().ok_or(SequenceRefusal::QueueAllocation)?;
        let status = memory.allocate().ok_or(SequenceRefusal::QueueAllocation)?;
        if (base | status) & 4095 != 0 || (base | status) >> caps.haw != 0 {
            return Err(SequenceRefusal::QueueFrameAddress);
        }
        registers.write64(QUEUE_TAIL, 0);
        // 128-bit descriptors (bit 11 clear), 256 entries (size field 0).
        registers.write64(QUEUE_ADDRESS, base);
        // An empty queue cannot fetch a descriptor while the active base
        // is still unverified. IQT and IQH use the same offset field.
        if registers.read64(QUEUE_TAIL) & QUEUE_OFFSET_MASK != 0 {
            return Err(SequenceRefusal::QueueTailNonzero);
        }
        if queue_head(registers) != 0 {
            return Err(SequenceRefusal::QueueHeadNonzero);
        }
        command(registers, COMMAND_QIE);
        if !wait(registers, polls, |r| {
            r.read32(GLOBAL_STATUS) & super::select::STATUS_QIES != 0
        }) {
            return Err(SequenceRefusal::QueueEnableTimeout);
        }
        if registers.read64(QUEUE_ADDRESS) != base {
            return Err(SequenceRefusal::QueueAddressReadback);
        }
        Ok(Queue {
            base,
            status,
            tail: 0,
            sequence: 0,
        })
    }

    pub fn frames(&self) -> [u64; 2] {
        [self.base, self.status]
    }

    fn push(&mut self, memory: &mut impl TableMemory, low: u64, high: u64) {
        let index = usize::from(self.tail) * 2;
        memory.write(self.base, index, low);
        memory.write(self.base, index + 1, high);
        self.tail = (self.tail + 1) % QUEUE_ENTRIES;
    }

    /// Submits `descriptors` followed by a wait descriptor and returns only
    /// when the unit has written that wait's status, inside the bound, with
    /// no queue fault and the head at the tail.
    fn run(
        &mut self,
        registers: &mut impl Registers,
        memory: &mut impl TableMemory,
        descriptors: &[(u64, u64)],
        polls: u32,
    ) -> Result<(), SequenceRefusal> {
        let at = u64::from(self.tail) << 4;
        if queue_head(registers) != at {
            return Err(SequenceRefusal::QueueBusy);
        }
        if registers.read32(FAULT_STATUS) & FAULT_STATUS_QUEUE != 0 {
            return Err(SequenceRefusal::QueueFault);
        }
        for &(low, high) in descriptors {
            self.push(memory, low, high);
        }
        self.sequence = self.sequence.wrapping_add(1).max(1);
        memory.write(self.status, 0, 0);
        let wait_low = DESCRIPTOR_WAIT | DESCRIPTOR_WAIT_STATUS | (u64::from(self.sequence) << 32);
        self.push(memory, wait_low, self.status);
        registers.write64(QUEUE_TAIL, u64::from(self.tail) << 4);
        let (status, sequence) = (self.status, self.sequence);
        // Each poll reads a register, so the bound is paced by the unit's
        // side of the bus and not by memory reads; a queue error ends it.
        let done = wait(registers, polls, |r| {
            r.read32(FAULT_STATUS) & FAULT_STATUS_QUEUE != 0
                || memory.read(status, 0) as u32 == sequence
        });
        if registers.read32(FAULT_STATUS) & FAULT_STATUS_QUEUE != 0
            && !cfg!(absd_mutant_vtd_queue_fault_ignored)
        {
            return Err(SequenceRefusal::QueueFault);
        }
        if !done && !cfg!(absd_mutant_vtd_wait_unchecked) {
            return Err(SequenceRefusal::QueueTimeout);
        }
        if queue_head(registers) != u64::from(self.tail) << 4
            && !cfg!(absd_mutant_vtd_wait_unchecked)
        {
            return Err(SequenceRefusal::QueueBusy);
        }
        Ok(())
    }

    /// The whole context cache, then the whole IOTLB, then a wait: the
    /// queued form of [`invalidate_all`].
    pub fn invalidate_all(
        &mut self,
        registers: &mut impl Registers,
        memory: &mut impl TableMemory,
        caps: &UnitCaps,
        polls: u32,
    ) -> Result<(), SequenceRefusal> {
        let drain = if caps.drd {
            DESCRIPTOR_IOTLB_DRAIN_READS
        } else {
            0
        } | if caps.dwd {
            DESCRIPTOR_IOTLB_DRAIN_WRITES
        } else {
            0
        };
        self.run(
            registers,
            memory,
            &[
                (DESCRIPTOR_CONTEXT | DESCRIPTOR_GLOBAL, 0),
                (DESCRIPTOR_IOTLB | DESCRIPTOR_GLOBAL | drain, 0),
            ],
            polls,
        )
    }
}

/// How a unit's caches are invalidated once translation is on: through the
/// queue where the unit offers one and is not in caching mode (the register
/// interface is not used beside an enabled queue), through the registers
/// otherwise. The rule is the BSD reference's (intel_qi.c dmar_init_qi
/// leaves the queue off under CAP.CM): caching mode is what an emulated
/// unit reports, and the register interface is the simpler one to model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalidation {
    Register,
    Queued(Queue),
}

impl Invalidation {
    pub fn all(
        &mut self,
        registers: &mut impl Registers,
        memory: &mut impl TableMemory,
        caps: &UnitCaps,
        polls: u32,
    ) -> Result<(), SequenceRefusal> {
        match self {
            Invalidation::Register => invalidate_all(registers, caps, polls),
            Invalidation::Queued(queue) => queue.invalidate_all(registers, memory, caps, polls),
        }
    }

    pub fn word(&self) -> &'static str {
        match self {
            Invalidation::Register => "register",
            Invalidation::Queued(_) => "queued",
        }
    }
}

/// Brings an admitted unit up over `root`: [`prepare`], then [`translate`].
/// On `Err` from the first, translation was never requested.
pub fn enable(
    registers: &mut impl Registers,
    caps: &UnitCaps,
    root: u64,
    polls: u32,
) -> Result<(), SequenceRefusal> {
    prepare(registers, caps, root, polls)?;
    translate(registers, polls)
}

/// Everything before the translation enable, for a unit found with
/// translation and the queue off, over `root`, a root table whose entries
/// are all not-present or already final. The order is the BSD reference's
/// (intel_drv.c dmar_attach): root pointer, the two global invalidations
/// through the registers (the queue is not on yet, and need not be), then
/// what firmware left in the fault log is cleared. One step is earlier
/// than there: the fault event interrupt is masked first, because nothing
/// in this kernel handles it and no later step may raise it.
pub fn prepare(
    registers: &mut impl Registers,
    caps: &UnitCaps,
    root: u64,
    polls: u32,
) -> Result<(), SequenceRefusal> {
    if root & 4095 != 0 || root >> caps.haw != 0 || root == 0 {
        return Err(SequenceRefusal::RootAddress);
    }
    if registers.read32(GLOBAL_STATUS) & STATUS_TES != 0 {
        return Err(SequenceRefusal::TranslationState);
    }
    registers.write32(FAULT_CONTROL, FAULT_INTERRUPT_MASK);
    if registers.read32(FAULT_CONTROL) & FAULT_INTERRUPT_MASK == 0 {
        return Err(SequenceRefusal::FaultMask);
    }
    // Legacy root table: translation table mode bits 11:10 are zero.
    registers.write64(ROOT_TABLE, root);
    if registers.read64(ROOT_TABLE) != root && !cfg!(absd_mutant_vtd_root_readback_unchecked) {
        return Err(SequenceRefusal::RootReadback);
    }
    command(registers, COMMAND_SRTP);
    if !wait(registers, polls, |r| {
        r.read32(GLOBAL_STATUS) & STATUS_RTPS != 0
    }) {
        return Err(SequenceRefusal::RootPointerTimeout);
    }
    if cfg!(absd_mutant_vtd_enable_before_invalidate) {
        command(registers, COMMAND_TE);
    }
    invalidate_all(registers, caps, polls)?;
    clear_stale_faults(registers, caps)
}

/// Clears every fault record and every fault status bit found set, as the
/// reference does before it enables anything (intel_fault.c
/// dmar_init_fault_log): with translation off they describe firmware's
/// use of the unit, not a requester this boot blocked. What will not clear
/// is a refusal: a later read-out could not tell it from a new fault.
fn clear_stale_faults(
    registers: &mut impl Registers,
    caps: &UnitCaps,
) -> Result<(), SequenceRefusal> {
    if cfg!(absd_mutant_vtd_stale_faults_ignored) {
        return Ok(());
    }
    for index in 0..u64::from(caps.fault_records) {
        let offset = caps.fault_offset + index * 16 + 8;
        if registers.read64(offset) & RECORD_FAULT != 0 {
            registers.write64(offset, RECORD_FAULT);
        }
    }
    let status = registers.read32(FAULT_STATUS) & FAULT_STATUS_ANY;
    if status != 0 {
        registers.write32(FAULT_STATUS, status);
    }
    if registers.read32(FAULT_STATUS) & FAULT_STATUS_ANY != 0 {
        return Err(SequenceRefusal::StaleFaults);
    }
    Ok(())
}

/// Requests translation on a unit [`prepare`] completed on, and waits for
/// it.
pub fn translate(registers: &mut impl Registers, polls: u32) -> Result<(), SequenceRefusal> {
    command(registers, COMMAND_TE);
    if !wait(registers, polls, |r| {
        r.read32(GLOBAL_STATUS) & STATUS_TES != 0
    }) {
        return Err(SequenceRefusal::EnableTimeout);
    }
    Ok(())
}

/// Clears one persistent Global Command enable and waits for its status to
/// read back clear. Used only to undo what this boot itself turned on.
fn clear_enable(
    registers: &mut impl Registers,
    bit: u32,
    polls: u32,
) -> Result<(), SequenceRefusal> {
    let carried = registers.read32(GLOBAL_STATUS) & STATUS_PERSISTENT & !bit;
    registers.write32(GLOBAL_COMMAND, carried);
    if !wait(registers, polls, |r| r.read32(GLOBAL_STATUS) & bit == 0) {
        return Err(SequenceRefusal::DisableTimeout);
    }
    Ok(())
}

/// Turns translation off again. The root pointer stays where this boot put
/// it: its table is retained, and with translation off it is not consulted.
pub fn disable(registers: &mut impl Registers, polls: u32) -> Result<(), SequenceRefusal> {
    clear_enable(registers, COMMAND_TE, polls)
}

/// Turns the queued invalidation interface off again.
pub fn close_queue(registers: &mut impl Registers, polls: u32) -> Result<(), SequenceRefusal> {
    clear_enable(registers, COMMAND_QIE, polls)
}

/// What a fault read-out saw.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FaultSummary {
    pub records: u16,
    /// Primary fault overflow: at least one fault was not recorded.
    pub overflow: bool,
}

/// Reads every valid primary fault record into `sink`, clears each (the F
/// bit is write-one-to-clear) and then the overflow status. Polled; the
/// fault event interrupt stays masked.
pub fn drain_faults(
    registers: &mut impl Registers,
    caps: &UnitCaps,
    mut sink: impl FnMut(Fault),
) -> FaultSummary {
    let mut summary = FaultSummary {
        records: 0,
        overflow: registers.read32(FAULT_STATUS) & FAULT_STATUS_OVERFLOW != 0,
    };
    for index in 0..u64::from(caps.fault_records) {
        let offset = caps.fault_offset + index * 16;
        let high = registers.read64(offset + 8);
        let Some(fault) = super::fault(registers.read64(offset), high) else {
            continue;
        };
        sink(fault);
        summary.records += 1;
        if !cfg!(absd_mutant_vtd_fault_not_cleared) {
            registers.write64(offset + 8, RECORD_FAULT);
        }
    }
    if summary.overflow {
        registers.write32(FAULT_STATUS, FAULT_STATUS_OVERFLOW);
    }
    summary
}

/// Table frames. `allocate` returns the physical address of a zeroed 4 KiB
/// frame the caller retains for the rest of the boot; `read` and `write`
/// address one 64-bit entry of a table by index.
/// Frames for the units' tables, as the processor sees them.
pub trait TableMemory {
    /// A zeroed frame whose zeroes are already in RAM: a unit that does not
    /// snoop may walk it as allocated.
    fn allocate(&mut self) -> Option<u64>;
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, value: u64);
    /// Writes the cache line holding entry `index` of `table` back to RAM.
    /// Ordered before the next register write by that write's fence.
    fn write_back(&mut self, table: u64, index: usize);
    /// Whether [`write_back`](TableMemory::write_back) can reach RAM on this
    /// processor. A unit that does not snoop is refused where it cannot.
    fn can_write_back(&self) -> bool;
}

/// Table memory as one unit sees it. A unit without ECAP.C does not snoop
/// its table walks (nor, this code assumes, its queue reads): each write is
/// written back to RAM at once, so that every entry is in RAM before the
/// register write that lets the unit look (the fence in that write orders
/// the write-back), as FreeBSD's dmar_flush_*_to_ram do after each root,
/// context and page-table store (intel_utils.c:224-255, intel_ctx.c:107,
/// 185, intel_idpgtbl.c:383). Codex vtd-contain round 2, item 2.
pub struct Visible<'m, M: TableMemory> {
    memory: &'m mut M,
    coherent: bool,
}

impl<'m, M: TableMemory> Visible<'m, M> {
    pub fn new(memory: &'m mut M, caps: &UnitCaps) -> Visible<'m, M> {
        Visible {
            memory,
            coherent: caps.coherent,
        }
    }
}

impl<M: TableMemory> TableMemory for Visible<'_, M> {
    fn allocate(&mut self) -> Option<u64> {
        self.memory.allocate()
    }
    fn read(&self, table: u64, index: usize) -> u64 {
        self.memory.read(table, index)
    }
    fn write(&mut self, table: u64, index: usize, value: u64) {
        self.memory.write(table, index, value);
        if !self.coherent && !cfg!(absd_mutant_vtd_noncoherent_unflushed) {
            self.memory.write_back(table, index);
        }
    }
    fn write_back(&mut self, table: u64, index: usize) {
        self.memory.write_back(table, index);
    }
    fn can_write_back(&self) -> bool {
        self.memory.can_write_back()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapRefusal {
    Alignment,
    /// The IOVA is not below the unit's guest width and table reach.
    Iova,
    /// The physical address is not inside the host address width.
    Physical,
    /// No frame for a table.
    Memory,
    /// The IOVA already has a leaf: nothing is remapped.
    Mapped,
    /// DomainID zero or beyond the unit's domain width.
    Domain,
    /// The function already has a context entry.
    Occupied,
}

const PRESENT: u64 = 1;
const READ: u64 = 1;
const WRITE: u64 = 2;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

pub(crate) fn frame(address: u64, caps: &UnitCaps) -> Result<(), MapRefusal> {
    if address & 4095 != 0 {
        return Err(MapRefusal::Alignment);
    }
    if address >> caps.haw != 0 {
        return Err(MapRefusal::Physical);
    }
    Ok(())
}

/// Maps one 4 KiB page in the second-level table rooted at `top` (a frame
/// from [`TableMemory::allocate`]), with `caps.levels` levels. No superpage,
/// no remap, no bits beyond read and write (9.8).
pub(crate) fn map(
    memory: &mut impl TableMemory,
    caps: &UnitCaps,
    top: u64,
    iova: u64,
    physical: u64,
    perm: Perm,
) -> Result<(), MapRefusal> {
    frame(physical, caps)?;
    if iova & 4095 != 0 {
        return Err(MapRefusal::Alignment);
    }
    if iova >= caps.iova_limit() && !cfg!(absd_mutant_vtd_iova_unbounded) {
        return Err(MapRefusal::Iova);
    }
    let mut table = top;
    for level in (1..usize::from(caps.levels)).rev() {
        let index = ((iova >> (12 + 9 * level)) & 511) as usize;
        let entry = memory.read(table, index);
        table = if entry & (READ | WRITE) == 0 {
            let next = memory.allocate().ok_or(MapRefusal::Memory)?;
            frame(next, caps)?;
            // Permissions are decided at the leaf; upper levels allow both.
            memory.write(table, index, next | READ | WRITE);
            next
        } else {
            entry & ADDRESS
        };
    }
    let index = ((iova >> 12) & 511) as usize;
    if memory.read(table, index) != 0 && !cfg!(absd_mutant_vtd_remap_allowed) {
        return Err(MapRefusal::Mapped);
    }
    let bits = match perm {
        Perm::Read => READ,
        Perm::Write => WRITE,
        Perm::ReadWrite => READ | WRITE,
    };
    memory.write(table, index, physical | bits);
    Ok(())
}

fn context_index(function: Bdf) -> usize {
    (usize::from(function.device) * 8 + usize::from(function.function)) * 2
}

/// Points `function`'s context entry at the second-level table `top` under
/// DomainID `did`, allocating the bus's context table if the root entry is
/// not present. The high half (address width, DomainID) is written before
/// the half holding the present bit. The caller invalidates afterwards.
pub(crate) fn attach(
    memory: &mut impl TableMemory,
    caps: &UnitCaps,
    root: u64,
    function: Bdf,
    did: u16,
    top: u64,
) -> Result<(), MapRefusal> {
    frame(top, caps)?;
    if did == 0 || u32::from(did) >= (1u32 << caps.domain_bits) {
        return Err(MapRefusal::Domain);
    }
    let bus = usize::from(function.bus) * 2;
    let entry = memory.read(root, bus);
    let context = if entry & PRESENT == 0 {
        let table = memory.allocate().ok_or(MapRefusal::Memory)?;
        frame(table, caps)?;
        memory.write(root, bus + 1, 0);
        memory.write(root, bus, table | PRESENT);
        table
    } else {
        entry & ADDRESS
    };
    let index = context_index(function);
    if memory.read(context, index) & PRESENT != 0 && !cfg!(absd_mutant_vtd_context_overwritten) {
        return Err(MapRefusal::Occupied);
    }
    // AW (bits 66:64): 001b for three levels, 010b for four. TT is 00b:
    // untranslated requests only.
    let width = if caps.levels == 3 { 1 } else { 2 };
    let high = (u64::from(did) << 8) | width;
    if cfg!(absd_mutant_vtd_present_first) {
        memory.write(context, index, top | PRESENT);
        memory.write(context, index + 1, high);
    } else {
        memory.write(context, index + 1, high);
        memory.write(context, index, top | PRESENT);
    }
    Ok(())
}

/// Switch between the two private roots of one console domain. Both
/// contain the same reserved mappings. Width, domain and present bit
/// remain unchanged. The caller invalidates after the single low store.
pub(crate) fn switch_root(memory: &mut impl TableMemory, root: u64, function: Bdf, top: u64) {
    let context = memory.read(root, usize::from(function.bus) * 2) & ADDRESS;
    memory.write(context, context_index(function), top | PRESENT);
}

/// Makes `function`'s context entry not present: the present half first.
/// The caller invalidates afterwards; until that completes the unit may
/// still translate through the old entry.
pub(crate) fn detach(memory: &mut impl TableMemory, root: u64, function: Bdf) {
    let entry = memory.read(root, usize::from(function.bus) * 2);
    if entry & PRESENT == 0 {
        return;
    }
    let context = entry & ADDRESS;
    let index = context_index(function);
    if cfg!(absd_mutant_vtd_detach_high_first) {
        memory.write(context, index + 1, 0);
        memory.write(context, index, 0);
    } else {
        memory.write(context, index, 0);
        memory.write(context, index + 1, 0);
    }
}

#[cfg(test)]
mod tests;
