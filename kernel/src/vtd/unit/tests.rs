//! Host tests of the register sequence against a scripted model of one
//! unit, and of the tables against an independent legacy-mode walk. The
//! model is this file's reading of the specification, not an emulator: a
//! pass here says the sequence is the intended one and stops where it
//! should, not that hardware accepts it.

extern crate std;
use super::super::select::{Live, UnitCaps, admit_unit};
use super::*;
use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

const CLIENT_CAP: u64 = 0x00d2_008c_4066_0462;
const CLIENT_ECAP: u64 = 0x00f0_50da;
const ROOT: u64 = 0x12_3000;
const IOTLB: u64 = 0x508;
const FAULTS: u64 = 0x400;

fn caps_of(cap: u64) -> UnitCaps {
    let live = Live {
        version: 0x10,
        cap,
        ecap: CLIENT_ECAP,
        status: 0,
        protected: 0,
    };
    admit_unit(&live, 39, 4096, 3).unwrap()
}

fn caps() -> UnitCaps {
    caps_of(CLIENT_CAP)
}

/// Where the model departs from a unit that completes everything at once.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Script {
    Healthy,
    FaultMaskStuck,
    RootMismatch,
    RootPointerStalls,
    FaultStatusStuck,
    ContextStalls,
    ContextNarrow,
    IotlbStalls,
    IotlbNarrow,
    EnableStalls,
    /// Each wait completes on its third status read.
    Slow,
}

struct Model {
    script: Script,
    status: u32,
    fault_control: u32,
    fault_status: u32,
    root: u64,
    context: u64,
    iotlb: u64,
    records: Vec<(u64, u64)>,
    /// Every write, in order: (offset, value).
    writes: Vec<(u64, u64)>,
    /// Reads of the register the current wait polls, since the last write.
    polls: u32,
    most_polls: u32,
    slow: u32,
}

impl Model {
    fn new(script: Script) -> Model {
        Model {
            script,
            status: 0,
            fault_control: 0,
            fault_status: 0,
            root: 0,
            context: 0,
            iotlb: 0,
            records: vec![(0, 0)],
            writes: Vec::new(),
            polls: 0,
            most_polls: 0,
            slow: 0,
        }
    }

    fn polled(&mut self) -> bool {
        self.polls += 1;
        self.most_polls = self.most_polls.max(self.polls);
        if self.script != Script::Slow {
            return true;
        }
        self.slow += 1;
        self.slow >= 3
    }

    fn wrote(&self, offset: u64) -> Vec<u64> {
        self.writes
            .iter()
            .filter(|(at, _)| *at == offset)
            .map(|&(_, value)| value)
            .collect()
    }
}

impl Registers for Model {
    fn read32(&mut self, offset: u64) -> u32 {
        match offset {
            GLOBAL_STATUS => {
                let ready = self.polled();
                // A slow unit shows the pending one-shot state until ready.
                if ready {
                    self.status
                } else {
                    self.status ^ self.pending()
                }
            }
            FAULT_CONTROL => self.fault_control,
            FAULT_STATUS => self.fault_status,
            other => panic!("read32 of {other:#x}"),
        }
    }

    fn read64(&mut self, offset: u64) -> u64 {
        match offset {
            ROOT_TABLE => self.root,
            CONTEXT_COMMAND => {
                let ready = self.polled();
                if ready || self.context & BUSY != 0 {
                    self.context
                } else {
                    self.context | BUSY
                }
            }
            IOTLB => {
                let ready = self.polled();
                if ready || self.iotlb & BUSY != 0 {
                    self.iotlb
                } else {
                    self.iotlb | BUSY
                }
            }
            other => {
                let index = ((other - FAULTS) / 16) as usize;
                let (low, high) = self.records[index];
                if (other - FAULTS).is_multiple_of(16) {
                    low
                } else {
                    high
                }
            }
        }
    }

    fn write32(&mut self, offset: u64, value: u32) {
        self.writes.push((offset, u64::from(value)));
        self.polls = 0;
        self.slow = 0;
        match offset {
            GLOBAL_COMMAND => {
                if value & COMMAND_SRTP != 0 && self.script != Script::RootPointerStalls {
                    self.status |= STATUS_RTPS;
                }
                if value & COMMAND_TE != 0 && self.script != Script::EnableStalls {
                    self.status |= STATUS_TES;
                }
            }
            FAULT_CONTROL => {
                if self.script != Script::FaultMaskStuck {
                    self.fault_control = value;
                }
            }
            FAULT_STATUS => {
                if self.script != Script::FaultStatusStuck {
                    self.fault_status &= !value;
                }
            }
            other => panic!("write32 of {other:#x}"),
        }
    }

    fn write64(&mut self, offset: u64, value: u64) {
        self.writes.push((offset, value));
        self.polls = 0;
        self.slow = 0;
        match offset {
            ROOT_TABLE => {
                self.root = if self.script == Script::RootMismatch {
                    value ^ 0x1000
                } else {
                    value
                };
            }
            CONTEXT_COMMAND => {
                // Actual granularity (60:59) echoes the request (62:61).
                let asked = (value >> 61) & 3;
                let done = if self.script == Script::ContextNarrow {
                    2
                } else {
                    asked
                };
                self.context = (value & !(3 << 59)) | (done << 59);
                if self.script != Script::ContextStalls {
                    self.context &= !BUSY;
                }
            }
            IOTLB => {
                let asked = (value >> 60) & 3;
                let done = if self.script == Script::IotlbNarrow {
                    2
                } else {
                    asked
                };
                self.iotlb = (value & !(3 << 57)) | (done << 57);
                if self.script != Script::IotlbStalls {
                    self.iotlb &= !BUSY;
                }
            }
            other => {
                let index = ((other - FAULTS) / 16) as usize;
                assert_eq!((other - FAULTS) % 16, 8, "only the F half is written");
                self.records[index].1 &= !value;
            }
        }
    }
}

impl Model {
    /// The one-shot status bit a slow unit has not yet shown.
    fn pending(&self) -> u32 {
        match self.writes.last() {
            Some(&(GLOBAL_COMMAND, value)) => (value as u32) & (COMMAND_SRTP | COMMAND_TE),
            _ => 0,
        }
    }
}

const POLLS: u32 = 8;
const GLOBAL_CONTEXT: u64 = BUSY | (1 << 61);
const GLOBAL_IOTLB: u64 = BUSY | (1 << 60) | (3 << 48);

#[test]
fn the_enable_sequence_is_mask_root_invalidate_then_translate() {
    let mut unit = Model::new(Script::Healthy);
    assert_eq!(enable(&mut unit, &caps(), ROOT, POLLS), Ok(()));
    assert_eq!(
        unit.writes,
        [
            (FAULT_CONTROL, u64::from(FAULT_INTERRUPT_MASK)),
            (ROOT_TABLE, ROOT),
            (GLOBAL_COMMAND, u64::from(COMMAND_SRTP)),
            (CONTEXT_COMMAND, GLOBAL_CONTEXT),
            (IOTLB, GLOBAL_IOTLB),
            // The one-shot RTPS status is not carried into the command.
            (GLOBAL_COMMAND, u64::from(COMMAND_TE)),
        ]
    );
    assert_eq!(unit.status & STATUS_TES, STATUS_TES);
    // A unit without read or write draining is not asked for it.
    let mut unit = Model::new(Script::Healthy);
    let rwbf = caps_of(CLIENT_CAP & !(3 << 54));
    assert_eq!(enable(&mut unit, &rwbf, ROOT, POLLS), Ok(()));
    assert_eq!(
        unit.writes[2..],
        [
            (GLOBAL_COMMAND, u64::from(COMMAND_SRTP)),
            (CONTEXT_COMMAND, GLOBAL_CONTEXT),
            (IOTLB, BUSY | (1 << 60)),
            (GLOBAL_COMMAND, u64::from(COMMAND_TE)),
        ]
    );
    // A unit that needs several status reads completes inside the bound.
    let mut unit = Model::new(Script::Slow);
    assert_eq!(enable(&mut unit, &rwbf, ROOT, POLLS), Ok(()));
    assert_eq!(
        enable(&mut Model::new(Script::Slow), &rwbf, ROOT, 3),
        Ok(())
    );
}

#[test]
fn each_step_that_does_not_complete_refuses_by_name_inside_the_bound() {
    let rwbf = caps();
    for (script, refusal, translation_requested) in [
        (Script::FaultMaskStuck, SequenceRefusal::FaultMask, false),
        (Script::RootMismatch, SequenceRefusal::RootReadback, false),
        (
            Script::RootPointerStalls,
            SequenceRefusal::RootPointerTimeout,
            false,
        ),
        (
            Script::ContextStalls,
            SequenceRefusal::ContextTimeout,
            false,
        ),
        (
            Script::ContextNarrow,
            SequenceRefusal::ContextGranularity,
            false,
        ),
        (Script::IotlbStalls, SequenceRefusal::IotlbTimeout, false),
        (
            Script::IotlbNarrow,
            SequenceRefusal::IotlbGranularity,
            false,
        ),
        (Script::EnableStalls, SequenceRefusal::EnableTimeout, true),
    ] {
        let mut unit = Model::new(script);
        assert_eq!(
            enable(&mut unit, &rwbf, ROOT, POLLS),
            Err(refusal),
            "{script:?}"
        );
        // Translation is requested only when everything before completed.
        let requested = unit
            .wrote(GLOBAL_COMMAND)
            .iter()
            .any(|value| value & u64::from(COMMAND_TE) != 0);
        assert_eq!(requested, translation_requested, "{script:?}");
        assert!(unit.most_polls <= POLLS, "{script:?}");
        if script != Script::EnableStalls {
            assert_eq!(unit.status & STATUS_TES, 0, "{script:?}");
        }
    }
    // The slow unit needs three reads: two are a timeout, zero never polls.
    let mut unit = Model::new(Script::Slow);
    assert_eq!(
        enable(&mut unit, &rwbf, ROOT, 2),
        Err(SequenceRefusal::RootPointerTimeout)
    );
    let mut unit = Model::new(Script::Healthy);
    assert_eq!(
        enable(&mut unit, &rwbf, ROOT, 0),
        Err(SequenceRefusal::RootPointerTimeout)
    );
    assert_eq!(unit.wrote(GLOBAL_COMMAND), [u64::from(COMMAND_SRTP)]);
}

#[test]
fn states_found_wrong_refuse_before_the_root_is_written() {
    for root in [0, ROOT + 0x800, 1 << 39] {
        let mut unit = Model::new(Script::Healthy);
        assert_eq!(
            enable(&mut unit, &caps(), root, POLLS),
            Err(SequenceRefusal::RootAddress)
        );
        assert!(unit.writes.is_empty());
    }
    let mut unit = Model::new(Script::Healthy);
    unit.status = STATUS_TES;
    assert_eq!(
        enable(&mut unit, &caps(), ROOT, POLLS),
        Err(SequenceRefusal::TranslationState)
    );
    assert!(unit.writes.is_empty());
    // An invalidation someone else left in flight.
    let mut unit = Model::new(Script::ContextStalls);
    unit.context = BUSY;
    assert_eq!(
        invalidate_all(&mut unit, &caps(), POLLS),
        Err(SequenceRefusal::InvalidationBusy)
    );
    let mut unit = Model::new(Script::IotlbStalls);
    unit.iotlb = BUSY;
    assert_eq!(
        invalidate_all(&mut unit, &caps(), POLLS),
        Err(SequenceRefusal::InvalidationBusy)
    );
    assert!(unit.writes.is_empty());
}

#[test]
fn what_firmware_left_in_the_fault_log_is_cleared_before_translation() {
    // Review F3: stale records and status are cleared, as the reference
    // does, and are not a refusal.
    for stale in [1u32, 2, 4, 0x40, 0x7f] {
        let mut unit = Model::new(Script::Healthy);
        unit.fault_status = stale;
        unit.records[0] = (0x1000, (1 << 63) | 0x0005_0000_00a0);
        assert_eq!(
            enable(&mut unit, &caps(), ROOT, POLLS),
            Ok(()),
            "{stale:#x}"
        );
        assert_eq!(unit.fault_status, 0);
        assert_eq!(unit.records[0].1 >> 63, 0);
        // After the invalidations, before the translation enable.
        let order: Vec<u64> = unit.writes.iter().map(|&(offset, _)| offset).collect();
        assert_eq!(
            order,
            [
                FAULT_CONTROL,
                ROOT_TABLE,
                GLOBAL_COMMAND,
                CONTEXT_COMMAND,
                IOTLB,
                FAULTS + 8,
                FAULT_STATUS,
                GLOBAL_COMMAND,
            ]
        );
        assert_eq!(unit.wrote(FAULT_STATUS), [u64::from(stale)]);
        // Nothing is left for the first read-out to mistake for a fault.
        let mut seen = 0;
        let summary = drain_faults(&mut unit, &caps(), |_| seen += 1);
        assert_eq!((seen, summary.records, summary.overflow), (0, 0, false));
    }
    // A clean log is not written at all.
    let mut unit = Model::new(Script::Healthy);
    enable(&mut unit, &caps(), ROOT, POLLS).unwrap();
    assert!(unit.wrote(FAULT_STATUS).is_empty());
    // Status that will not clear refuses, and translation is not requested.
    let mut unit = Model::new(Script::FaultStatusStuck);
    unit.fault_status = 0x10;
    assert_eq!(
        enable(&mut unit, &caps(), ROOT, POLLS),
        Err(SequenceRefusal::StaleFaults)
    );
    assert_eq!(unit.wrote(GLOBAL_COMMAND), [u64::from(COMMAND_SRTP)]);
}

#[test]
fn a_later_invalidation_keeps_translation_enabled() {
    let mut unit = Model::new(Script::Healthy);
    let rwbf = caps();
    enable(&mut unit, &rwbf, ROOT, POLLS).unwrap();
    unit.writes.clear();
    assert_eq!(invalidate_all(&mut unit, &rwbf, POLLS), Ok(()));
    // Nothing is written to Global Command: translation stays on.
    assert_eq!(
        unit.writes,
        [(CONTEXT_COMMAND, GLOBAL_CONTEXT), (IOTLB, GLOBAL_IOTLB),]
    );
}

#[test]
fn live_registers_are_read_without_a_write() {
    struct Fixed(u64, Vec<u64>);
    impl Registers for Fixed {
        fn read32(&mut self, offset: u64) -> u32 {
            self.1.push(offset);
            match offset {
                VERSION => 0x10,
                GLOBAL_STATUS => STATUS_RTPS,
                PROTECTED_MEMORY => 1,
                other => panic!("read32 of {other:#x}"),
            }
        }
        fn read64(&mut self, offset: u64) -> u64 {
            self.1.push(offset);
            match offset {
                CAPABILITY => self.0,
                EXTENDED_CAPABILITY => CLIENT_ECAP,
                other => panic!("read64 of {other:#x}"),
            }
        }
        fn write32(&mut self, offset: u64, _: u32) {
            panic!("write32 of {offset:#x}");
        }
        fn write64(&mut self, offset: u64, _: u64) {
            panic!("write64 of {offset:#x}");
        }
    }
    let mut unit = Fixed(CLIENT_CAP, Vec::new());
    assert_eq!(
        read_live(&mut unit),
        Live {
            version: 0x10,
            cap: CLIENT_CAP,
            ecap: CLIENT_ECAP,
            status: STATUS_RTPS,
            protected: 1,
        }
    );
    // Protected Memory Enable is read only where the capability says it is
    // a register.
    let mut unit = Fixed(CLIENT_CAP & !(CAP_PLMR | CAP_PHMR), Vec::new());
    assert_eq!(read_live(&mut unit).protected, 0);
    assert!(!unit.1.contains(&PROTECTED_MEMORY));
}

#[test]
fn fault_records_are_read_cleared_and_overflow_is_kept() {
    let two = caps_of(CLIENT_CAP | (1 << 40));
    let mut unit = Model::new(Script::Healthy);
    // A write to 0x7654_3000 from 00:1f.6 refused for permission (reason 5),
    // and an empty second record.
    unit.records = vec![
        (0x7654_3000, RECORD_FAULT | (5 << 32) | 0x00fe),
        (0x1000, 0),
    ];
    unit.fault_status = 3;
    let mut seen = Vec::new();
    let summary = drain_faults(&mut unit, &two, |fault| seen.push(fault));
    assert_eq!(
        summary,
        FaultSummary {
            records: 1,
            overflow: true
        }
    );
    assert_eq!(
        seen,
        [Fault {
            requester: 0x00fe,
            reason: 5,
            address: 0x7654_3000,
            write: true,
        }]
    );
    assert_eq!(unit.records[0].1 & RECORD_FAULT, 0);
    assert_eq!(unit.writes, [(FAULTS + 8, RECORD_FAULT), (FAULT_STATUS, 1)]);
    // Nothing recorded: nothing written, and a second read-out is empty.
    unit.writes.clear();
    let summary = drain_faults(&mut unit, &two, |_| panic!("no record"));
    assert_eq!(summary, FaultSummary::default());
    assert!(unit.writes.is_empty());
}

/// Table frames as sparse entries, handing out frames from 1 MiB.
struct Frames {
    next: u64,
    left: usize,
    entries: BTreeMap<(u64, usize), u64>,
    writes: Vec<(u64, usize, u64)>,
}

impl Frames {
    fn new(left: usize) -> Frames {
        Frames {
            next: 0x10_0000,
            left,
            entries: BTreeMap::new(),
            writes: Vec::new(),
        }
    }
}

impl TableMemory for Frames {
    fn allocate(&mut self) -> Option<u64> {
        self.left = self.left.checked_sub(1)?;
        self.next += 0x1000;
        Some(self.next - 0x1000)
    }

    fn read(&self, table: u64, index: usize) -> u64 {
        assert!(table & 4095 == 0 && index < 512);
        self.entries.get(&(table, index)).copied().unwrap_or(0)
    }

    fn write(&mut self, table: u64, index: usize, value: u64) {
        assert!(table & 4095 == 0 && index < 512);
        self.entries.insert((table, index), value);
        self.writes.push((table, index, value));
    }

    fn write_back(&mut self, _table: u64, _index: usize) {}

    fn can_write_back(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Walk {
    RootNotPresent,
    ContextNotPresent,
    NotMapped,
    Permission,
    Page { physical: u64, did: u16 },
}

/// A legacy-mode translation of one untranslated request, written from 3.4
/// and chapter 9 independently of `map` and `attach`.
fn walk(memory: &Frames, root: u64, source: Bdf, address: u64, write: bool) -> Walk {
    let root_low = memory.read(root, usize::from(source.bus) * 2);
    if root_low & 1 == 0 {
        return Walk::RootNotPresent;
    }
    let context = root_low & !4095;
    let slot = (usize::from(source.device) << 3 | usize::from(source.function)) * 2;
    let (low, high) = (memory.read(context, slot), memory.read(context, slot + 1));
    if low & 1 == 0 {
        return Walk::ContextNotPresent;
    }
    assert_eq!(low & 0xffe, 0, "FPD, translation type and reserved bits");
    let levels = match high & 7 {
        1 => 3,
        2 => 4,
        other => panic!("address width {other}"),
    };
    if address >> (12 + 9 * levels) != 0 {
        return Walk::NotMapped;
    }
    let mut table = low & !4095;
    for level in (0..levels).rev() {
        let entry = memory.read(table, ((address >> (12 + 9 * level)) & 511) as usize);
        if entry & 3 == 0 {
            return Walk::NotMapped;
        }
        assert_eq!(entry & 0x80, 0, "no superpage");
        if entry & if write { 2 } else { 1 } == 0 {
            return Walk::Permission;
        }
        table = entry & 0x000f_ffff_ffff_f000;
    }
    Walk::Page {
        physical: table,
        did: (high >> 8) as u16,
    }
}

const NIC: Bdf = Bdf {
    bus: 0,
    device: 31,
    function: 6,
};
const NVME: Bdf = Bdf {
    bus: 4,
    device: 0,
    function: 0,
};

#[test]
fn a_domain_reaches_exactly_its_pages_with_their_permissions() {
    for caps in [caps(), caps_of(CLIENT_CAP | (1 << 9))] {
        let mut memory = Frames::new(64);
        let root = memory.allocate().unwrap();
        let top = memory.allocate().unwrap();
        let far = (1u64 << 39) - 0x1000;
        for (iova, perm) in [
            (0x20_0000u64, Perm::Read),
            (0x20_1000, Perm::Write),
            (0x7654_3000, Perm::ReadWrite),
            (far, Perm::ReadWrite),
        ] {
            assert_eq!(map(&mut memory, &caps, top, iova, iova, perm), Ok(()));
        }
        // Before the context entry exists no request translates.
        assert_eq!(
            walk(&memory, root, NVME, 0x20_0000, false),
            Walk::RootNotPresent
        );
        assert_eq!(attach(&mut memory, &caps, root, NVME, 7, top), Ok(()));
        let page = |physical| Walk::Page { physical, did: 7 };
        let reach = |address, write| walk(&memory, root, NVME, address, write);
        assert_eq!(reach(0x20_0000, false), page(0x20_0000));
        assert_eq!(reach(0x20_0000, true), Walk::Permission);
        assert_eq!(reach(0x20_1000, true), page(0x20_1000));
        assert_eq!(reach(0x20_1000, false), Walk::Permission);
        assert_eq!(reach(0x7654_3000, true), page(0x7654_3000));
        assert_eq!(reach(far, false), page(far));
        for unmapped in [
            0u64,
            0x1f_f000,
            0x20_2000,
            0x7654_2000,
            0x4000_0000,
            far - 0x1000,
        ] {
            assert_eq!(reach(unmapped, false), Walk::NotMapped, "{unmapped:#x}");
        }
        // Another function on the bus, and another bus, have no entry.
        let sibling = Bdf {
            function: 1,
            ..NVME
        };
        assert_eq!(
            walk(&memory, root, sibling, 0x20_0000, false),
            Walk::ContextNotPresent
        );
        assert_eq!(
            walk(&memory, root, NIC, 0x20_0000, false),
            Walk::RootNotPresent
        );
        // A second domain on another bus shares nothing with the first.
        let other = memory.allocate().unwrap();
        assert_eq!(
            map(
                &mut memory,
                &caps,
                other,
                0x30_0000,
                0x30_0000,
                Perm::ReadWrite
            ),
            Ok(())
        );
        assert_eq!(attach(&mut memory, &caps, root, NIC, 8, other), Ok(()));
        assert_eq!(
            walk(&memory, root, NIC, 0x30_0000, true),
            Walk::Page {
                physical: 0x30_0000,
                did: 8
            }
        );
        assert_eq!(walk(&memory, root, NIC, 0x20_0000, false), Walk::NotMapped);
        assert_eq!(walk(&memory, root, NVME, 0x30_0000, false), Walk::NotMapped);
        // Withdrawal leaves the other domain and takes this one whole.
        detach(&mut memory, root, NVME);
        assert_eq!(
            walk(&memory, root, NVME, 0x20_0000, false),
            Walk::ContextNotPresent
        );
        assert_eq!(
            walk(&memory, root, NIC, 0x30_0000, true),
            Walk::Page {
                physical: 0x30_0000,
                did: 8
            }
        );
        detach(&mut memory, root, Bdf { bus: 9, ..NVME });
    }
}

#[test]
fn the_present_bit_is_the_last_thing_written() {
    let caps = caps();
    let mut memory = Frames::new(8);
    let root = memory.allocate().unwrap();
    let top = memory.allocate().unwrap();
    assert_eq!(attach(&mut memory, &caps, root, NVME, 7, top), Ok(()));
    let context = 0x10_2000;
    assert_eq!(
        memory.writes,
        [
            // Root entry for bus 4: upper half, then the present half.
            (root, 9, 0),
            (root, 8, context | 1),
            // Context entry 00.0: four levels and DomainID 7, then present.
            (context, 1, (7 << 8) | 2),
            (context, 0, top | 1),
        ]
    );
    memory.writes.clear();
    detach(&mut memory, root, NVME);
    assert_eq!(memory.writes, [(context, 0, 0), (context, 1, 0)]);
    // Three levels are address width 001b.
    let three = caps_of((CLIENT_CAP & !(1 << 10)) | (1 << 9));
    let mut memory = Frames::new(8);
    let (root, top) = (memory.allocate().unwrap(), memory.allocate().unwrap());
    attach(&mut memory, &three, root, NIC, 1, top).unwrap();
    assert_eq!(memory.writes[2], (0x10_2000, 0xfe * 2 + 1, (1 << 8) | 1));
}

#[test]
fn mapping_and_attachment_refusals() {
    let caps = caps();
    let mut memory = Frames::new(8);
    let root = memory.allocate().unwrap();
    let top = memory.allocate().unwrap();
    let rw = Perm::ReadWrite;
    for (iova, physical, refusal) in [
        (0x20_0800u64, 0x20_0000u64, MapRefusal::Alignment),
        (0x20_0000, 0x20_0001, MapRefusal::Alignment),
        // The unit's guest width is 39 bits though its tables reach 48.
        (1 << 39, 0x20_0000, MapRefusal::Iova),
        (1 << 47, 0x20_0000, MapRefusal::Iova),
        (0x20_0000, 1 << 39, MapRefusal::Physical),
    ] {
        assert_eq!(
            map(&mut memory, &caps, top, iova, physical, rw),
            Err(refusal),
            "{iova:#x} {physical:#x}"
        );
    }
    assert!(memory.writes.is_empty());
    assert_eq!(
        map(&mut memory, &caps, top, 0x20_0000, 0x20_0000, rw),
        Ok(())
    );
    // Nothing is remapped, to the same page or another.
    for physical in [0x20_0000, 0x30_0000] {
        assert_eq!(
            map(&mut memory, &caps, top, 0x20_0000, physical, Perm::Read),
            Err(MapRefusal::Mapped)
        );
    }
    assert_eq!(
        walk_leaf(&memory, top, 0x20_0000),
        0x20_0000 | 3,
        "the first mapping stands"
    );
    for did in [0u16, 256, u16::MAX] {
        assert_eq!(
            attach(&mut memory, &caps, root, NVME, did, top),
            Err(MapRefusal::Domain)
        );
    }
    assert_eq!(
        attach(&mut memory, &caps, root, NVME, 1, top + 1),
        Err(MapRefusal::Alignment)
    );
    assert_eq!(attach(&mut memory, &caps, root, NVME, 255, top), Ok(()));
    assert_eq!(
        attach(&mut memory, &caps, root, NVME, 2, top),
        Err(MapRefusal::Occupied)
    );
    // Frames run out: at a table level, and at a context table.
    let mut memory = Frames::new(3);
    let (root, top) = (memory.allocate().unwrap(), memory.allocate().unwrap());
    assert_eq!(
        map(&mut memory, &caps, top, 0x20_0000, 0x20_0000, rw),
        Err(MapRefusal::Memory)
    );
    let mut memory = Frames::new(2);
    let (root2, top2) = (memory.allocate().unwrap(), memory.allocate().unwrap());
    assert_eq!(
        attach(&mut memory, &caps, root2, NVME, 1, top2),
        Err(MapRefusal::Memory)
    );
    let _ = (root, top);
}

/// The four-level leaf for `iova` under `top`, read directly.
fn walk_leaf(memory: &Frames, top: u64, iova: u64) -> u64 {
    let mut table = top;
    for level in (1..4).rev() {
        table = memory.read(table, ((iova >> (12 + 9 * level)) & 511) as usize) & !4095;
    }
    memory.read(table, ((iova >> 12) & 511) as usize)
}

#[test]
fn refusal_words_are_distinct() {
    let all = [
        SequenceRefusal::TranslationState,
        SequenceRefusal::RootAddress,
        SequenceRefusal::FaultMask,
        SequenceRefusal::StaleFaults,
        SequenceRefusal::RootReadback,
        SequenceRefusal::RootPointerTimeout,
        SequenceRefusal::InvalidationBusy,
        SequenceRefusal::ContextTimeout,
        SequenceRefusal::ContextGranularity,
        SequenceRefusal::IotlbTimeout,
        SequenceRefusal::IotlbGranularity,
        SequenceRefusal::EnableTimeout,
    ];
    for (index, refusal) in all.iter().enumerate() {
        assert!(all[..index].iter().all(|o| o.word() != refusal.word()));
    }
}
