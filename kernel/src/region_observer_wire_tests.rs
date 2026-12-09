//! Wire conformance vectors use real allocator events, not native execution.
use crate::layout::USER_HEAP_BASE;
use crate::memory::{Frame, FrameAllocator, FrameOwner, PAGE_SIZE};
use crate::process::ProcessTable;
use crate::region_observer::wire::{Context, Metadata, emit_claim, emit_summary};
use crate::region_observer::{Coverage, Snapshot};
use std::{boxed::Box, string::String};

fn vector() -> (Context, Snapshot, Metadata) {
    let mut table = Box::new(ProcessTable::new());
    let slot = table.claim(0, crate::program::IMAGE as usize).unwrap();
    let process = &mut table.entries[slot];
    let id = process.identity();
    let mut f = Box::new(FrameAllocator::new());
    f.add_usable(PAGE_SIZE, 64 * PAGE_SIZE);
    f.observe_process_claim(slot, process).unwrap();
    let tables = f
        .allocate_contiguous(4, FrameOwner::PageTable(id.pid as u32))
        .unwrap();
    let user = f
        .allocate_contiguous(4, FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    let stack = f
        .allocate_contiguous(8, FrameOwner::KernelStack(id.pid as u32))
        .unwrap();
    f.observe_checkpoint(
        id,
        Coverage {
            heap_pages: 4,
            leaves: 1,
            tables: 4,
            user_pages: 4,
            heap_low: USER_HEAP_BASE,
            heap_high: USER_HEAP_BASE + 4 * PAGE_SIZE,
        },
    )
    .unwrap();
    for n in 0..4 {
        f.free(
            Frame(user.0 + n * PAGE_SIZE),
            FrameOwner::UserPage(id.pid as u32),
        )
        .unwrap();
    }
    let extra_table = f.allocate(FrameOwner::PageTable(id.pid as u32)).unwrap();
    let extra_user = f.allocate(FrameOwner::UserPage(id.pid as u32)).unwrap();
    let far = USER_HEAP_BASE + (2 << 20);
    f.observe_checkpoint(
        id,
        Coverage {
            heap_pages: 1,
            leaves: 2,
            tables: 5,
            user_pages: 1,
            heap_low: far,
            heap_high: far + PAGE_SIZE,
        },
    )
    .unwrap();
    f.free(extra_user, FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    for n in 0..4 {
        f.free(
            Frame(tables.0 + n * PAGE_SIZE),
            FrameOwner::PageTable(id.pid as u32),
        )
        .unwrap();
    }
    f.free(extra_table, FrameOwner::PageTable(id.pid as u32))
        .unwrap();
    for n in 0..8 {
        f.free(
            Frame(stack.0 + n * PAGE_SIZE),
            FrameOwner::KernelStack(id.pid as u32),
        )
        .unwrap();
    }
    let summary = f.observe_process_close(process).unwrap();
    let context = Context {
        boot: core::array::from_fn(|i| i as u8),
        identity: id,
    };
    // The canary number is protocol input here; actual native canary custody
    // is tested through its separate source hook and later guest evidence.
    let metadata = Metadata {
        parent: process.parent,
        program: process.program as u64,
        published: process.published(),
        stack_used: Some(128),
    };
    (context, summary, metadata)
}

#[test]
fn actual_allocator_vector_matches_the_shared_frozen_wire_bytes() {
    let (context, summary, metadata) = vector();
    let mut output = String::new();
    emit_claim(context, metadata.parent, metadata.program, |line| {
        output.push_str(line)
    })
    .unwrap();
    emit_summary(context, &summary, metadata, |line| output.push_str(line)).unwrap();
    assert_eq!(
        output,
        include_str!("../tests/fixtures/region_observer_v1.serial")
    );
}

#[test]
fn malformed_or_nonterminal_summary_emits_no_partial_success_records() {
    let (context, summary, metadata) = vector();
    for mode in 0..7 {
        let mut bad = summary;
        match mode {
            0 => bad.closed = false,
            1 => bad.peaks.total.value += 1,
            2 => bad.coverage.heap.at = bad.coverage.leaves.at,
            3 => bad.current.user = 1,
            4 => {
                bad.peaks.total.at.user = u64::MAX;
                bad.peaks.total.at.tables = u64::MAX;
            }
            5 => {
                bad.peaks.held.at.reservation =
                    Some(crate::region_observer::Reservation { total: 0, used: 1 })
            }
            _ => {
                bad.peaks.held.at.reservation =
                    Some(crate::region_observer::Reservation { total: 0, used: 0 })
            }
        }
        let mut output = String::new();
        assert!(emit_summary(context, &bad, metadata, |line| output.push_str(line)).is_err());
        assert!(output.is_empty());
    }
    let mut bad_context = context;
    bad_context.identity.incarnation += 1;
    assert!(emit_summary(bad_context, &summary, metadata, |_| panic!("must not emit")).is_err());
    let bad_metadata = Metadata {
        stack_used: None,
        ..metadata
    };
    assert!(emit_summary(context, &summary, bad_metadata, |_| panic!("must not emit")).is_err());
}

#[test]
fn actual_admission_and_consumption_keep_held_presence_and_null_canary_on_wire() {
    let mut table = Box::new(ProcessTable::new());
    let slot = table.claim(0, crate::program::IMAGE as usize).unwrap();
    let p = &table.entries[slot];
    let id = p.identity();
    let mut f = Box::new(FrameAllocator::new());
    f.add_usable(PAGE_SIZE, 64 * PAGE_SIZE);
    f.observe_process_claim(slot, p).unwrap();
    f.admit(id.pid as u32, 4).unwrap();
    let data = f
        .allocate_contiguous(4, FrameOwner::UserPage(id.pid as u32))
        .unwrap();
    for n in 0..4 {
        f.free(
            Frame(data.0 + n * PAGE_SIZE),
            FrameOwner::UserPage(id.pid as u32),
        )
        .unwrap();
    }
    f.retire_reservation(id.pid as u32).unwrap();
    let summary = f.observe_process_close(p).unwrap();
    let context = Context {
        boot: [33; 16],
        identity: id,
    };
    let metadata = Metadata {
        parent: p.parent,
        program: p.program as u64,
        published: false,
        stack_used: None,
    };
    let mut output = String::new();
    emit_summary(context, &summary, metadata, |line| output.push_str(line)).unwrap();
    assert!(output.contains("\"published\":false,\"stack_used\":null"));
    assert!(output.contains("\"present\":true,\"total\":4,\"used\":0,\"held\":4"));
    assert!(output.contains("\"present\":true,\"total\":4,\"used\":4,\"held\":0"));
    assert!(output.contains("\"present\":false,\"total\":0,\"used\":0,\"held\":0,\"closed\":true"));
}

#[test]
fn maximum_width_valid_records_fit_two_empty_serial_fifo_bursts() {
    use crate::region_observer::wire::{LINE_BYTES, SUMMARY_RECORDS};
    use crate::serial_tx::{CAPACITY, Tx, Uart};
    let (mut context, mut summary, mut metadata) = vector();
    context.identity = crate::process::Identity {
        pid: u64::from(crate::memory::MAX_OWNER_ID),
        incarnation: u64::MAX,
    };
    context.boot = [255; 16];
    summary.identity = context.identity;
    summary.current.event = u64::MAX;
    summary.coverage.checkpoints = u64::MAX;
    summary.coverage.last.sequence = u64::MAX;
    summary.coverage.last.allocator_event = u64::MAX - 1;
    let maximum = crate::memory::MAX_EXTENDED_FRAMES as u64;
    let mut at = summary.peaks.user.at;
    at.event = u64::MAX - 2;
    at.user = maximum;
    at.tables = 0;
    at.stack = 0;
    summary.peaks.user.value = maximum;
    summary.peaks.user.at = at;
    summary.peaks.total.value = maximum;
    summary.peaks.total.at = at;
    metadata.parent = u64::from(crate::memory::MAX_OWNER_ID);
    let mut packet = String::new();
    emit_claim(context, metadata.parent, metadata.program, |line| {
        packet.push_str(line)
    })
    .unwrap();
    emit_summary(context, &summary, metadata, |line| packet.push_str(line)).unwrap();
    assert_eq!(packet.lines().count(), SUMMARY_RECORDS + 1);
    assert!(
        packet
            .split_inclusive('\n')
            .all(|line| line.len() <= LINE_BYTES)
    );
    const { assert!(2 * (SUMMARY_RECORDS + 1) * LINE_BYTES <= CAPACITY) };
    struct Serial {
        ready: bool,
        bytes: std::vec::Vec<u8>,
    }
    impl Uart for Serial {
        fn room(&mut self) -> usize {
            if self.ready { 16 } else { 0 }
        }
        fn put(&mut self, byte: u8) {
            self.bytes.push(byte);
        }
    }
    let expected = packet.repeat(2);
    let mut serial = Serial {
        ready: false,
        bytes: std::vec::Vec::new(),
    };
    let mut tx = Tx::new();
    for byte in expected.bytes() {
        assert!(tx.push(byte, &mut serial));
    }
    assert_eq!(tx.lost(), 0);
    assert_eq!(tx.pending(), expected.len());
    serial.ready = true;
    while tx.pending() != 0 {
        tx.pump(&mut serial);
    }
    assert_eq!(serial.bytes, expected.as_bytes());
}
