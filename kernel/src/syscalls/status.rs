//! Serialized private status readouts. Only root init can publish custody.
use super::{boot_identity, handle_error, kernel_lock, now, stats, table, vm};
use absd_abi::status as abi;
use absd_kernel::accounting::{self, Consumer, Selection};
use absd_kernel::fsd_escrow::{AccountingLease, LEASES, Origin, SourceRef};
use absd_kernel::memory::{PAGE_SIZE, PayerFrames};
use absd_kernel::observation::{BYTES, process_record_with_label, put};
use absd_kernel::process::{CreationKind, MAX_PROCESSES, Process};
use absd_kernel::syscall::{
    ERROR_FAULT, ERROR_INVALID, ERROR_NOT_ADMITTED, ERROR_NOT_IMPLEMENTED, ERROR_TIMEOUT,
};
use absd_kernel::user_memory::{check_user_range, copy_from_user, copy_to_user};

#[cfg(target_arch = "x86_64")]
static mut LOAD: accounting::Load = accounting::Load::EMPTY;

#[cfg(target_arch = "x86_64")]
pub(crate) fn sample_load(table: &absd_kernel::process::ProcessTable) {
    kernel_lock::assert_current_owner();
    // The scheduler and readout hold the same lock on both CPU paths.
    unsafe {
        (&mut *core::ptr::addr_of_mut!(LOAD)).sample(now(), || accounting::runnable(table));
    }
}

pub(super) unsafe fn read_accounting(
    current: usize,
    handle: u64,
    address: u64,
    capacity: u64,
) -> i64 {
    kernel_lock::assert_current_owner();
    let table = unsafe { table() };
    let caller = &table.entries[current];
    let system = match accounting::system_scope(caller, handle) {
        Ok(system) => system,
        Err(error) => return unsafe { handle_error(error) },
    };
    let mut payers = [PayerFrames::default(); MAX_PROCESSES];
    let mut count = 0;
    for (slot, row) in table.entries.iter().enumerate() {
        if accounting::visible(caller, row, system) {
            payers[count] = PayerFrames {
                pid: row.pid as u32,
                slot: slot as u32,
                ..PayerFrames::default()
            };
            count += 1;
        }
    }
    let bytes = (count + 1) * BYTES;
    if capacity < bytes as u64 {
        return ERROR_INVALID;
    }
    let space = caller.address_space;
    if unsafe { check_user_range(&space, address, bytes, true) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }

    let tick = now();
    let payers = &mut payers[..count];
    payers.sort_unstable_by_key(|payer| payer.pid);
    unsafe { vm::frames() }.count_payer_frames(payers);

    let (header, flags) = accounting_header(tick, count, system, boot_identity());
    // The destination's mappings were checked above and are serialized
    // throughout. Copy the header last so only a complete call can publish it.
    for (index, payer) in payers.iter().enumerate() {
        let slot = payer.slot as usize;
        let row = &table.entries[slot];
        let record = process_accounting_record(caller, row, tick, flags, *payer);
        if unsafe { copy_to_user(&space, address + ((index + 1) * BYTES) as u64, &record) }.is_err()
        {
            unsafe { stats() }.pointer_refusals += 1;
            return ERROR_FAULT;
        }
    }
    if unsafe { copy_to_user(&space, address, &header) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    bytes as i64
}

fn accounting_header(
    tick: u64,
    count: usize,
    system: bool,
    boot: Option<[u8; 16]>,
) -> ([u8; BYTES], u64) {
    #[cfg(not(target_arch = "x86_64"))]
    let _ = system;
    let mut header = [0; BYTES];
    let mut flags = 0;
    if let Some(id) = boot {
        flags |= abi::BOOT_ID;
        header[64..80].copy_from_slice(&id);
    }
    #[cfg(target_arch = "x86_64")]
    {
        flags |= abi::CPU_CLOCK;
        put(&mut header, 6, 3579545);
        put(&mut header, 7, 3579);
        if system && let Some(load) = unsafe { (&*core::ptr::addr_of!(LOAD)).read(tick) } {
            flags |= abi::LOAD;
            for (index, value) in load.into_iter().enumerate() {
                put(&mut header, 10 + index, value);
            }
        }
    }
    for (at, value) in [
        1,
        abi::ACCOUNTING_KIND,
        tick,
        count as u64,
        flags,
        PAGE_SIZE,
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut header, at, value);
    }
    (header, flags)
}

fn process_accounting_record(
    caller: &absd_kernel::process::Process,
    row: &absd_kernel::process::Process,
    tick: u64,
    flags: u64,
    payer: PayerFrames,
) -> [u8; BYTES] {
    let mut record = process_record_with_label(
        row,
        tick,
        payer.slot as usize,
        accounting::own_row(caller, row),
    );
    let time = if flags & abi::CPU_CLOCK != 0 {
        row.cpu_time.read(tick, row.cpu_owner.is_some())
    } else {
        abi::UNKNOWN_CPU
    };
    put(&mut record, 23, time);
    put(&mut record, 24, payer.frames);
    record
}

#[derive(Clone, Copy)]
enum Source {
    Process(usize),
    Escrow(usize),
    Device,
}

type OrderedSource = ((u64, u64, u64), Source);
static mut ACCOUNTING_ORDER: [OrderedSource; MAX_PROCESSES + LEASES + 1] =
    [((0, 0, 0), Source::Device); MAX_PROCESSES + LEASES + 1];

fn device_custody() -> Option<(u64, Consumer, u64)> {
    #[cfg(feature = "udev-experiment")]
    {
        super::udev::accounting_consumer()
    }
    #[cfg(not(feature = "udev-experiment"))]
    None
}

fn obligation_record(
    tick: u64,
    kind: u64,
    issue: u64,
    consumer: Consumer,
    payer: u64,
    blocker: u64,
) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    let root = consumer.account;
    for (at, value) in [
        (0, abi::ACCOUNTING_V2),
        (1, kind),
        (2, tick),
        (4, consumer.identity.pid),
        (20, consumer.identity.incarnation),
        (21, root.map_or(0, |root| root.pid)),
        (22, root.map_or(0, |root| root.incarnation)),
        (
            28,
            if blocker == 0 {
                abi::PRODUCTIVE
            } else {
                abi::UNSETTLED_CUSTODY
            },
        ),
        (29, blocker),
        (30, issue),
        (31, payer),
    ] {
        put(&mut record, at, value);
    }
    for at in 23..=27 {
        put(&mut record, at, u64::MAX);
    }
    record
}

const EXTENSION: usize = abi::ACCOUNTING_V3_EXTENSION_BYTES;

fn put_extension(record: &mut [u8; EXTENSION], at: usize, value: u64) {
    let offset = (at - 32) * 8;
    record[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn process_extension(out: &mut [u8; EXTENSION], row: &Process) {
    put_extension(out, 33, row.foreign.personality);
    put_extension(out, 34, row.foreign.convention);
    put_extension(out, 35, row.foreign.tag);
    put_extension(out, 36, row.parent_incarnation);
    if let Some(origin) = row.creation_origin {
        let kind = match origin.kind {
            CreationKind::Kernel => abi::AUTH_KERNEL_CREATION,
            CreationKind::Legacy => abi::AUTH_LEGACY_CREATION,
            CreationKind::Accounted => abi::AUTH_ACCOUNTED_CREATION,
            #[cfg(any(test, feature = "host-fixture"))]
            CreationKind::Fixture => return,
        };
        put_extension(out, 37, kind);
        put_extension(out, 38, row.incarnation);
        if let Some(creator) = origin.creator {
            put_extension(out, 39, creator.pid);
            put_extension(out, 40, creator.incarnation);
        }
    }
}

fn escrow_extension(out: &mut [u8; EXTENSION], lease: &AccountingLease) {
    let (kind, issue, slot) = match lease.source {
        SourceRef::Root(root, Origin::Local) => (1, root.issue, 0),
        SourceRef::Root(root, Origin::Remote) => (2, root.issue, 0),
        SourceRef::Lease(parent) => (3, parent.issue, u64::from(parent.slot)),
    };
    for (at, value) in [
        (37, abi::AUTH_ESCROW_LEASE),
        (38, lease.reference.issue),
        (39, lease.issuer.process),
        (41, lease.issuer.issue),
        (42, kind),
        (43, issue),
        (44, slot),
        (45, lease.constructor_pid),
    ] {
        put_extension(out, at, value);
    }
}

pub(super) unsafe fn read_accounting_v2(
    current: usize,
    handle: u64,
    address: u64,
    capacity: u64,
) -> i64 {
    kernel_lock::assert_current_owner();
    let table = unsafe { table() };
    let caller = &table.entries[current];
    let system = match accounting::system_scope(caller, handle) {
        Ok(system) => system,
        Err(error) => return unsafe { handle_error(error) },
    };
    if capacity < BYTES as u64 {
        return ERROR_INVALID;
    }
    let space = caller.address_space;
    let mut request = [0; abi::ACCOUNTING_REQUEST_BYTES];
    if unsafe { copy_from_user(&space, address, &mut request) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    let Some(selection) = Selection::decode(&request) else {
        return ERROR_INVALID;
    };
    let version = u64::from_le_bytes(request[..8].try_into().unwrap());
    let extended = version == abi::ACCOUNTING_V3;
    let stride = if extended { BYTES + EXTENSION } else { BYTES };
    let boot = boot_identity();
    if let Err(error) = selection.check_boot(boot) {
        return error;
    }

    let escrow = unsafe { &*super::fsd_escrow::state() };
    let device = device_custody();
    // SAFETY: This is the only access to the scratch. The kernel lock
    // serializes syscall entry, and the code below neither drops it nor
    // invokes a nested syscall. Each call overwrites the whole used prefix
    // before sorting or reading it.
    let order = unsafe { &mut *core::ptr::addr_of_mut!(ACCOUNTING_ORDER) };
    let mut payers = [PayerFrames::default(); MAX_PROCESSES];
    let mut process_count = 0;
    for (slot, row) in table.entries.iter().enumerate() {
        if selection.includes_process(row, slot, caller, system) {
            payers[process_count] = PayerFrames {
                pid: row.pid as u32,
                slot: slot as u32,
                ..PayerFrames::default()
            };
            process_count += 1;
        }
    }
    let payers = &mut payers[..process_count];
    payers.sort_unstable_by_key(|payer| payer.pid);
    for (index, payer) in payers.iter().enumerate() {
        let row = &table.entries[payer.slot as usize];
        order[index] = (
            (row.incarnation, abi::PROCESS_KIND, 0),
            Source::Process(index),
        );
    }
    let mut count = process_count;
    for slot in 0..LEASES {
        if let Some(lease) = escrow.accounting_lease(slot)
            && selection.includes(lease.consumer.into(), caller, system)
        {
            order[count] = (
                (
                    lease.consumer.incarnation,
                    abi::ESCROW_KIND,
                    lease.reference.issue,
                ),
                Source::Escrow(slot),
            );
            count += 1;
        }
    }
    if let Some((issue, consumer, _)) = device
        && selection.includes(consumer, caller, system)
    {
        order[count] = (
            (consumer.identity.incarnation, abi::DEVICE_KIND, issue),
            Source::Device,
        );
        count += 1;
    }
    let bytes = (count + 1) * stride;
    if capacity < bytes as u64 {
        return ERROR_INVALID;
    }
    if unsafe { check_user_range(&space, address, bytes, true) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }

    let tick = now();
    if !payers.is_empty() {
        unsafe { vm::frames() }.count_payer_frames(payers);
    }
    let (mut header, flags) = accounting_header(tick, count, system, boot);
    put(&mut header, 0, version);
    put(&mut header, 13, selection.incarnation());
    put(&mut header, 14, u64::from(system));
    let service_children = if system && boot.is_some() {
        unsafe { INIT_STATUS }.and_then(|publication| {
            let report = publication.current(table, tick).ok()?;
            Some(core::array::from_fn::<_, { abi::SERVICE_COUNT }, _>(
                |index| publication.children[index].filter(|_| report[index].pid != 0),
            ))
        })
    } else {
        None
    };
    let order = &mut order[..count];
    order.sort_unstable_by_key(|(key, _)| *key);
    for (index, &(_, source)) in order.iter().enumerate() {
        let mut extension = [0; EXTENSION];
        let mut record = match source {
            Source::Process(index) => {
                let payer = payers[index];
                let row = &table.entries[payer.slot as usize];
                let identity = row.identity();
                let mut record = process_accounting_record(caller, row, tick, flags, payer);
                let attribute = row.execute_memory;
                let active = Consumer::capture(row, payer.slot as usize).active(table);
                let draining = !active && payer.frames != 0;
                let class = if active {
                    abi::PRODUCTIVE
                } else if draining {
                    abi::UNSETTLED_CUSTODY
                } else {
                    0
                };
                let topic = service_children
                    .and_then(|children| children.iter().position(|child| *child == Some(identity)))
                    .map_or(0, |index| index as u64 + 1);
                for (at, value) in [
                    (25, abi::UNKNOWN_MEMORY),
                    (26, u64::from(payer.user)),
                    (
                        27,
                        if cfg!(feature = "memory-object-experiment") {
                            u64::from(payer.shared)
                        } else {
                            abi::UNKNOWN_MEMORY
                        },
                    ),
                    (28, class),
                    (29, if draining { abi::RETURN_FRAMES } else { 0 }),
                    (30, u64::from(attribute)),
                    (31, topic),
                ] {
                    put(&mut record, at, value);
                }
                if extended {
                    process_extension(&mut extension, row);
                }
                record
            }
            Source::Escrow(slot) => {
                let lease = escrow
                    .accounting_lease(slot)
                    .expect("escrow snapshot changed");
                let consumer: Consumer = lease.consumer.into();
                let account = lease.account;
                let blocker = if lease.source_fenced || !consumer.active(table) {
                    abi::RETIRE_ESCROW
                } else {
                    0
                };
                let mut record = obligation_record(
                    tick,
                    abi::ESCROW_KIND,
                    lease.reference.issue,
                    consumer,
                    abi::FSD_ACCOUNT_PAYER,
                    blocker,
                );
                put(&mut record, 5, account.root);
                put(&mut record, 6, account.issue);
                put(&mut record, 9, u64::from(account.slot));
                put(&mut record, 10, u64::from(lease.reference.slot));
                if extended {
                    put_extension(&mut extension, 33, u64::MAX);
                    escrow_extension(&mut extension, &lease);
                }
                record
            }
            Source::Device => {
                let (issue, consumer, blocker) = device.expect("device snapshot changed");
                if extended {
                    put_extension(&mut extension, 33, u64::MAX);
                    put_extension(&mut extension, 37, abi::AUTH_DEVICE_GRANT);
                    put_extension(&mut extension, 38, issue);
                }
                obligation_record(
                    tick,
                    abi::DEVICE_KIND,
                    issue,
                    consumer,
                    abi::KERNEL_DEVICE_PAYER,
                    blocker,
                )
            }
        };
        put(&mut record, 0, version);
        let destination = address + ((index + 1) * stride) as u64;
        if unsafe { copy_to_user(&space, destination, &record) }.is_err()
            || extended
                && unsafe { copy_to_user(&space, destination + BYTES as u64, &extension) }.is_err()
        {
            unsafe { stats() }.pointer_refusals += 1;
            return ERROR_FAULT;
        }
    }
    if extended && unsafe { copy_to_user(&space, address + BYTES as u64, &[0; EXTENSION]) }.is_err()
        || unsafe { copy_to_user(&space, address, &header) }.is_err()
    {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    bytes as i64
}

static mut INIT_STATUS: Option<accounting::Publication> = None;

pub(super) unsafe fn publish_init(current: usize, address: u64, bytes: u64, reserved: u64) -> i64 {
    kernel_lock::assert_current_owner();
    let table = unsafe { table() };
    let init = &table.entries[current];
    if !accounting::init_publisher(init) {
        return ERROR_NOT_ADMITTED;
    }
    if bytes != abi::INIT_REPORT_BYTES as u64 || reserved != 0 {
        return ERROR_INVALID;
    }
    let mut input = [0; abi::INIT_REPORT_BYTES];
    if unsafe { copy_from_user(&init.address_space, address, &mut input) }.is_err() {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    let Some(report) = abi::decode_init_report(&input) else {
        return ERROR_INVALID;
    };
    // A service may have departed before init entered the kernel. The
    // publication preserves other services and reports that service unknown.
    let publication = accounting::Publication::capture(table, init.identity(), now(), report);
    unsafe {
        INIT_STATUS = Some(publication);
    }
    0
}

pub(super) unsafe fn read_init(current: usize, handle: u64, address: u64, bytes: u64) -> i64 {
    kernel_lock::assert_current_owner();
    let table = unsafe { table() };
    let caller = &table.entries[current];
    if let Err(error) = accounting::init_reader(caller, handle) {
        return unsafe { handle_error(error) };
    }
    if bytes != BYTES as u64 {
        return ERROR_INVALID;
    }
    let Some(publication) = (unsafe { INIT_STATUS }) else {
        return ERROR_TIMEOUT;
    };
    let tick = now();
    let report = match publication.current(table, tick) {
        Ok(report) => report,
        Err(error) => return error,
    };
    let Some(id) = boot_identity() else {
        return ERROR_NOT_IMPLEMENTED;
    };
    let mut out = [0; BYTES];
    for (at, value) in [1, abi::INIT_STATUS_KIND, publication.tick, tick]
        .into_iter()
        .enumerate()
    {
        put(&mut out, at, value);
    }
    out[32..48].copy_from_slice(&id);
    for (index, (row, identity)) in report.into_iter().zip(publication.children).enumerate() {
        let incarnation = if row.pid == 0 {
            0
        } else {
            identity.map_or(0, |id| id.incarnation)
        };
        for (field, value) in [row.state, row.pid, row.generation, incarnation]
            .into_iter()
            .enumerate()
        {
            put(&mut out, 6 + 4 * index + field, value);
        }
    }
    let space = caller.address_space;
    if unsafe { check_user_range(&space, address, BYTES, true) }.is_err()
        || unsafe { copy_to_user(&space, address, &out) }.is_err()
    {
        unsafe { stats() }.pointer_refusals += 1;
        return ERROR_FAULT;
    }
    0
}
