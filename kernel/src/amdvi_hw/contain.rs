//! Operator-mode containment (#111, #123 step 2; design:
//! docs/superpowers/specs/2026-11-04-amdvi-operator-design.md). An ordinary
//! boot with `dma-contain=` enables the unit, blocks every requester, and
//! gives each named driver a domain only through the steps here, or leaves
//! it off and says why. Decisions are `absd_kernel::amdvi::scope` and
//! `dma_policy::contain_gate`; this file applies them.
//!
//! After bring-up, only [`poll`] issues unit commands for a running boot (with
//! `expose`, between driver operations, and the check, which is the whole
//! boot). Driver failure paths call [`retire`], which only records: they may
//! be deep inside an operation, and must not reach back into the session. The
//! work happens at the next [`poll`], every driver operation starts with one,
//! and the exit path takes a last one.
//!
//! The kernel reports what it observed and concludes nothing:
//! `qualification=none` is a constant. Claims live in the run record.

use super::*;
use absd_kernel::amdvi::lifecycle::{
    Attribution, CheckFacts, CheckOutcome, OperatorAction, OperatorNext,
};
use absd_kernel::amdvi::scope::{
    self, CustodySequence, CustodyStep, Driver, Scope, ScopeFacts, ScopeRefusal, SiblingFacts,
    UpstreamPort,
};
use absd_kernel::dma_contain::{Bdf, Word};
use absd_kernel::mcfg::{self, ExtError};

const TARGET_SLOTS: usize = amdvi::OPERATOR_TARGETS;
const AHCI_DOMAIN: u16 = 2;
const CAP_EXPRESS: u8 = 0x10;
/// Standard Hot-Plug Controller (PCI Standard Hot-Plug Controller 1.0).
const CAP_SHPC: u8 = 0x0c;
const RESERVED_RANGES: usize = amdvi::OPERATOR_RANGES;
const MAX_REPORTED_OTHERS: u64 = 16;

/// One named driver's target.
struct Target {
    driver: Driver,
    function: Function,
    requester: u16,
    shared_storage: bool,
    peers: &'static amdvi::StoragePeers,
    custody: CustodySequence,
    domain: u16,
    published: Option<[u64; 4]>,
    scope: Option<Scope>,
    ecam: Option<u64>,
    grant: [(u64, Perm); amdvi::MAX_TARGET_GRANT],
    grant_len: usize,
    tables: Option<(u64, u64)>,
    /// A live registration whose translation is temporarily blocked for
    /// reconstruction. Terminal retirement never clears this fence to arm.
    recovery_blocked: bool,
    /// A failure after exposure ended this surface.
    retired: bool,
    /// R3 for a retired surface: recorded only from the unit's answer, so
    /// a block written but not confirmed never reads as blocked.
    r3: R3,
}

/// What R3 found for a retired target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R3 {
    /// Not yet attempted.
    Pending,
    /// The DTE was written in the blocked form and its invalidation
    /// completed.
    Completed,
    /// The DTE was written in the blocked form, but its invalidation did
    /// not complete (the unit is lost, or was lost before the write).
    Failed,
}

/// The enabled unit and what hangs off it. BSP only.
struct Operator {
    unit: &'static absd_kernel::ivrs::Unit,
    rings: Rings,
    tables: Frames,
    devtab: u64,
    health: Health,
    record: FaultRecord,
    reserved: [(u64, u64); RESERVED_RANGES],
    reserved_len: usize,
    terminal: bool,
    /// Why the unit may no longer be relied on, once observed: a unit
    /// failure only (`lifecycle::LogLoss::Unit`).
    lost: Option<&'static str>,
    /// The event log overflowed (`lifecycle::LogLoss::Records`): records
    /// are lost and the transition is terminal, but the unit still takes
    /// commands (Codex review r2 (a)).
    overflowed: bool,
    /// Events from requesters that are not live targets: blocked, as designed.
    other_events: u64,
    /// For the summary: what the table needed.
    deviations: usize,
    quirked: usize,
}

static mut WORD: Option<Word> = None;
/// The word came from the binding planner (automatic contained binding),
/// not from the boot line.
static mut AUTOMATIC: bool = false;
/// The unit came up and the deny-by-default sweep completed.
static mut UNIT_UP: bool = false;

/// Whether this contain boot's targets are the planner's automatic ones.
pub fn automatic() -> bool {
    unsafe { *core::ptr::addr_of!(AUTOMATIC) }
}

/// Whether the unit came up in this contain boot.
pub fn unit_up() -> bool {
    unsafe { *core::ptr::addr_of!(UNIT_UP) }
}
static mut OPERATOR: Option<Operator> = None;
static mut TARGETS: [Option<Target>; TARGET_SLOTS] = [const { None }; TARGET_SLOTS];
// Never construct a full DeviceID bitmap on the BSP stack.
static PEERS: [amdvi::StoragePeers; TARGET_SLOTS] =
    [const { amdvi::StoragePeers::new() }; TARGET_SLOTS];
static mut FRAME_BASELINE: usize = 0;

fn operator() -> Option<&'static mut Operator> {
    unsafe { (*core::ptr::addr_of_mut!(OPERATOR)).as_mut() }
}

fn targets() -> &'static mut [Option<Target>; TARGET_SLOTS] {
    unsafe { &mut *core::ptr::addr_of_mut!(TARGETS) }
}

fn target_list() -> &'static [Option<Target>; TARGET_SLOTS] {
    unsafe { &*core::ptr::addr_of!(TARGETS) }
}

fn word() -> Option<Word> {
    unsafe { *core::ptr::addr_of!(WORD) }
}

/// Whether this is a `dma-contain` boot.
pub fn active() -> bool {
    word().is_some()
}

/// How long the census watches the event log.
const CENSUS_SECONDS: u64 = 60;

/// Whether this boot is the zero-target census.
pub fn census() -> bool {
    word().is_some_and(|w| w.is_census())
}

fn function_of(bdf: Bdf) -> Function {
    Function {
        bus: bdf.bus,
        device: bdf.device,
        function: bdf.function,
    }
}

/// The function the boot word names for `driver`.
pub fn named(driver: Driver) -> Option<Function> {
    let word = word()?;
    match driver {
        Driver::Ahci => word.ahci,
        Driver::Rtl8125 => word.rtl8125,
        Driver::Xhci => word.xhci,
        Driver::Nvme => word.nvme,
        Driver::Hda => word.hda,
    }
    .map(function_of)
}

/// Frames the unit holds for the rest of the boot: the ordinary heap test
/// compares against this, since they are never freed.
pub fn frame_baseline() -> usize {
    unsafe { *core::ptr::addr_of!(FRAME_BASELINE) }
}

fn refuse_target(driver: Driver, function: Function, reason: &str) {
    let _ = writeln!(
        Serial,
        "DMA CONTAIN REFUSED pci={} driver={} reason={reason}",
        Id(devid(function)),
        driver.owner()
    );
    crate::contain::note_disk_refusal(function, Some(driver.owner()), format_args!("{reason}"));
}

/// The PCIe capability, when its registers read below fit in the 256 bytes of
/// conventional space: a pointer past that is treated as no capability, which
/// scope refuses for a physical target.
fn express_capability(function: Function) -> Option<u8> {
    amdvi::find_capability(|at| pci::read32(function, at), CAP_EXPRESS).filter(|&at| at <= 0xf4)
}

/// Function-number bits the function's phantom functions use when its
/// Device Control register enables them, else 0 (`vtd::select::phantoms`).
pub(crate) fn phantom_bits(function: Function) -> u8 {
    let Some(cap) = express_capability(function) else {
        return 0;
    };
    if pci::read32(function, cap + 8) & (1 << 9) == 0 {
        return 0;
    }
    ((pci::read32(function, cap + 4) >> 3) & 0b11) as u8
}

/// Whether a device may be added below the function later
/// (`vtd::select::Facts::hotplug_capable`): a PCI Express port with a slot
/// whose Slot Capabilities set Hot-Plug Capable (bit 6), or a function with
/// a Standard Hot-Plug Controller capability (ID 0Ch). Slot Capabilities
/// past the legacy configuration space count as capable.
pub(crate) fn hotplug_capable(function: Function) -> bool {
    if amdvi::find_capability(|at| pci::read32(function, at), CAP_SHPC).is_some() {
        return true;
    }
    let Some(cap) = express_capability(function) else {
        return false;
    };
    // PCI Express Capabilities bit 8: Slot Implemented.
    if pci::read32(function, cap) & (1 << 24) == 0 {
        return false;
    }
    cap > 0xe8 || pci::read32(function, cap + 0x14) & (1 << 6) != 0
}

pub(crate) fn express_type(function: Function) -> Option<u8> {
    let cap = express_capability(function)?;
    Some(((pci::read32(function, cap) >> 20) & 0xf) as u8)
}

/// The bridge whose secondary bus is `bus`, with how many bridges claim
/// that bus in their range: the scope rule wants exactly one. With
/// `extended`, its ACS capability is read through ECAM too.
fn upstream_port(bus: u8, extended: bool) -> Option<UpstreamPort> {
    let (port, port_facts) = upstream_function(bus)?;
    let acs_capability = if extended {
        port_acs(port).map(|acs| acs.capability)
    } else {
        None
    };
    Some(UpstreamPort {
        acs_capability,
        ..port_facts
    })
}

/// The port's ACS registers through its ECAM page, if it has them.
fn port_acs(port: Function) -> Option<absd_kernel::mcfg::Acs> {
    let page = map_ecam(port)?;
    absd_kernel::mcfg::acs(|at| unsafe {
        core::ptr::read_volatile((page + u64::from(at)) as *const u32)
    })
    .ok()
    .flatten()
}

/// Codex bind-migrate r6, blocking 1: sets Source Validation, P2P Request
/// and Completion Redirect and Upstream Forwarding in the ACS Control
/// register (PCIe Base Specification, ACS Extended Capability, offset 06h)
/// of the root port above a target, and requires the read-back to hold
/// them. The only ECAM write in the kernel, to a bridge
/// the target's scope has judged the unique path; the device itself is not
/// written.
pub(crate) fn enable_peer_redirect(bus: u8) -> Result<(), &'static str> {
    let (port, _) = upstream_function(bus).ok_or("path")?;
    let page = map_ecam(port).ok_or("peer-routing")?;
    let acs = port_acs(port).ok_or("peer-routing")?;
    if acs.capability & absd_kernel::mcfg::ACS_NEEDED != absd_kernel::mcfg::ACS_NEEDED {
        return Err("peer-routing");
    }
    let register = (page + u64::from(acs.register)) as *mut u32;
    let value = unsafe { core::ptr::read_volatile(register) };
    let control = (value >> 16) as u16 | absd_kernel::mcfg::ACS_NEEDED;
    unsafe {
        core::ptr::write_volatile(register, (value & 0xffff) | (u32::from(control) << 16));
    }
    let read_back = (unsafe { core::ptr::read_volatile(register) } >> 16) as u16;
    if !scope::acs_latched(read_back) {
        return Err("peer-routing");
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN PEER-ROUTING port={:02x}:{:02x}.{:x} acs-control={read_back:#06x}",
        port.bus, port.device, port.function
    );
    Ok(())
}

fn upstream_function(bus: u8) -> Option<(Function, UpstreamPort)> {
    let mut found = None;
    let mut claimants = 0u8;
    pci::each(|function| {
        if (pci::read32(function, 0x0c) >> 16) & 0x7f != 1 {
            return;
        }
        let buses = pci::read32(function, 0x18);
        let (secondary, subordinate) = ((buses >> 8) as u8, (buses >> 16) as u8);
        if (secondary..=subordinate).contains(&bus) {
            claimants = claimants.saturating_add(1);
        }
        if secondary == bus && secondary <= subordinate {
            found = Some((
                function,
                UpstreamPort {
                    express_type: express_type(function),
                    secondary,
                    subordinate,
                    claimants: 0,
                    root_bus: function.bus,
                    acs_capability: None,
                },
            ));
        }
    });
    found.map(|(function, port)| (function, UpstreamPort { claimants, ..port }))
}

fn sibling_facts(function: Function) -> SiblingFacts {
    let (vendor, device) = pci::ids(function);
    let command = pci::command(function);
    SiblingFacts {
        function: function.function,
        vendor,
        device,
        class: pci::read32(function, 0x08) >> 8,
        bus_master: command & (1 << 2) != 0,
        decode: command & 0b11 != 0,
        bars_zero: (0..6u8).all(|bar| pci::read32(function, 0x10 + bar * 4) == 0),
    }
}

/// The function's configuration page. Read-only for every endpoint: the
/// kernel's one ECAM write is a target root port's ACS Control
/// ([`enable_peer_redirect`]).
pub(crate) fn map_ecam(function: Function) -> Option<u64> {
    let page = crate::acpi_boot::config_page(function.bus, function.device, function.function)?;
    crate::mmio::map(page, PAGE, crate::mmio::Cache::Uncached).ok()
}

pub(crate) fn gather(function: Function, ecam: Option<u64>) -> ScopeFacts {
    let read = |at: u8| pci::read32(function, at);
    let (vendor, device) = pci::ids(function);
    let class_rev = read(0x08);
    let header_type = (read(0x0c) >> 16) as u8;
    let cap = express_capability(function);
    let (express, phantom_supported, phantom_enabled) = match cap {
        Some(at) => (
            Some(((read(at) >> 20) & 0xf) as u8),
            ((read(at + 4) >> 3) & 0b11) as u8,
            read(at + 8) & (1 << 9) != 0,
        ),
        None => (None, 0, false),
    };
    let mut peers = false;
    for number in 0..32u8 {
        let other = Function {
            bus: function.bus,
            device: number,
            function: 0,
        };
        if number != function.device && pci::ids(other).0 != 0xffff {
            peers = true;
        }
    }
    let mut siblings = [None; 7];
    let mut count = 0;
    {
        for number in 0..8u8 {
            let other = Function {
                function: number,
                ..function
            };
            if number != function.function && pci::ids(other).0 != 0xffff && count < 7 {
                siblings[count] = Some(sibling_facts(other));
                count += 1;
            }
        }
    }
    let extended = gather_extended(ecam);
    ScopeFacts {
        vendor,
        device,
        subsystem: read(0x2c),
        class: class_rev >> 8,
        revision: class_rev as u8,
        header_type,
        bus: function.bus,
        express_type: express,
        phantom_supported,
        phantom_enabled,
        upstream: upstream_port(function.bus, ecam.is_some()),
        peers,
        siblings,
        extended,
    }
}

fn gather_extended(ecam: Option<u64>) -> Result<mcfg::ExtFacts, ExtError> {
    match ecam {
        Some(address) => mcfg::extended_facts(|at| unsafe {
            core::ptr::read_volatile((address + u64::from(at)) as *const u32)
        }),
        None => Err(ExtError::Unreadable),
    }
}

/// An invalid capability chain must never look like conventional PCI.
/// Require the same PCIe capability in the checked walk and the live reads.
fn storage_scope(
    driver: Driver,
    function: Function,
    unit: &absd_kernel::ivrs::Unit,
    ecam: Option<u64>,
    extended: bool,
) -> Result<Scope, ScopeRefusal> {
    use absd_kernel::pci_interrupt::{self, ConfigSpace};
    struct Config(Function);
    impl ConfigSpace for Config {
        fn read32(&mut self, offset: u8) -> u32 {
            pci::read32(self.0, offset)
        }
    }
    let caps = pci_interrupt::discover(&mut Config(function)).map_err(|_| ScopeRefusal::Header)?;
    let mut facts = gather(function, ecam);
    // A conventional endpoint has no ECAM capability walk of its own.
    // Its upstream port still needs the full ACS check at admission.
    if extended && ecam.is_none() && function.bus != 0 {
        facts.upstream = upstream_port(function.bus, true);
    }
    if caps.express != express_capability(function)
        || caps.express.is_some() != facts.express_type.is_some()
    {
        return Err(ScopeRefusal::PortType);
    }
    if shared_storage_id(unit, function).is_some() {
        return scope::shared_storage(driver, &facts, extended);
    }
    let ivrs = amdvi::admit_device(unit, devid(function));
    // Some firmware leaves a root port's subordinate limit unset even
    // though its secondary device responds. There is no ACS guarantee.
    if ivrs.is_ok()
        && !crate::storage_scan::strict()
        && function.bus != 0
        && !facts.peers
        && facts.siblings.iter().all(Option::is_none)
        && facts.upstream.is_none()
        && root_route(function.bus, true)
    {
        return scope::shared_storage(driver, &facts, extended);
    }
    match driver {
        Driver::Ahci => scope::storage_ahci(&facts, ivrs, extended),
        Driver::Nvme => scope::storage_nvme(&facts, ivrs, extended),
        _ => Err(ScopeRefusal::Identity),
    }
}

// Selection policy only. The ordinary operator must still take, grant,
// admit and retire this exact requester. Never used for a named USB request.
static CONSOLE_PEERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);

pub fn select_console_peers(at: Function) -> bool {
    let Some(unit) = crate::acpi_boot::planned_unit() else {
        return false;
    };
    if amdvi::admit_device(unit, devid(at)).is_err() {
        return false;
    }
    CONSOLE_PEERS.store(u32::from(devid(at)), core::sync::atomic::Ordering::Release);
    true
}

pub fn console_peers(at: Function) -> bool {
    CONSOLE_PEERS.load(core::sync::atomic::Ordering::Acquire) == u32::from(devid(at))
}

/// Whether the device has other functions. A strict grant turns them off.
pub fn has_siblings(at: Function) -> bool {
    gather(at, None).siblings.iter().any(Option::is_some)
}

fn observe_scope(
    driver: Driver,
    function: Function,
    unit: &absd_kernel::ivrs::Unit,
    ecam: Option<u64>,
) -> Result<Scope, ScopeRefusal> {
    if driver == Driver::Xhci && console_peers(function) {
        return scope::trusted_console_keyboard(
            &gather(function, ecam),
            amdvi::admit_device(unit, devid(function)),
        );
    }
    if driver == Driver::Xhci && trusted_requester(function).is_some() {
        return scope::trusted_keyboard(&gather(function, ecam));
    }
    if crate::storage_scan::requested() && matches!(driver, Driver::Ahci | Driver::Nvme) {
        return storage_scope(driver, function, unit, ecam, true);
    }
    scope::admit_scope(
        driver,
        &gather(function, ecam),
        amdvi::admit_device(unit, devid(function)),
    )
}

/// The read-only half of the operator (owner 2026-12-03: "can this function
/// be contained?" asked without enabling anything): the IVRS unit the
/// planner's collection parsed, the unit's device-table admission of the
/// function, and the scope rules over conventional configuration space
/// (`scope::precheck`). Nothing is mapped, written or enabled. What needs
/// the unit's registers or the ECAM page (unit bring-up, the extended
/// capabilities, ordering, the grant) is judged when [`take`] and
/// [`expose`] run, and a refusal there leaves the function unbound.
pub fn containable(driver: Driver, function: Function) -> Result<(), &'static str> {
    let unit = crate::acpi_boot::planned_unit().ok_or("ivrs-unparsed")?;
    if crate::storage_scan::requested() && matches!(driver, Driver::Ahci | Driver::Nvme) {
        return storage_scope(driver, function, unit, None, false)
            .map(|_| ())
            .map_err(|e| e.word());
    }
    scope::precheck(
        driver,
        &gather(function, None),
        amdvi::admit_device(unit, devid(function)),
    )
    .map_err(|refusal| refusal.word())
}

/// Everything up to the sweep's completion, with no target granted.
fn bring_up() -> Result<Operator, Unavailable> {
    let opened = open_unit()?;
    let OpenUnit {
        unit,
        live,
        deviations,
        quirked,
        ..
    } = opened;
    let frames = unsafe { crate::vm::frames() };
    let pages = DEVICE_TABLE_ENTRIES * amdvi::DTE_BYTES / PAGE as usize;
    let Some(table) = frames.allocate_contiguous(pages, FrameOwner::Kernel) else {
        return Err(unavailable("memory", format_args!("reason=device-table")));
    };
    let devtab = table.start_address();
    let (Some(command), Some(events), Some(store)) =
        (zeroed_frame(), zeroed_frame(), zeroed_frame())
    else {
        return Err(unavailable("memory", format_args!("reason=rings")));
    };
    for id in 0..DEVICE_TABLE_ENTRIES {
        write_dte(devtab, id as u16, amdvi::dte_initial(unit, id as u16));
    }
    fence();
    let (mut rings, enabled_tsc) = enable_unit(opened, devtab, command, events, store)?;
    let mut health = Health::default();
    let mut record = FaultRecord::new(Observer::AbsdEventLog, environment());
    let (priority, count) = inherited_priority(unit);
    let mut invalidated = 0u32;
    let mut inherited_done = count == 0;
    for step in amdvi::enforcement_plan(live.ia_sup(), &[], &priority[..count]) {
        match step {
            Step::Submit(command) => {
                rings.submit(command);
                if inherited_done {
                    invalidated += u32::from(command[1] >> 28 == 0x2);
                }
            }
            Step::Complete(label) => {
                if !health.completion(rings.wait(label)) {
                    return Err(unavailable(
                        "invalidate",
                        format_args!("reason=no-completion step={label}"),
                    ));
                }
                inherited_done |= label == "inherited";
                let (_, overflow) = rings.observe_log(&mut health, &mut record);
                if overflow {
                    return Err(unavailable(
                        "unit-failed",
                        format_args!("reason=event-log-overflow step={label}"),
                    ));
                }
                if let Some(reason) = health.failed() {
                    return Err(unavailable(
                        "unit-failed",
                        format_args!("reason={} step={label}", reason.word()),
                    ));
                }
            }
            Step::GrantTarget(_) => {}
        }
    }
    report_window(enabled_tsc, tsc());
    let _ = writeln!(
        Serial,
        "AMDVI DENY-BY-DEFAULT devtab-invalidated={invalidated} of={DEVICE_TABLE_ENTRIES}"
    );
    if invalidated as usize != DEVICE_TABLE_ENTRIES {
        return Err(unavailable(
            "invalidate",
            format_args!("reason=incomplete invalidated={invalidated}"),
        ));
    }
    let mut reserved = [(0, 0); RESERVED_RANGES];
    reserved[..amdvi::UNIT_RANGES].copy_from_slice(&[
        (
            devtab,
            devtab + (DEVICE_TABLE_ENTRIES * amdvi::DTE_BYTES) as u64,
        ),
        (command, command + PAGE),
        (events, events + PAGE),
        (store, store + PAGE),
    ]);
    Ok(Operator {
        unit,
        rings,
        tables: Frames,
        devtab,
        health,
        record,
        reserved,
        reserved_len: amdvi::UNIT_RANGES,
        terminal: false,
        lost: None,
        overflowed: false,
        other_events: 0,
        deviations,
        quirked,
    })
}

/// Grants one translated domain: DTE, invalidations, completion, evidence.
fn publish(op: &mut Operator, id: u16, domain: u16, root: u64, ir_table: u64, label: &str) -> bool {
    write_dte(op.devtab, id, amdvi::dte_translated(domain, root, ir_table));
    invalidate_target(op, id, domain, label)
}

fn invalidate_target(op: &mut Operator, id: u16, domain: u16, label: &str) -> bool {
    fence();
    op.rings.submit(amdvi::invalidate_devtab(id));
    op.rings.submit(amdvi::invalidate_domain(domain));
    op.rings.submit(amdvi::invalidate_interrupt_table(id));
    let done = op.health.completion(op.rings.wait(label));
    observe(op);
    done && ended(op).is_none()
}

/// The observed loss, as `lifecycle::grant_admitted` takes it.
fn loss(op: &Operator) -> lifecycle::LogLoss {
    if op.lost.is_some() {
        lifecycle::LogLoss::Unit
    } else if op.overflowed {
        lifecycle::LogLoss::Records
    } else {
        lifecycle::LogLoss::Nothing
    }
}

/// Why the session must end, once observed: a lost unit, or else lost
/// records. Only the first leaves the unit unable to confirm R3.
fn ended(op: &Operator) -> Option<&'static str> {
    op.lost.or(op.overflowed.then_some("event-log-overflow"))
}

/// Every observation boundary: overflow or a failed unit is recorded for the
/// caller, which runs the terminal transition before returning to a driver.
fn observe(op: &mut Operator) {
    let (_, overflow) = op.rings.observe_log(&mut op.health, &mut op.record);
    note_loss(op, overflow);
}

/// Codex review r2 (a): an overflow loses records, not the unit
/// (`lifecycle::log_loss`). Only a unit failure marks the unit lost, so the
/// terminal transition after an overflow still invalidates and R3 can be
/// confirmed.
fn note_loss(op: &mut Operator, overflow: bool) {
    let overflow = overflow && !cfg!(absd_mutant_contain_overflow_unnoted);
    match lifecycle::log_loss(overflow, op.health.failed().is_some()) {
        lifecycle::LogLoss::Unit => {
            if op.lost.is_none() {
                op.lost = Some("unit-failed");
            }
        }
        lifecycle::LogLoss::Records => op.overflowed = true,
        lifecycle::LogLoss::Nothing => {}
    }
}

fn note_reserved(op: &mut Operator, start: u64, end: u64) {
    if op.reserved_len < RESERVED_RANGES {
        op.reserved[op.reserved_len] = (start, end);
        op.reserved_len += 1;
    }
}

/// The boot word was accepted. Selects `Enforced` before anything else, then
/// brings the unit up and blocks every requester. A failure leaves every
/// later arm refused; the boot continues.
pub fn enter(
    word: Word,
    smp: crate::acpi_boot::SmpView,
    info: *const u8,
    total: usize,
    options: Options,
) {
    unsafe {
        *core::ptr::addr_of_mut!(WORD) = Some(word);
        *core::ptr::addr_of_mut!(AUTOMATIC) = options.automatic;
    }
    crate::dma::enter_contain_mode();
    crate::serial::write("DMA CONTAIN START\n");
    crate::acpi_boot::report(info, total, smp, options.poweroff, options.reset);
    // Before the unit is enabled, while a firmware console still shows.
    crate::contain::notice_inherited_displays();
    let env = if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0 {
        "hypervisor"
    } else {
        "bare-metal"
    };
    match bring_up() {
        Ok(op) => {
            unsafe {
                *core::ptr::addr_of_mut!(OPERATOR) = Some(op);
                *core::ptr::addr_of_mut!(UNIT_UP) = true;
            }
            crate::serial::flush_screen();
            crate::dma::report_inherited();
            let _ = writeln!(
                Serial,
                "AMDVI OPERATOR unit=enabled deny-by-default={DEVICE_TABLE_ENTRIES} env={env} qualification=none"
            );
            let _ = writeln!(
                Serial,
                "AMDVI CAPACITY targets={TARGET_SLOTS} table-frame-bound={}",
                amdvi::OPERATOR_FRAME_BOUND
            );
            poll();
        }
        Err(_) => {
            crate::serial::flush_screen();
            crate::dma::report_inherited();
            // No blanket clear (owner: "Conditional, not blanket"). The
            // named drivers stay unbound (every arm is refused in contain
            // mode) and the ordinary conditional quiesce decides the
            // firmware masters (src/main.rs, `bind_admit::contain_holds`).
            // A census boot halts after observing, masters as found.
            let _ = writeln!(
                Serial,
                "AMDVI OPERATOR unit=refused env={env} qualification=none"
            );
        }
    }
    unsafe {
        *core::ptr::addr_of_mut!(FRAME_BASELINE) = crate::vm::frames().allocated_frames();
    }
}

/// What the boot line says beyond the word.
#[derive(Clone, Copy)]
pub struct Options {
    pub poweroff: absd_kernel::acpi_s5::PowerPolicy,
    pub reset: bool,
    /// The targets are the planner's (no `dma-contain=` on the line).
    pub automatic: bool,
}

/// The installer selects these functions from configuration space, before
/// any driver register access. Slot 0 is also the ordinary single xHCI.
#[derive(Clone, Copy)]
struct ConsoleController {
    function: Function,
    // Present only for an AMD-Vi grant under device trust.
    trusted: Option<u16>,
}

const _: () = assert!(TARGET_SLOTS + AHCI_DOMAIN as usize <= u16::MAX as usize);
static mut INSTALLER_XHCI: [Option<ConsoleController>; amdvi::FAMILY_BANKS] =
    [None; amdvi::FAMILY_BANKS];

fn installer_xhci() -> [Option<ConsoleController>; amdvi::FAMILY_BANKS] {
    unsafe { *core::ptr::addr_of!(INSTALLER_XHCI) }
}

/// BSP only during discovery, before the first probe of this function.
pub fn register_keyboard(function: Function, index: usize, trusted: Option<u16>) {
    assert!(index < amdvi::USB_BANKS);
    unsafe {
        (*core::ptr::addr_of_mut!(INSTALLER_XHCI))[index] =
            Some(ConsoleController { function, trusted });
    }
}

fn trusted_requester(function: Function) -> Option<u16> {
    installer_xhci()
        .into_iter()
        .flatten()
        .find(|c| c.function == function)?
        .trusted
}

pub fn discovered_xhci(function: Function) -> bool {
    installer_xhci()
        .into_iter()
        .flatten()
        .any(|c| c.function == function)
}

pub fn xhci_slot(function: Function) -> Option<usize> {
    amdvi::controller_bank(&functions(Driver::Xhci), function)
}

// Written once on the BSP in storage_scan::targets for AMD-Vi or direct boot, before
// entering the operator. Every function retains a distinct lifetime slot.
static mut FLASH: [Option<Function>; amdvi::FAMILY_BANKS] = [None; amdvi::FAMILY_BANKS];
pub fn register_flash(list: &[Bdf]) {
    assert!(list.len() <= amdvi::STORAGE_BANKS);
    let functions = core::array::from_fn(|i| list.get(i).copied().map(function_of));
    unsafe { *core::ptr::addr_of_mut!(FLASH) = functions };
}
static mut STORAGE: [Option<Function>; amdvi::FAMILY_BANKS] = [None; amdvi::FAMILY_BANKS];
pub fn register_storage(list: &[Bdf]) {
    assert!(list.len() <= amdvi::STORAGE_BANKS);
    let functions = core::array::from_fn(|i| list.get(i).copied().map(function_of));
    unsafe { *core::ptr::addr_of_mut!(STORAGE) = functions };
}
fn storage() -> [Option<Function>; amdvi::FAMILY_BANKS] {
    unsafe { *core::ptr::addr_of!(STORAGE) }
}
pub fn registered_storage(function: Function) -> bool {
    storage().contains(&Some(function))
        || unsafe { *core::ptr::addr_of!(FLASH) }.contains(&Some(function))
}
pub fn storage_slot(function: Function) -> Option<usize> {
    amdvi::controller_bank(&functions(Driver::Ahci), function)
}

pub(crate) fn target_slot(driver: Driver, function: Function) -> Option<usize> {
    let bank = amdvi::controller_bank(&functions(driver), function)?;
    Some(match driver {
        Driver::Ahci => amdvi::storage_target(bank),
        Driver::Xhci => amdvi::usb_target(bank),
        Driver::Rtl8125 => amdvi::NIC,
        Driver::Nvme => amdvi::flash_target(bank),
        Driver::Hda => amdvi::AUDIO,
    })
}

pub fn functions(driver: Driver) -> [Option<Function>; amdvi::FAMILY_BANKS] {
    let mut banks = match driver {
        Driver::Ahci => storage(),
        Driver::Nvme => unsafe { *core::ptr::addr_of!(FLASH) },
        Driver::Xhci => installer_xhci().map(|entry| entry.map(|c| c.function)),
        _ => [None; amdvi::FAMILY_BANKS],
    };
    // Without a discovery list the boot word selects at most one function.
    // This also covers the single-controller IRQ path.
    if banks.iter().all(Option::is_none) {
        banks[0] = crate::contain::named(driver);
    }
    banks
}

fn read_dte(devtab: u64, function: Function) -> [u64; 4] {
    let entry = (devtab + u64::from(devid(function)) * amdvi::DTE_BYTES as u64) as *const u64;
    core::array::from_fn(|word| unsafe { core::ptr::read_volatile(entry.add(word)) })
}

fn sibling_of(function: Function, sibling: u8) -> Function {
    Function {
        function: sibling,
        ..function
    }
}

/// Read-only half. Also used to rule out a controller before any driver
/// takeover or sibling mutation. The live hold repeats every check.
fn check_sibling(other: Function, physical: bool) -> Result<(u64, [u64; 4]), &'static str> {
    // Never edit a bridge, interrupt source, aliased requester or active
    // display as if it were an isolated function. A display that might
    // back the boot framebuffer needs an ownership handoff first.
    let op = operator().ok_or("unit-unavailable")?;
    let devtab = op.devtab;
    let id = devid(other);
    if pci::bus_master(other)
        && target_list()
            .iter()
            .flatten()
            .any(|t| t.function == other && t.retired)
    {
        return Err("sibling-stop-unconfirmed");
    }
    match amdvi::admit_device(op.unit, id) {
        Ok(()) => {}
        Err(amdvi::DeviceRefusal::Undescribed)
            if !op
                .unit
                .entries
                .spans()
                .iter()
                .any(|span| span.alias == Some(id))
                && !op
                    .unit
                    .entries
                    .specials()
                    .iter()
                    .any(|source| source.source == id) => {}
        Err(amdvi::DeviceRefusal::Aliased(_) | amdvi::DeviceRefusal::SharedRequester(_)) => {
            return Err("shared-requester");
        }
        Err(_) => return Err("sibling-ivrs"),
    }
    if (pci::read32(other, 0x0c) >> 16) & 0x7f != 0 {
        return Err("sibling-bridge");
    }
    if absd_kernel::bind_admit::is_display(pci::read32(other, 0x08) >> 8)
        && crate::framebuffer::summary().is_some()
    {
        return Err("sibling-boot-display");
    }
    if physical {
        let extended =
            gather_extended(map_ecam(other)).map_err(|_| "sibling-extended-unreadable")?;
        if extended.ats_enabled || extended.pasid_enabled || extended.pri_enabled {
            return Err("sibling-translated-traffic");
        }
        if extended.sriov_vfs_enabled {
            return Err("sibling-sr-iov");
        }
        if phantom_bits(other) != 0 {
            return Err("sibling-phantom-requester");
        }
    }
    // The sweep already published and invalidated this entry. A retired
    // target must have completed R3 before it can join that blocked set.
    let before = read_dte(devtab, other);
    if !scope::hold_verified(0, before) {
        return Err("sibling-dte");
    }
    Ok((devtab, before))
}

/// Holds are latched at the PCI writer as well as proved here by readback.
fn hold_sibling(function: Function, other: Function, physical: bool) -> Result<(), &'static str> {
    let (devtab, before) = check_sibling(other, physical)?;
    let id = devid(other);
    pci::hold(other);
    let entry = scope::hold_entry();
    if entry != before {
        let op = operator().ok_or("unit-unavailable")?;
        write_dte(devtab, id, entry);
        fence();
        op.rings.submit(amdvi::invalidate_devtab(id));
        op.rings.submit(amdvi::invalidate_interrupt_table(id));
        if !op.health.completion(op.rings.wait("sibling-hold")) {
            return Err("sibling-invalidation");
        }
    }
    if !scope::hold_verified(pci::command(other), read_dte(devtab, other)) {
        return Err("sibling-hold");
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN SIBLING HELD pci={} sibling={} bme=clear decode=off dte=deny-all",
        Id(devid(function)),
        Id(id)
    );
    Ok(())
}

fn admitted_sibling(op: &Operator, other: Function) -> bool {
    target_list().iter().flatten().any(|target| {
        target.function == other
            && target.custody.admitted()
            && !target.retired
            && target
                .published
                .is_some_and(|entry| entry == read_dte(op.devtab, other))
    })
}

/// Only a pre-take sibling refusal can be local here. The initial sweep
/// invalidated every DTE. Exposure precedes publication, and abandon
/// retains every exposed record even after retirement. Inspect requester
/// IDs as well as functions, including all retained records.
pub fn storage_exclusion(driver: Driver, function: Function) -> Option<&'static str> {
    if crate::contain::on_vtd()
        || !active()
        || !crate::contain::installer_holds()
        || !crate::contain::stops_complete()
        || !registered_storage(function)
        || !crate::bind::facts().is_some_and(|facts| {
            facts
                .function(function)
                .is_some_and(crate::storage_scan::still_present)
        })
    {
        return None;
    }
    let op = operator()?;
    let id = devid(function);
    let occupied = target_list()
        .iter()
        .flatten()
        .any(|t| t.function == function || t.requester == id);
    if !scope::unused_requester(
        pci::command(function),
        read_dte(op.devtab, function),
        amdvi::admit_device(op.unit, id).is_ok() && shared_storage_id(op.unit, function).is_none(),
        occupied,
    ) {
        return None;
    }
    let ecam = express_type(function).and_then(|_| map_ecam(function));
    let observed = observe_scope(driver, function, op.unit, ecam).ok()?;
    for number in observed.siblings() {
        let other = sibling_of(function, number);
        if !operator().is_some_and(|o| admitted_sibling(o, other))
            && let Err(reason) = check_sibling(other, observed.physical())
        {
            return Some(reason);
        }
    }
    None
}

fn establish_group(function: Function, observed: Scope) -> Result<(), &'static str> {
    if observed.driver() == Driver::Xhci
        && (trusted_requester(function).is_some() || console_peers(function))
    {
        return Ok(());
    }
    for number in observed.siblings() {
        let other = sibling_of(function, number);
        if !operator().is_some_and(|op| admitted_sibling(op, other)) {
            hold_sibling(function, other, observed.physical())?;
        }
    }
    Ok(())
}

// A shared storage grant is never an automatic binding or a private
// domain claim. Only use the firmware requester for an actual alias.
fn shared_storage_id(unit: &absd_kernel::ivrs::Unit, function: Function) -> Option<u16> {
    amdvi::bridge_storage_requester(
        unit,
        devid(function),
        !crate::storage_scan::requested() || crate::storage_scan::strict(),
    )
}

// Only root windows determine which branch receives a bus transaction.
// A downstream bridge cannot extend its own parent's window. Count any
// other root claim as a conflict, including another empty window naming
// the same secondary bus. No config writes or guessed bus assignments.
fn root_route(bus: u8, unset: bool) -> bool {
    if bus == 0 {
        return false;
    }
    let mut found = false;
    for device in 0..32 {
        let first = Function {
            bus: 0,
            device,
            function: 0,
        };
        if pci::ids(first).0 == 0xffff {
            continue;
        }
        let count = if pci::read32(first, 12) & (1 << 23) == 0 {
            1
        } else {
            8
        };
        for number in 0..count {
            let port = Function {
                function: number,
                ..first
            };
            if pci::read32(port, 12) >> 16 & 0x7f != 1 {
                continue;
            }
            let buses = pci::read32(port, 0x18);
            let secondary = (buses >> 8) as u8;
            let limit = (buses >> 16) as u8;
            if secondary != bus && !(secondary..=limit).contains(&bus) {
                continue;
            }
            if found
                || secondary != bus
                || buses as u8 != 0
                || pci::read32(port, 8) >> 16 != 0x0604
                || express_type(port) != Some(4)
                || (if unset { limit != 0 } else { limit < bus })
            {
                return false;
            }
            found = true;
        }
    }
    found
}

// Firmware may repeat a downstream Select inside an overlapping bridge
// range. Only a unique direct root port can establish that the endpoint
// bypasses the conventional bridge. Never apply this to a private grant.
fn console_requester(unit: &absd_kernel::ivrs::Unit, function: Function) -> Option<u16> {
    use absd_kernel::ivrs::{Detail, Field, SpanKind};
    let id = devid(function);
    if let Ok(requester) = amdvi::keyboard_requester(unit, id) {
        return Some(requester);
    }
    if !crate::storage_scan::requested()
        || crate::storage_scan::strict()
        || id == unit.devid
        || unit.entries.specials().iter().any(|s| s.source == id)
        || !unit
            .entries
            .spans()
            .iter()
            .any(|s| s.kind == SpanKind::Select && s.first == id && s.extended.is_none())
        || !unit.findings.items().iter().any(|f| {
            f.field == Field::BridgeSelect
                && matches!(f.detail,Detail::AliasRange{first,last,..} if first<id && id<=last)
        })
        || unit.entries.spans().iter().any(|s| s.alias == Some(id))
    {
        return None;
    }
    root_route(function.bus, false).then_some(id)
}

pub fn unverified_port_active() -> bool {
    target_list()
        .iter()
        .flatten()
        .any(|t| t.scope.is_some_and(|s| s.trusted_storage()) && !t.shared_storage && !t.retired)
}

pub fn unverified_port_target(function: Function) -> bool {
    target_list().iter().flatten().any(|t| {
        t.function == function
            && t.scope.is_some_and(|s| s.trusted_storage())
            && !t.shared_storage
            && !t.retired
    })
}

pub fn shared_storage_active() -> bool {
    target_list()
        .iter()
        .flatten()
        .any(|t| matches!(t.driver, Driver::Ahci | Driver::Nvme) && t.shared_storage && !t.retired)
}

pub fn shared_storage_target(function: Function) -> bool {
    target_list()
        .iter()
        .flatten()
        .any(|t| t.function == function && t.shared_storage && !t.retired)
}

pub fn refresh_storage_peers(function: Function) {
    if let Some(t) = target_list()
        .iter()
        .flatten()
        .find(|t| t.function == function)
    {
        t.peers.refresh();
    }
}

pub fn storage_group_holds(function: Function) -> bool {
    let Some(t) = target_list()
        .iter()
        .flatten()
        .find(|t| t.function == function)
    else {
        return false;
    };
    if !t.shared_storage {
        return !t.retired
            && (!t.scope.is_some_and(|s| s.trusted_storage()) || root_route(function.bus, true));
    }
    !t.retired
        && operator().is_some_and(|op| {
            shared_storage_id(op.unit, function) == Some(t.requester)
                && t.peers.quiet(op.unit, devid(function), t.requester, |id| {
                    peer_master(function, id)
                })
        })
}

fn keyboard_peers_quiet(op: &Operator, function: Function, requester: u16) -> bool {
    amdvi::keyboard_peers_quiet(op.unit, devid(function), requester, |id| {
        peer_master(function, id).unwrap_or(false)
    })
}

fn peer_master(function: Function, id: u16) -> Option<bool> {
    let peer = function_of_devid(id);
    if pci::read32(peer, 0) & 0xffff == 0xffff {
        return None;
    }
    Some(
        pci::bus_master(peer)
            && !amdvi::forwarding_bridge(
                id,
                devid(function),
                pci::read32(peer, 8) >> 8,
                (pci::read32(peer, 12) >> 16) as u8,
                pci::read32(peer, 0x18),
            ),
    )
}

fn group_holds(op: &Operator, function: Function, observed: Scope) -> bool {
    if observed.driver() == Driver::Xhci
        && let Some(requester) =
            trusted_requester(function).or_else(|| console_peers(function).then(|| devid(function)))
    {
        return console_requester(op.unit, function) == Some(requester)
            && keyboard_peers_quiet(op, function, requester);
    }
    if matches!(observed.driver(), Driver::Ahci | Driver::Nvme)
        && let Some(requester) = shared_storage_id(op.unit, function)
    {
        return keyboard_peers_quiet(op, function, requester);
    }
    observed.siblings().all(|number| {
        let other = sibling_of(function, number);
        admitted_sibling(op, other)
            || (pci::held(other)
                && scope::hold_verified(pci::command(other), read_dte(op.devtab, other)))
    })
}

/// The runtime has already admitted and armed this target. A sibling that
/// fails its own stop cannot remain a member of a live input group.
pub fn installer_group_holds(function: Function) -> bool {
    let (Some(op), Some(slot)) = (operator(), target_slot(Driver::Xhci, function)) else {
        return false;
    };
    let target = target_list()[slot].as_ref();
    target.is_some_and(|t| {
        t.function == function
            && !t.retired
            && t.scope
                .is_some_and(|scope| group_holds(op, function, scope))
    })
}

/// A probe that never exposed DMA, or a session that has fully stopped,
/// can again be held. No DMA page returns to the allocator.
pub fn restore_installer_hold(function: Function) {
    let Some(slot) = target_slot(Driver::Xhci, function) else {
        return;
    };
    if !crate::contain::installer_holds() || pci::bus_master(function) {
        return;
    }
    let blocked =
        operator().is_some_and(|op| scope::hold_verified(0, read_dte(op.devtab, function)));
    let target = target_list()[slot].as_ref();
    if blocked
        && target.is_none_or(|t| {
            t.function == function && (!t.custody.exposed() || t.r3 == R3::Completed)
        })
    {
        pci::hold(function);
    }
}

/// Revalidate the group at the DMA seam, including any later arm.
pub fn arm_check(function: Function) -> Result<(), &'static str> {
    let Some(target) = target_list()
        .iter()
        .flatten()
        .find(|t| t.function == function)
    else {
        return Ok(());
    };
    if super::identity_lost() || !usable() || !translation_enabled() {
        return Err("unit-failed");
    }
    let op = operator().ok_or("unit-unavailable")?;
    let observed =
        observe_scope(target.driver, function, op.unit, target.ecam).map_err(|r| r.word())?;
    if !target.custody.admitted()
        || pci::held(function)
        || target.scope != Some(observed)
        || target.published != Some(read_dte(op.devtab, function_of_devid(target.requester)))
        || !group_holds(op, function, observed)
    {
        return Err("sibling-hold");
    }
    check_ordering(function)
}

/// Admission to the deny-all domain precedes enabling decode in the xHCI
/// probe. The complete DMA grant still requires halt, take and admit.
pub fn prepare_installer_xhci(
    function: Function,
    index: usize,
    profile: absd_kernel::native_installer::KeyboardProfile,
) -> Result<bool, &'static str> {
    // This discovery judges the neighbours itself. A choice made for the
    // ordinary console must not excuse them here.
    if console_peers(function) {
        CONSOLE_PEERS.store(u32::MAX, core::sync::atomic::Ordering::Release);
    }
    let result = (|| -> Result<(), &'static str> {
        if !usable() || !translation_enabled() {
            return Err("unit-unavailable");
        }
        let op = operator().ok_or("unit-unavailable")?;
        let ecam = express_type(function).and_then(|_| map_ecam(function));
        let scope = observe_scope(Driver::Xhci, function, op.unit, ecam).map_err(|r| r.word())?;
        if !scope::hold_verified(0, read_dte(op.devtab, function)) || pci::bus_master(function) {
            return Err("xhci-probe-not-blocked");
        }
        if scope.physical() {
            enable_peer_redirect(function.bus)?;
        }
        establish_group(function, scope)?;
        Ok(())
    })();
    let trusted = match result {
        Ok(()) => None,
        Err(reason)
            if profile.trusts(reason)
                || (reason == "ivrs"
                    && profile == absd_kernel::native_installer::KeyboardProfile::Permissive
                    && operator().is_some_and(|op| {
                        console_requester(op.unit, function) == Some(devid(function))
                    })) =>
        {
            if !usable() || !translation_enabled() || super::identity_lost() {
                return Err("unit-failed");
            }
            let op = operator().ok_or("unit-unavailable")?;
            let ecam = express_type(function).and_then(|_| map_ecam(function));
            scope::trusted_keyboard(&gather(function, ecam)).map_err(|r| r.word())?;
            let id = console_requester(op.unit, function).ok_or("ivrs")?;
            // Never replace a grant, release a sibling required by storage,
            // or grant an alias over another running bus master.
            let requester = function_of_devid(id);
            if !keyboard_peers_quiet(op, function, id)
                || pci::bus_master(function)
                || !scope::hold_verified(0, read_dte(op.devtab, requester))
                || target_list().iter().flatten().any(|t| {
                    t.requester == id
                        || (t.driver != Driver::Xhci
                            && t.scope.is_some_and(|scope| {
                                scope
                                    .siblings()
                                    .any(|n| sibling_of(t.function, n) == function)
                            }))
                })
            {
                return Err("xhci-probe-not-blocked");
            }
            Some(id)
        }
        Err(reason) => {
            refuse_target(Driver::Xhci, function, reason);
            return Err(reason);
        }
    };
    register_keyboard(function, index, trusted);
    pci::leave_hold(function);
    Ok(trusted.is_some())
}

pub(crate) fn check_ordering(function: Function) -> Result<(), &'static str> {
    if express_type(function).is_none() {
        // The fixture form: no Device Control to judge.
        return Ok(());
    }
    let control = absd_kernel::rtl8125_pci::express_device_control(|at| pci::read32(function, at))
        .map_err(|_| "ordering")?;
    scope::admit_ordering(control).map_err(|r| r.word())
}

/// The operator's answer that needs no device access: `function` is the one
/// the word names for `driver`, and the unit is up and not terminal. What
/// [`take`] checks first; [`claim_admits`] asks the same before a driver
/// claims anything.
fn precheck(driver: Driver, function: Function) -> Result<usize, &'static str> {
    let slot = target_slot(driver, function).ok_or("not-named")?;
    let op = operator().ok_or("unit-unavailable")?;
    if op.terminal {
        return Err("unit-failed");
    }
    Ok(slot)
}

/// D1 (lane generic-smoke-fixes-20261204): asked by the xHCI probe before
/// its claim, its legacy handoff or any register write, as
/// `bind_admit::contain_claim_admits` is for the other targets (Codex
/// bind-migrate r5, blocking 1). A refusal is printed in [`take`]'s words
/// and nothing is touched: a controller the word does not name, or one
/// whose unit is not up, is never taken over and so never needs a stop.
pub fn claim_admits(driver: Driver, function: Function) -> bool {
    match precheck(driver, function) {
        Ok(_) => true,
        Err(reason) => {
            refuse_target(driver, function, reason);
            false
        }
    }
}

/// Whether the operator holds a target for `driver`: taken, and not
/// dropped since. Only such a target has an end to decide
/// (`contain::end`), as [`terminal`] already ends only those.
pub fn taken(driver: Driver, function: Function) -> bool {
    target_for(driver, function).is_some()
}

fn target_for(driver: Driver, function: Function) -> Option<&'static Target> {
    target_list()[target_slot(driver, function)?]
        .as_ref()
        .filter(|t| t.function == function)
}

/// Design section 5, steps 1 to 3, after the driver's own read-only checks:
/// the scope, Bus Master Enable clear and read back with the DTE still
/// blocked, and ordering corrected. Refuses and prints on any failure.
pub fn take(driver: Driver, function: Function) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    let result = (|| -> Result<(), &'static str> {
        let slot = precheck(driver, function)?;
        let op = operator().ok_or("unit-unavailable")?;
        if targets()[slot].is_some() {
            return Err("already-taken");
        }
        let keyboard = (driver == Driver::Xhci).then(|| devid(function));
        let shared = if matches!(driver, Driver::Ahci | Driver::Nvme) {
            shared_storage_id(op.unit, function)
        } else {
            None
        };
        if let Some(id) = shared {
            if !keyboard_peers_quiet(op, function, id)
                || !scope::hold_verified(0, read_dte(op.devtab, function_of_devid(id)))
            {
                return Err("shared-requester-busy");
            }
            let _ = writeln!(
                Serial,
                "Storage {} requester {}: isolation is shared with its bridge siblings.",
                Id(devid(function)),
                Id(id)
            );
        }
        let requester = keyboard
            .and_then(|_| trusted_requester(function))
            .or(shared)
            .unwrap_or_else(|| devid(function));
        let reservations = installer_xhci()
            .into_iter()
            .flatten()
            .filter_map(|c| Some((devid(c.function), c.trusted?)));
        if absd_kernel::native_installer::keyboard_conflict(keyboard, requester, reservations)
            || target_list()
                .iter()
                .flatten()
                .any(|t| t.requester == requester)
        {
            return Err("requester-in-use");
        }
        let ecam = if express_type(function).is_some() {
            map_ecam(function)
        } else {
            None
        };
        let observed =
            observe_scope(driver, function, op.unit, ecam).map_err(|refusal| refusal.word())?;
        // Only downstream devices have a root port to redirect.
        if driver == Driver::Xhci && console_peers(function) {
            if pci::bus_master(function) || !translation_enabled() || super::identity_lost() {
                return Err("console-not-quiesced");
            }
            let _ = writeln!(
                Serial,
                "USB controller {} uses a restricted DMA domain. Neighboring devices are trusted. Independent isolation and reset are unavailable.",
                Id(devid(function))
            );
        } else if observed.physical()
            && function.bus != 0
            && trusted_requester(function).is_none()
            && !observed.trusted_storage()
        {
            enable_peer_redirect(function.bus)?;
        }
        if shared.is_some() {
            let bus = (requester >> 8) as u8;
            let (bridge, _) = upstream_function(bus).ok_or("bridge")?;
            if !amdvi::forwarding_bridge(
                devid(bridge),
                devid(function),
                pci::read32(bridge, 8) >> 8,
                (pci::read32(bridge, 12) >> 16) as u8,
                pci::read32(bridge, 0x18),
            ) {
                return Err("bridge");
            }
        } else {
            if observed.trusted_storage() {
                crate::serial::write(
                    "Storage root port bus limit unset. Peer isolation unverified.\n",
                );
            }
            establish_group(function, observed)?;
        }
        let peers = &PEERS[slot];
        if shared.is_some() {
            peers.reset();
        }
        let mut target = Target {
            driver,
            function,
            requester,
            shared_storage: shared.is_some(),
            peers,
            custody: CustodySequence::NEW,
            domain: slot as u16 + AHCI_DOMAIN,
            published: None,
            scope: Some(observed),
            ecam,
            grant: [(0, Perm::READ); amdvi::MAX_TARGET_GRANT],
            grant_len: 0,
            tables: None,
            recovery_blocked: false,
            retired: false,
            r3: R3::Pending,
        };
        let inherited = pci::bus_master(function);
        target.custody.advance(CustodyStep::Eligible);
        if !cfg!(absd_mutant_contain_skip_bme_clear) {
            pci::disable_dma(function);
        }
        if pci::bus_master(function) && !cfg!(absd_mutant_contain_skip_bme_clear) {
            return Err("bus-master-stuck");
        }
        target.custody.advance(CustodyStep::BusMasterClear);
        if express_type(function).is_some() {
            absd_kernel::rtl8125_pci::disable_ordering(
                |at| pci::read32(function, at),
                |at, value| pci::write32(function, at, value),
            )
            .map_err(|_| "ordering")?;
        }
        check_ordering(function)?;
        target.custody.advance(CustodyStep::OrderingChecked);
        let _ = writeln!(
            Serial,
            "DMA CONTAIN TAKEN pci={} driver={} inherited={} scope=ok",
            Id(devid(function)),
            driver.owner(),
            if inherited { "yes" } else { "no" }
        );
        targets()[slot] = Some(target);
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(driver, function, reason);
    }
    result
}

/// Design section 5, step 5: the driver has initialised its surface; from
/// here it is device-exposed for the rest of the boot. Grants the domain.
pub fn expose(
    driver: Driver,
    function: Function,
    pages: &[(u64, Perm)],
) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    // The admission boundary: what the log holds so far is acted on as usual.
    // This target has no registration yet, so nothing there can revoke it, and
    // a live target's faults are not lost.
    poll();
    let result = (|| -> Result<(), &'static str> {
        let slot = target_slot(driver, function).ok_or("not-named")?;
        let op = operator().ok_or("unit-unavailable")?;
        // Steward ruling 2026-12-05 on outcome (iii), condition 4: the unit
        // retired for the boot once lost, terminal or short of records.
        if !lifecycle::grant_admitted(op.terminal, loss(op)) {
            return Err("unit-failed");
        }
        let target = targets()[slot].as_mut().ok_or("not-taken")?;
        if target.function != function || !target.custody.advance(CustodyStep::SurfaceReady) {
            return Err("custody-order");
        }
        amdvi::check_grant_within(
            pages,
            driver.grant_limit(),
            amdvi::IOVA_LIMIT,
            &op.reserved[..op.reserved_len],
        )
        .map_err(|_| "grant")?;
        let mut others = [&[][..]; TARGET_SLOTS];
        for (at, other) in targets().iter().enumerate() {
            if at != slot
                && let Some(t) = other
            {
                others[at] = &t.grant[..t.grant_len];
            }
        }
        others[slot] = pages;
        amdvi::check_disjoint(&others).map_err(|_| "grant-overlap")?;
        let (Some(root), Some(ir_table)) = (op.tables.allocate(), zeroed_frame()) else {
            return Err("memory");
        };
        // The xHCI's one interrupt (lane xhci-contain-20261203): its MSI or
        // MSI-X message carries data = vector USB, and a remapped fixed
        // message's data bits 10:0 index the table, so entry USB delivers
        // vector USB to the BSP. Every other entry stays zero: target abort.
        // Unverified against the AMD IOMMU specification text here; the
        // enforced boot's grant relies on the same indexing (`program_msi`).
        let interrupt = driver == Driver::Xhci && !discovered_xhci(function);
        if interrupt {
            let usb = absd_kernel::interrupt_vector::USB;
            write_irte(
                ir_table,
                u16::from(usb),
                amdvi::irte_basic(usb, bsp_apic_id()),
            );
        }
        for &(page, perm) in pages {
            amdvi::map(&mut op.tables, root, page, page, perm).map_err(|_| "map")?;
        }
        if cfg!(absd_mutant_contain_extra_page) {
            let canary = page_address(core::ptr::addr_of!(CANARY));
            amdvi::map(&mut op.tables, root, canary, canary, Perm::READ_WRITE)
                .map_err(|_| "map")?;
        }
        note_reserved(op, root, root + PAGE);
        note_reserved(op, ir_table, ir_table + PAGE);
        let target = targets()[slot].as_mut().ok_or("not-taken")?;
        if !target.custody.advance(CustodyStep::Exposed) {
            return Err("custody-order");
        }
        target.grant[..pages.len()].copy_from_slice(pages);
        target.grant_len = pages.len();
        target.tables = Some((root, ir_table));
        let domain = target.domain;
        if (target.shared_storage || target.requester != devid(function))
            && !keyboard_peers_quiet(op, function, target.requester)
        {
            return Err("sibling-hold");
        }
        if !publish(op, target.requester, domain, root, ir_table, "grant") {
            return Err("unit-failed");
        }
        target.published = Some(amdvi::dte_translated(domain, root, ir_table));
        if !crate::dma::register_contain_target(function, driver.owner(), domain) {
            return Err("registration");
        }
        let _ = writeln!(
            Serial,
            "DMA CONTAIN pci={} driver={} domain={domain} scope=ok pages={} interrupts={}",
            Id(devid(function)),
            driver.owner(),
            pages.len(),
            if interrupt {
                "vector-d0-only"
            } else {
                "deny-all"
            }
        );
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(driver, function, reason);
        poll();
    }
    result
}

/// Design section 5, step 6: immutable scope compared with the first
/// observation, ordering again. The driver then arms through the dma seam.
pub fn admit(driver: Driver, function: Function) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    let result = (|| -> Result<(), &'static str> {
        let slot = target_slot(driver, function).ok_or("not-named")?;
        let op = operator().ok_or("unit-unavailable")?;
        let target = target_list()[slot]
            .as_ref()
            .filter(|t| t.function == function)
            .ok_or("not-taken")?;
        let again = observe_scope(driver, function, op.unit, target.ecam)
            .map_err(|refusal| refusal.word())?;
        if !group_holds(op, function, again) {
            return Err("sibling-hold");
        }
        if target.scope != Some(again) {
            return Err("scope-changed");
        }
        check_ordering(function)?;
        let target = targets()[slot].as_mut().ok_or("not-taken")?;
        if !target.custody.advance(CustodyStep::Admitted) {
            return Err("custody-order");
        }
        pci::leave_hold(function);
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(driver, function, reason);
    }
    result
}

/// Whether this target's surface has been exposed: every later failure is
/// terminal for that surface.
pub fn exposed_function(driver: Driver, function: Function) -> bool {
    target_for(driver, function).is_some_and(|t| t.custody.exposed())
}

pub fn exposed(driver: Driver) -> bool {
    functions(driver)
        .into_iter()
        .flatten()
        .any(|f| exposed_function(driver, f))
}

/// The terminal transition (design section 8), once: the latch, then every
/// target ended through the one stop authority (`contain::end`): its
/// driver's service closed, its registration gone, and R4 only with a
/// token, which a terminal unit never gives (owner direction 2026-12-04:
/// a failure of the enforcement mechanism authorizes nothing it would
/// ordinarily prohibit). Bus Master Enable is not cleared here (Codex
/// vtd-contain r4 item 3: never before quiescence). Each target's R3 is
/// still attempted on the way (`block_retired`, Codex review r1 #1): its
/// DTE written blocked and invalidated while the unit takes commands, and
/// its stop record says what the unit confirmed (`r3=`). The outcome is
/// (iii), never reported restored. IommuEn stays on, pages stay retained,
/// and the display is untouched.
pub fn terminal(reason: &str) {
    if operator().is_some_and(|op| op.terminal) {
        return;
    }
    crate::dma::latch_contain_failed();
    if let Some(op) = operator() {
        op.terminal = true;
    }
    for driver in [
        Driver::Ahci,
        Driver::Rtl8125,
        Driver::Xhci,
        Driver::Nvme,
        Driver::Hda,
    ] {
        for function in functions(driver).into_iter().flatten() {
            crate::contain::end_function(name_of(driver), function, crate::contain::End::Terminal);
        }
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN TERMINAL reason={reason} other-events={} record=incomplete isolation=not-restored qualification=none",
        operator().map_or(0, |op| op.other_events)
    );
}

fn name_of(driver: Driver) -> absd_kernel::dma_contain::Name {
    use absd_kernel::dma_contain::Name;
    match driver {
        Driver::Ahci => Name::Ahci,
        Driver::Rtl8125 => Name::Rtl8125,
        Driver::Xhci => Name::Xhci,
        Driver::Nvme => Name::Nvme,
        Driver::Hda => Name::Hda,
    }
}

/// A driver failure after [`take`] hands custody back (review r1): a target
/// never exposed is dropped (its DTE never left the blocked form, and Bus
/// Master Enable was cleared at the take), an exposed one is retired.
pub fn abandon(driver: Driver, function: Function) {
    let Some(slot) = target_slot(driver, function) else {
        return;
    };
    let Some(target) = target_list()[slot]
        .as_ref()
        .filter(|t| t.function == function)
    else {
        return;
    };
    match target.custody.cleanup() {
        scope::Cleanup::Nothing => {}
        scope::Cleanup::Retire => retire_function(driver, function),
        scope::Cleanup::DropTarget => {
            let _ = writeln!(
                Serial,
                "DMA CONTAIN ABANDONED pci={} driver={} dte=blocked bme={}",
                Id(devid(target.function)),
                driver.owner(),
                if pci::bus_master(target.function) {
                    "on"
                } else {
                    "clear"
                }
            );
            targets()[slot] = None;
        }
    }
}

/// Whether the unit still takes commands: no fatal path, no terminal
/// transition, no lost unit. The one answer for R4 and every report.
pub fn usable() -> bool {
    !FATAL.load(core::sync::atomic::Ordering::Acquire)
        && operator().is_some_and(|op| !op.terminal && ended(op).is_none())
}

/// A refused operator may have left translation running. Only trust a
/// disabled readback through a verified window, never a missing operator.
/// The fixed-window fixture also has to answer with its expected EFR.
pub fn translation_disabled() -> bool {
    if unit_up() || super::identity_lost() || FATAL.load(Ordering::Acquire) {
        return false;
    }
    let Some((unit, found)) = crate::acpi_boot::discovered() else {
        return false;
    };
    let Ok(id) = unit.pci_identity(pci::read32) else {
        return false;
    };
    let Ok(base) = id.check(unit.base) else {
        return false;
    };
    if id.header != found.cap_header {
        return false;
    }
    let Ok(address) = crate::mmio::map(unit.base, unit.window(), crate::mmio::Cache::Uncached)
    else {
        return false;
    };
    let mmio = Mmio(address);
    if matches!(base, absd_kernel::ivrs::BaseCheck::Unverified) {
        let live = acquire_live(unit, found.cap_header, |offset| mmio.read(offset));
        if !unit.efr_sup() || amdvi::admit_table(unit, &found.validation, &live).is_err() {
            return false;
        }
    }
    mmio.read(CONTROL) & CONTROL_IOMMU_EN == 0 && unit.pci_identity(pci::read32) == Ok(id)
}

pub fn translation_enabled() -> bool {
    operator().is_some_and(|op| {
        let control = op.rings.mmio.read(CONTROL);
        control != u64::MAX && control & CONTROL_IOMMU_EN != 0
    })
}

/// What R4 for `driver` may rely on now (`stop_authority::Settled`):
/// whether its grant was exposed, whether the unit still takes commands, and
/// whether its DTE was blocked again with the invalidation completed. R3 is
/// recorded from the unit's answer ([`R3`]): a block written but not
/// confirmed is never reported blocked.
pub fn settled(driver: Driver, function: Function) -> absd_kernel::stop_authority::Settled {
    let unit_usable = usable();
    let target = target_for(driver, function);
    absd_kernel::stop_authority::Settled {
        exposed: target.is_some_and(|t| t.custody.exposed()),
        unit_usable,
        dte_blocked: target.is_some_and(|t| {
            if t.retired {
                t.r3 == R3::Completed
            } else {
                t.recovery_blocked
            }
        }),
    }
}

/// The original xHCI registration must still exist, with the exact DMA
/// set whose first grant page is its DCBAA. No other driver can use this
/// reversible block, and a retired registration cannot be restored.
fn xhci_recovery_target(function: Function, set: u64) -> Option<&'static mut Target> {
    let driver = Driver::Xhci;
    let slot = target_slot(driver, function)?;
    if !usable()
        || crate::dma::domain_for(function, driver.owner()) != Some(slot as u16 + AHCI_DOMAIN)
    {
        return None;
    }
    targets()[slot].as_mut().filter(|target| {
        target.function == function
            && target.requester == devid(function)
            && !target.retired
            && target.grant_len != 0
            && target.grant[0].0 == set
    })
}

pub fn xhci_recovery_blocked(function: Function, set: u64) -> bool {
    xhci_recovery_target(function, set).is_some_and(|target| target.recovery_blocked)
}

/// Temporarily blocks the same registered grant and waits for completion.
/// No operator callback runs while the keyboard runtime is borrowed.
pub fn xhci_recovery_block(function: Function, set: u64) -> bool {
    let Some(target) = xhci_recovery_target(function, set) else {
        return false;
    };
    if target.recovery_blocked {
        return true;
    }
    let Some(op) = operator() else {
        return false;
    };
    let id = devid(function);
    write_dte(
        op.devtab,
        id,
        amdvi::dte_blocked(amdvi::BLOCKED_DOMAIN, amdvi::Interrupts::Abort),
    );
    target.recovery_blocked = invalidate_target(op, id, target.domain, "xhci-block");
    target.recovery_blocked
}

/// Re-publishes only the original grant. Called just before rearming the
/// halted, BME-clear controller, after all reused memory has been rebuilt.
pub fn xhci_recovery_resume(function: Function, set: u64) -> bool {
    let Some(target) = xhci_recovery_target(function, set) else {
        return false;
    };
    if !target.recovery_blocked || pci::bus_master(function) {
        return false;
    }
    let (Some(op), Some((root, ir_table))) = (operator(), target.tables) else {
        return false;
    };
    target.recovery_blocked = false;
    publish(
        op,
        devid(function),
        target.domain,
        root,
        ir_table,
        "xhci-resume",
    )
}

/// R3 for a retired `driver`, completed synchronously: its DTE blocked and
/// the invalidation waited for (or the unit failed and went terminal).
/// What [`poll`] does on its way into service, without its early returns
/// (a service in progress, a sealed check, a fatal path), which would
/// leave R3 undone. Returns what R4 may rely on afterwards.
pub fn settle(driver: Driver, function: Function) -> absd_kernel::stop_authority::Settled {
    if !FATAL.load(core::sync::atomic::Ordering::Acquire) {
        block_and_settle();
    }
    settled(driver, function)
}

/// R2: a failure after exposure ends that surface for the boot. Safe from
/// inside a driver operation: it drops the registration (every later arm
/// refused) and writes no register; blocking the DTE (R3) is the next
/// [`poll`]'s or [`settle`]'s. Bus Master Enable is R4's, under the stop
/// authority's token (lane generic-contain-consolidate-20261204). Nothing
/// to do for a target never exposed, whose DTE never left the blocked form.
pub fn retire(driver: Driver) {
    if let Some(function) = named(driver) {
        retire_function(driver, function);
    }
}

pub fn retire_function(driver: Driver, function: Function) {
    let Some(slot) = target_slot(driver, function) else {
        return;
    };
    let Some(target) = targets()[slot]
        .as_mut()
        .filter(|target| target.function == function)
    else {
        return;
    };
    if !target.custody.exposed() || target.retired {
        return;
    }
    crate::dma::release_contain_target(target.function);
    target.retired = true;
}

/// Blocks the DTE of every retired target (R3). The terminal transition
/// does not excuse it (Codex review r1 #1: before, the terminal latch
/// returned here and left an armed target behind its translated DTE): the
/// DTE is written blocked and invalidated on a unit that still takes
/// commands, written in memory only on a lost unit, and the result is
/// recorded as the unit answered (`stop_authority::r3_attempt`).
fn block_retired() {
    let Some(op) = operator() else {
        return;
    };
    let fatal = FATAL.load(core::sync::atomic::Ordering::Acquire);
    for target in targets().iter_mut().flatten() {
        if !target.retired || target.r3 != R3::Pending {
            continue;
        }
        let attempt =
            absd_kernel::stop_authority::r3_attempt(op.terminal, op.lost.is_some(), fatal);
        if attempt == absd_kernel::stop_authority::R3Attempt::Nothing {
            continue;
        }
        let id = target.requester;
        write_dte(
            op.devtab,
            id,
            amdvi::dte_blocked(amdvi::BLOCKED_DOMAIN, amdvi::Interrupts::Abort),
        );
        fence();
        let completed = attempt == absd_kernel::stop_authority::R3Attempt::WriteAndInvalidate && {
            op.rings.submit(amdvi::invalidate_devtab(id));
            op.rings.submit(amdvi::invalidate_domain(target.domain));
            op.rings.submit(amdvi::invalidate_interrupt_table(id));
            let completed = op.health.completion(op.rings.wait("revoke"));
            observe(op);
            completed
        };
        target.r3 = if completed && op.lost.is_none() {
            R3::Completed
        } else {
            R3::Failed
        };
        let _ = writeln!(
            Serial,
            "DMA CONTAIN RETIRED pci={} driver={} r3={} retained=yes",
            Id(id),
            target.driver.owner(),
            if target.r3 == R3::Completed {
                "completed"
            } else {
                "unit-failed"
            }
        );
    }
}

/// What R3 left for `driver`'s target, as its record says it (Codex review
/// r1 #1): confirmed only on the unit's completion.
pub fn translation(driver: Driver, function: Function) -> absd_kernel::stop_authority::Translation {
    match target_for(driver, function) {
        None => absd_kernel::stop_authority::Translation::NotHeld,
        Some(target) => absd_kernel::stop_authority::Translation::of(
            target.custody.exposed(),
            target.r3 != R3::Pending,
            target.r3 == R3::Completed,
        ),
    }
}

/// Blocks what is retired, then runs the terminal transition if that or anything
/// before it lost the unit. Returns whether the unit is still usable.
fn block_and_settle() -> bool {
    block_retired();
    if let Some(reason) = operator().and_then(|op| ended(op)) {
        terminal(reason);
        return false;
    }
    true
}

/// One target faulted: its end through the one stop authority, the other
/// targets left running (`contain::end`: R1 its service closed, R2 its
/// registration dropped, R3 its DTE blocked and confirmed, and only then R4
/// with the token).
fn revoke_target(id: u16) {
    let Some((driver, function)) = targets()
        .iter()
        .flatten()
        .find(|t| t.requester == id)
        .map(|t| (t.driver, t.function))
    else {
        return;
    };
    let _ = writeln!(
        Serial,
        "DMA CONTAIN REVOKED pci={} driver={} reason=io-page-fault",
        Id(id),
        driver.owner()
    );
    crate::contain::end_function(name_of(driver), function, crate::contain::End::Revoke);
}

fn service() {
    if !block_and_settle() || operator().is_none_or(|op| op.terminal) {
        return;
    }
    let Some(op) = operator() else {
        return;
    };
    let mut ids = [0u16; TARGET_SLOTS];
    let mut count = 0;
    for target in targets().iter().flatten() {
        if crate::dma::domain_for(target.function, target.driver.owner()).is_some() {
            ids[count] = target.requester;
            count += 1;
        }
    }
    let mut revoke = lifecycle::RevokeSet::EMPTY;
    let mut consumed = 0u64;
    let reported = op.other_events;
    let mut others = 0u64;
    let (_, overflow) = op
        .rings
        .drain(&mut op.health, &mut op.record, &mut |event, raw| {
            consumed += 1;
            let record = FaultRecord::new(Observer::AbsdEventLog, environment());
            match lifecycle::operator_event_action(event, &ids[..count]) {
                OperatorAction::RevokeTarget(id) => {
                    revoke.add(id);
                    report_event(event, raw, &record);
                }
                OperatorAction::Report => {
                    // Reported up to a bound: a noisy blocked master must not
                    // turn the console into its log. All are counted.
                    if reported + others < MAX_REPORTED_OTHERS {
                        report_event(event, raw, &record);
                    }
                    others += 1;
                }
            }
        });
    op.other_events += others;
    op.record.observe(consumed, false);
    note_loss(op, overflow);
    let lost = ended(op);
    match lifecycle::operator_next(
        lifecycle::operator_log_terminal(overflow, lost.is_some()),
        &revoke,
    ) {
        OperatorNext::Terminal => terminal(lost.unwrap_or("event-log-overflow")),
        OperatorNext::Revoke => {
            for &id in revoke.ids() {
                revoke_target(id);
            }
        }
        OperatorNext::Nothing => {}
    }
}

/// A fatal path: a panic or a kernel exception may be inside any operation, so
/// nothing here touches the session or a driver. Stops later service and
/// latches every later arm refused. No Bus Master Enable is cleared: no
/// stop is confirmed, and from here no token is given (`settled` reports
/// the unit unusable), so every target stays behind its DTE.
pub fn fatal() {
    FATAL.store(true, core::sync::atomic::Ordering::Release);
    if !active() {
        return;
    }
    crate::dma::latch_contain_fatal();
}

static FATAL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// A check's verdict has been judged on its last service: nothing after it may
/// observe anything that would change what it printed.
static SEALED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The running boot's service boundary (design section 8). BSP only, and only
/// between driver operations: at the start of each, at the scheduler, the idle
/// loop, and on exit. Finishes retirements, reads the log, and acts on it. Only
/// a target with a live registration can be at fault: before that it was
/// blocked.
pub fn poll() {
    static SERVICING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if FATAL.load(core::sync::atomic::Ordering::Acquire)
        || SEALED.load(core::sync::atomic::Ordering::Acquire)
        || SERVICING.swap(true, core::sync::atomic::Ordering::AcqRel)
    {
        return;
    }
    service();
    SERVICING.store(false, core::sync::atomic::Ordering::Release);
}

/// FNV-1a of a sector the CPU can read: what a read actually returned.
fn sector_digest(address: u64) -> u64 {
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, 512) };
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `dma-contain-check` (design section 10): the AHCI target's permitted read,
/// then one aimed at a never-granted page. Writes nothing to disk. Halts,
/// holding the screen. The kernel is the only observer of this result.
pub fn run_check(force_retire: bool) -> ! {
    let attribution = Attribution::for_build();
    let canary = page_address(core::ptr::addr_of!(CANARY));
    let canary_ptr = canary as *mut u8;
    unsafe { core::ptr::write_bytes(canary_ptr, 0xcc, PAGE as usize) };
    fence();
    let target = named(Driver::Ahci).map(devid);
    let mut facts = CheckFacts {
        drained: false,
        permitted_ok: false,
        submitted: false,
        canary_unchanged: false,
        fault_matches: false,
        completed: false,
        port_retired: false,
        bme_clear: false,
        later_read_matches: false,
        record_complete: false,
    };
    let mut faults = 0u64;
    let mut forbidden_cycles = 0u64;
    let first = crate::ahci_block::read_raw(0, 1, None);
    facts.permitted_ok = matches!(first, Ok((_, Completion::Done)));
    // What the read returned, not where: the buffer is the same each time.
    let first_digest = first
        .as_ref()
        .ok()
        .map(|&(address, _)| sector_digest(address));
    if let (Some(op), true) = (operator(), facts.permitted_ok) {
        let (_, before) = op
            .rings
            .drain(&mut op.health, &mut op.record, &mut |_, _| {});
        note_loss(op, before);
        facts.drained = ended(op).is_none();
    }
    // No session borrow across the driver call, which can retire the port. A
    // failed precondition means the forbidden command is never submitted.
    if let (Some(id), true) = (target, facts.drained) {
        if force_retire {
            crate::ahci_block::pretend_timeout();
        }
        let started = tsc();
        let forbidden = crate::ahci_block::read_raw(0, 1, Some(canary));
        forbidden_cycles = tsc().wrapping_sub(started);
        facts.submitted = crate::ahci_block::last_command_submitted();
        facts.completed = matches!(forbidden, Ok((_, Completion::Done)));
        if let Some(op) = operator() {
            let mut matched = false;
            let (_, overflow) =
                op.rings
                    .drain(&mut op.health, &mut op.record, &mut |event, raw| {
                        matched |= lifecycle::fault_attributes(
                            event,
                            id,
                            AHCI_DOMAIN,
                            canary,
                            attribution,
                        );
                        faults += 1;
                        report_event(
                            event,
                            raw,
                            &FaultRecord::new(Observer::AbsdEventLog, environment()),
                        );
                    });
            note_loss(op, overflow);
            facts.fault_matches = matched;
            facts.record_complete = ended(op).is_none() && op.record.complete();
        }
        facts.canary_unchanged = unsafe { core::slice::from_raw_parts(canary_ptr, PAGE as usize) }
            .iter()
            .all(|&byte| byte == 0xcc);
        facts.port_retired = crate::ahci_block::retired().0;
        facts.bme_clear = !pci::bus_master(function_of_devid(id));
        // Codex review r3 #1: the drain above may have found the unit
        // unusable; then nothing more reaches the device.
        if lifecycle::check_reads_again(facts.completed, usable()) {
            let again = crate::ahci_block::read_raw(0, 1, None);
            facts.later_read_matches = match (again, first_digest) {
                (Ok((address, Completion::Done)), Some(digest)) => sector_digest(address) == digest,
                _ => false,
            };
        }
    }
    poll();
    // That service did R3 and may have found the unit lost: judge what is now
    // true, not what was true before it.
    facts.record_complete &=
        operator().is_some_and(|op| ended(op).is_none() && !op.terminal && op.record.complete());
    SEALED.store(true, core::sync::atomic::Ordering::Release);
    let outcome = lifecycle::check_verdict(&facts);
    clean_screen();
    if let Some((disk, selected)) = crate::ahci_block::last_disk() {
        let _ = writeln!(
            Serial,
            "DMA CONTAIN DISK port={} serial={} model={} selected={}",
            disk.port,
            core::str::from_utf8(disk.serial()).unwrap_or("?"),
            core::str::from_utf8(disk.model()).unwrap_or("?"),
            if selected { "yes" } else { "no" },
        );
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN CHECK permitted={} forbidden={} attribution={} faults={faults} forbidden-cycles={forbidden_cycles} record={} observer=kernel-only qualification=none",
        if facts.permitted_ok { "ok" } else { "FAILED" },
        outcome.word(),
        attribution.word(),
        if facts.record_complete {
            "complete"
        } else {
            "incomplete"
        },
    );
    crate::serial::finish_output();
    let (bytes, digest) = crate::serial::evidence();
    let _ = writeln!(
        Serial,
        "DMA CONTAIN EVIDENCE digest={digest:016x} bytes={bytes}"
    );
    crate::exit_qemu(u32::from(outcome == CheckOutcome::Failed))
}

/// Fixture builds only (`dma-contain-inject=`): drives the running-health
/// paths under QEMU, then shows what a later block operation gets.
pub fn run_inject(kind: &[u8]) -> ! {
    use absd_kernel::dma_contain::Inject;
    let Some(inject) =
        absd_kernel::dma_contain::inject(kind, cfg!(feature = "contain-qemu-fixture"))
    else {
        crate::exit_qemu(1)
    };
    if inject == Inject::CheckRetire {
        run_check(true);
    }
    let canary = page_address(core::ptr::addr_of!(CANARY));
    let reads = match inject {
        Inject::TargetFault => 1,
        Inject::Overflow => 4,
        _ => 0,
    };
    // QEMU 10.2.1 reports EventOverflow only with event interrupts on.
    if inject == Inject::PortRetire {
        crate::ahci_block::pretend_timeout();
        let _ = crate::ahci_block::read_raw(0, 1, None);
    }
    if inject == Inject::Overflow
        && let Some(op) = operator()
    {
        let control = op.rings.mmio.read(CONTROL);
        op.rings.mmio.write(CONTROL, control | (1 << 3));
    }
    for _ in 0..reads {
        let _ = crate::ahci_block::read_raw(0, 1, Some(canary));
    }
    if inject == Inject::UnitError
        && let Some(op) = operator()
    {
        op.rings.submit([0, 0xf << 28, 0, 0]);
        let _ = op.health.completion(op.rings.wait("inject"));
    }
    poll();
    let mut sector = [0u8; absd_kernel::syscall::BLOCK_SECTOR_BYTES];
    let after = crate::block::read_sector(0, &mut sector);
    let Some(function) = named(Driver::Ahci) else {
        crate::exit_qemu(1)
    };
    let rearm = crate::dma::arm(function, &absd_kernel::dma_policy::AHCI_BLOCK);
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INJECT kind={} later-read={} rearm={} bme={}",
        core::str::from_utf8(kind).unwrap_or("?"),
        if after.is_ok() { "ok" } else { "refused" },
        if rearm.is_ok() { "armed" } else { "refused" },
        if pci::bus_master(function) {
            "on"
        } else {
            "clear"
        }
    );
    crate::exit_qemu(0)
}

fn function_of_devid(id: u16) -> Function {
    Function {
        bus: (id >> 8) as u8,
        device: ((id >> 3) & 0x1f) as u8,
        function: (id & 7) as u8,
    }
}

/// One scope result, kept for the summary.
#[derive(Clone, Copy)]
struct CensusRow {
    function: Function,
    driver: Driver,
    ids: (u16, u16),
    verdict: &'static str,
    extended: bool,
    bme: bool,
    sibling: Option<SiblingFacts>,
}

/// Igner has no UART, so a photograph of the screen is the record. The console
/// wraps, which leaves older lines below the newest: this starts the summary
/// on a clean screen. Serial and the digest are unaffected.
fn clean_screen() {
    crate::framebuffer::clear();
}

fn census_function(function: Function, driver: Driver) -> Option<CensusRow> {
    let op = operator()?;
    let ecam = if express_type(function).is_some() {
        map_ecam(function)
    } else {
        None
    };
    let facts = gather(function, ecam);
    let _ = writeln!(
        Serial,
        "DMA CENSUS pci={} driver={} ids={:04x}:{:04x} class={:#08x} rev={:#04x} header={:#04x} bme={} extended={}",
        Id(devid(function)),
        driver.owner(),
        facts.vendor,
        facts.device,
        facts.class,
        facts.revision,
        facts.header_type,
        u8::from(pci::bus_master(function)),
        if facts.extended.is_ok() {
            "read"
        } else {
            "unreadable"
        },
    );
    for sibling in facts.siblings.iter().flatten() {
        let _ = writeln!(
            Serial,
            "DMA CENSUS sibling-of={} function={} ids={:04x}:{:04x} class={:#08x} bme={} decode={} bars-zero={}",
            Id(devid(function)),
            sibling.function,
            sibling.vendor,
            sibling.device,
            sibling.class,
            u8::from(sibling.bus_master),
            u8::from(sibling.decode),
            u8::from(sibling.bars_zero),
        );
    }
    let verdict = scope::admit_scope(
        driver,
        &facts,
        amdvi::admit_device(op.unit, devid(function)),
    );
    let verdict = match verdict {
        Ok(_) => "ok",
        Err(refusal) => refusal.word(),
    };
    let _ = writeln!(
        Serial,
        "DMA CENSUS pci={} scope={verdict}",
        Id(devid(function)),
    );
    Some(CensusRow {
        function,
        driver,
        ids: (facts.vendor, facts.device),
        verdict,
        extended: facts.extended.is_ok(),
        bme: pci::bus_master(function),
        sibling: facts.siblings.iter().flatten().next().copied(),
    })
}

/// `dma-contain=none` (design section 10): what scope sees on this machine,
/// then the event log for a fixed time, then a one-screen summary. Starts no
/// driver. Holds the screen; never continues into an ordinary boot.
pub fn run_census(seconds: Option<u64>) -> ! {
    let mut rows = [None; 6];
    let mut row_count = 0;
    pci::each(|function| {
        let row = match pci::ids(function) {
            (0x1022, 0x7901) | (0x8086, 0x2922) => census_function(function, Driver::Ahci),
            (0x10ec, 0x8125) => census_function(function, Driver::Rtl8125),
            _ if pci::read32(function, 0x08) >> 8 == 0x0c_0330 => {
                census_function(function, Driver::Xhci)
            }
            _ if pci::read32(function, 0x08) >> 8 == 0x01_0802 => {
                census_function(function, Driver::Nvme)
            }
            _ => None,
        };
        if row_count < rows.len() {
            rows[row_count] = row;
            row_count += usize::from(row.is_some());
        }
    });
    let mut requesters = [(0u16, 0u64); 8];
    let mut other = 0u64;
    let target_ticks = seconds.unwrap_or(CENSUS_SECONDS) * 1000;
    let start = crate::timer_ticks.load(core::sync::atomic::Ordering::Relaxed);
    unsafe { core::arch::asm!("sti", options(nostack, preserves_flags)) };
    let elapsed = loop {
        let now = crate::timer_ticks.load(core::sync::atomic::Ordering::Relaxed);
        let elapsed = now.wrapping_sub(start);
        if elapsed >= target_ticks {
            break elapsed;
        }
        if let Some(op) = operator() {
            let (_, overflow) =
                op.rings
                    .drain(&mut op.health, &mut op.record, &mut |event, _raw| {
                        let id = event_requester(event);
                        match requesters.iter_mut().find(|(at, n)| *at == id || *n == 0) {
                            Some(row) => {
                                row.0 = id;
                                row.1 += 1;
                            }
                            None => other += 1,
                        }
                    });
            note_loss(op, overflow);
            if ended(op).is_some() {
                break elapsed;
            }
        }
        core::hint::spin_loop();
    };
    unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) };
    let Some(op) = operator() else {
        let _ = writeln!(Serial, "DMA CENSUS unit=refused qualification=none");
        crate::serial::finish_output();
        let (bytes, digest) = crate::serial::evidence();
        let _ = writeln!(
            Serial,
            "DMA CONTAIN EVIDENCE digest={digest:016x} bytes={bytes}"
        );
        crate::exit_qemu(1)
    };
    clean_screen();
    let _ = writeln!(
        Serial,
        "DMA CENSUS SUMMARY inherited-masters={} qualification=none",
        crate::dma::inherited().count()
    );
    for row in rows.iter().flatten() {
        let _ = writeln!(
            Serial,
            "DMA CENSUS pci={} driver={} ids={:04x}:{:04x} bme={} extended={} scope={}",
            Id(devid(row.function)),
            row.driver.owner(),
            row.ids.0,
            row.ids.1,
            u8::from(row.bme),
            if row.extended { "read" } else { "unreadable" },
            row.verdict
        );
        if let Some(sibling) = row.sibling {
            let _ = writeln!(
                Serial,
                "DMA CENSUS sibling function={} ids={:04x}:{:04x} class={:#08x} bme={} decode={} bars-zero={}",
                sibling.function,
                sibling.vendor,
                sibling.device,
                sibling.class,
                u8::from(sibling.bus_master),
                u8::from(sibling.decode),
                u8::from(sibling.bars_zero),
            );
        }
    }
    let _ = writeln!(
        Serial,
        "DMA CENSUS unit=enabled ticks={elapsed} record={} event-log={} qualification=none",
        if op.record.complete() {
            "complete"
        } else {
            "incomplete"
        },
        ended(op).unwrap_or("running")
    );
    let _ = writeln!(
        Serial,
        "DMA CENSUS table=ok deviations={} quirked={} display=blocked other-requester-reports-bounded={MAX_REPORTED_OTHERS}",
        op.deviations, op.quirked
    );
    for &(id, count) in requesters.iter().filter(|(_, n)| *n != 0) {
        let _ = writeln!(
            Serial,
            "DMA CENSUS events requester={} count={count}",
            Id(id)
        );
    }
    let _ = writeln!(Serial, "DMA CENSUS events other-requesters={other}");
    crate::serial::finish_output();
    let (bytes, digest) = crate::serial::evidence();
    let _ = writeln!(
        Serial,
        "DMA CONTAIN EVIDENCE digest={digest:016x} bytes={bytes}"
    );
    crate::exit_qemu(0)
}
