//! Operator-mode containment on a VT-d machine (#117; docs/VTD.md). The
//! `dma-contain=` meaning of src/amdvi_hw/contain.rs, applied through
//! `absd_kernel::vtd`: this file supplies the register and table seams over
//! MMIO and frames, the PCI facts, the console lines and the driver-facing
//! steps; every decision and the register sequence are in the library
//! (`vtd::select`, `vtd::operator`, `vtd::unit`, `vtd::scope`).
//!
//! Bring-up has been exercised under emulation. Interrupt remapping is not used:
//! with translation on and remapping off a contained device's MSI still
//! reaches the interrupt controller and can raise any vector. The operator
//! uses polled devices on the BSP. DMA isolation does not isolate interrupts.
//!
//! As on AMD-Vi the kernel reports what it observed and concludes nothing:
//! `qualification=none` is a constant.

use crate::amdvi_hw::contain as amd;
use crate::pci::{self, Function};
use crate::serial::Serial;
use absd_kernel::ahci_command::Completion;
use absd_kernel::amdvi::lifecycle::{self, Attribution, CheckFacts, CheckOutcome};
use absd_kernel::amdvi::scope::{CustodySequence, CustodyStep};
use absd_kernel::amdvi::{self, Perm};
use absd_kernel::dma_contain::{Name, Named};
use absd_kernel::dmar;
use absd_kernel::memory::FrameOwner;
use absd_kernel::vtd::operator::{Failure, Session};
use absd_kernel::vtd::unit::{Registers, TableMemory};
use absd_kernel::vtd::{self, Fault, scope, select, service};
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

/// Status reads per wait. Each is a register access, so the bound is time
/// on the unit's side of the bus, not a loop count the compiler can shorten.
const POLLS: u32 = 10_000_000;
const MAX_REPORTED_OTHERS: u64 = 16;
const MAX_REPORTED_OVERFLOWS: u32 = 4;
/// Frames the units' tables and queues may take in one boot.
// One root and two queue pages per unit. Per domain allow a context
// table, a second-level root and three subordinate levels per grant page.
// An unaligned contiguous RMRR can straddle one additional table at each level.
const fn region_tables(mut pages: usize) -> usize {
    let mut tables = 0;
    let mut level = 0;
    while level < 3 {
        pages = (pages + PAGE / size_of::<u64>() - 1).div_ceil(PAGE / size_of::<u64>());
        tables += pages;
        level += 1;
    }
    tables
}
const HELD_FRAMES: usize = dmar::MAX_UNITS * 3
    + select::MAX_TARGETS * (2 + 3 * amdvi::MAX_TARGET_GRANT)
    + select::MAX_REGION_SCOPES
        * (2 + region_tables(absd_kernel::vtd::operator::REGION_PAGES as usize));
const CENSUS_SECONDS: u64 = 60;
const PAGE: usize = 4096;

#[derive(Clone, Copy)]
struct Mmio(u64);

impl Registers for Mmio {
    fn read32(&mut self, offset: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u32) }
    }
    fn read64(&mut self, offset: u64) -> u64 {
        unsafe { core::ptr::read_volatile((self.0 + offset) as *const u64) }
    }
    fn write32(&mut self, offset: u64, value: u32) {
        fence();
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u32, value) }
    }
    fn write64(&mut self, offset: u64, value: u64) {
        fence();
        unsafe { core::ptr::write_volatile((self.0 + offset) as *mut u64, value) }
    }
}

/// Table writes reach memory before the register write that publishes them.
fn fence() {
    core::sync::atomic::fence(Ordering::SeqCst);
    unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)) };
}

/// Zeroed frames from the frame allocator (physical == virtual, as the
/// AMD-Vi tables assume), never freed, each recorded so that no grant can
/// name a page the units themselves use.
struct Frames;

static mut HELD: [u64; HELD_FRAMES] = [0; HELD_FRAMES];
static mut HELD_LEN: usize = 0;

fn held() -> &'static [u64] {
    unsafe { &(&(*core::ptr::addr_of!(HELD)))[..*core::ptr::addr_of!(HELD_LEN)] }
}

impl TableMemory for Frames {
    fn allocate(&mut self) -> Option<u64> {
        let length = unsafe { *core::ptr::addr_of!(HELD_LEN) };
        if length == HELD_FRAMES {
            return None;
        }
        let frames = unsafe { crate::vm::frames() };
        let address = frames.allocate(FrameOwner::Kernel)?.start_address();
        unsafe {
            core::ptr::write_bytes(address as *mut u8, 0, PAGE);
            // The zeroes reach RAM before any unit may walk the frame, for
            // units that do not snoop (`unit::Visible`); whatever the unit,
            // where the processor can. Where it cannot, such units are
            // refused before any frame is taken.
            if let Some(line) = clflush_line() {
                for offset in (0..PAGE as u64).step_by(line as usize) {
                    clflush(address + offset);
                }
            }
            (*core::ptr::addr_of_mut!(HELD))[length] = address;
            *core::ptr::addr_of_mut!(HELD_LEN) = length + 1;
        }
        Some(address)
    }
    fn read(&self, table: u64, index: usize) -> u64 {
        unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
    }
    fn write(&mut self, table: u64, index: usize, value: u64) {
        unsafe { core::ptr::write_volatile((table as *mut u64).add(index), value) }
    }
    fn write_back(&mut self, table: u64, index: usize) {
        if clflush_line().is_some() {
            unsafe { clflush(table + 8 * index as u64) };
        }
    }
    fn can_write_back(&self) -> bool {
        clflush_line().is_some()
    }
}

/// CLFLUSH's line size in bytes, from CPUID.01H: `None` unless EDX bit 19
/// (CLFSH) is set and EBX[15:8] (the size in 8-byte units) is nonzero. The
/// stride over a frame is that size, not an assumed 64.
fn clflush_line() -> Option<u64> {
    let leaf = core::arch::x86_64::__cpuid(1);
    let line = u64::from((leaf.ebx >> 8) & 0xff) * 8;
    (leaf.edx & (1 << 19) != 0 && line != 0).then_some(line)
}

/// Writes the cache line holding `address` back to RAM and invalidates it
/// (CLFLUSH, as FreeBSD's pmap_force_invalidate_cache_range falls back to).
/// The MFENCE in every register write orders it before the unit is told.
///
/// # Safety
/// `address` is mapped.
unsafe fn clflush(address: u64) {
    unsafe { core::arch::asm!("clflush [{}]", in(reg) address, options(nostack, preserves_flags)) };
}

struct Target {
    name: Name,
    function: Function,
    custody: CustodySequence,
    scope: scope::Scope,
    ecam: Option<u64>,
    grant: [(u64, Perm); amdvi::MAX_TARGET_GRANT],
    grant_len: usize,
    retired: bool,
    /// R3 for a retired surface, recorded only from the units' answer.
    r3: R3,
}

/// What R3 found for a retired target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum R3 {
    Pending,
    /// The driver grant was withdrawn and invalidation completed, or
    /// there never was one. Validated firmware reservations remain.
    Completed,
    /// The revoke did not complete: a unit is lost.
    Failed,
}

struct Operator {
    session: Session<Mmio>,
    terminal: bool,
    /// Faults from requesters that are not live targets: blocked, as designed.
    other_faults: u64,
    /// A unit dropped fault records at least once: the record of this boot's
    /// faults is incomplete from then on.
    overflows: u32,
}

static mut NAMED: Option<Named> = None;
static mut AUTOMATIC: bool = false;
static mut OPERATOR: Option<Operator> = None;
static mut TARGETS: [Option<Target>; select::MAX_TARGETS] = [const { None }; select::MAX_TARGETS];
static mut FRAME_BASELINE: usize = 0;
static FATAL: AtomicBool = AtomicBool::new(false);
static SEALED: AtomicBool = AtomicBool::new(false);

#[repr(C, align(4096))]
struct Page([u8; PAGE]);
/// Never granted to anything: the forbidden transfer's target.
static mut CANARY: Page = Page([0; PAGE]);

fn operator() -> Option<&'static mut Operator> {
    unsafe { (*core::ptr::addr_of_mut!(OPERATOR)).as_mut() }
}

fn targets() -> &'static mut [Option<Target>; select::MAX_TARGETS] {
    unsafe { &mut *core::ptr::addr_of_mut!(TARGETS) }
}

fn word() -> Option<Named> {
    unsafe { *core::ptr::addr_of!(NAMED) }
}

// Set once by the BSP during planning, before any target is taken.
static mut EXTRA_FLASH: [Option<Function>; amdvi::STORAGE_BANKS - 1] =
    [None; amdvi::STORAGE_BANKS - 1];
static mut EXTRA_USB: [Option<Function>; amdvi::USB_BANKS - 1] = [None; amdvi::USB_BANKS - 1];

pub fn functions(name: Name) -> [Option<Function>; amdvi::FAMILY_BANKS] {
    if name == Name::Ahci {
        return amd::functions(amdvi::scope::Driver::Ahci);
    }
    let mut result = [None; amdvi::FAMILY_BANKS];
    result[0] = named(name);
    if name == Name::Nvme && result[0].is_some() {
        let extra = unsafe { *core::ptr::addr_of!(EXTRA_FLASH) };
        result[1..amdvi::STORAGE_BANKS].copy_from_slice(&extra);
    }
    if name == Name::Xhci {
        let extra = unsafe { *core::ptr::addr_of!(EXTRA_USB) };
        result[1..amdvi::USB_BANKS].copy_from_slice(&extra);
    }
    result
}

pub fn target_slot(name: Name, function: Function) -> Option<usize> {
    select::target_slot(name, function, &functions(name))
}

pub fn active() -> bool {
    word().is_some()
}

pub fn automatic() -> bool {
    unsafe { *core::ptr::addr_of!(AUTOMATIC) }
}

/// Whether the operator came up over every unit in this contain boot.
pub fn unit_up() -> bool {
    unsafe { (*core::ptr::addr_of!(OPERATOR)).is_some() }
}

pub fn census() -> bool {
    word().is_some_and(|named| named.is_census())
}

fn function_of(bdf: dmar::Bdf) -> Function {
    Function {
        bus: bdf.bus,
        device: bdf.device,
        function: bdf.function,
    }
}

fn bdf_of(function: Function) -> dmar::Bdf {
    dmar::Bdf {
        bus: function.bus,
        device: function.device,
        function: function.function,
    }
}

fn requester(function: Function) -> u16 {
    (u16::from(function.bus) << 8)
        | (u16::from(function.device) << 3)
        | u16::from(function.function)
}

struct Pci(Function);

impl core::fmt::Display for Pci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}.{}",
            self.0.bus, self.0.device, self.0.function
        )
    }
}

fn function_of_requester(id: u16) -> Function {
    Function {
        bus: (id >> 8) as u8,
        device: ((id >> 3) & 0x1f) as u8,
        function: (id & 7) as u8,
    }
}

/// The function the boot word names for `name`.
pub fn named(name: Name) -> Option<Function> {
    word()?.get(name).map(|bdf| Function {
        bus: bdf.bus,
        device: bdf.device,
        function: bdf.function,
    })
}

pub fn frame_baseline() -> usize {
    unsafe { *core::ptr::addr_of!(FRAME_BASELINE) }
}

fn refuse_target(name: Name, function: Function, reason: &str) {
    let _ = writeln!(
        Serial,
        "DMA CONTAIN REFUSED pci={} driver={} reason={reason}",
        Pci(function),
        name.owner()
    );
    crate::contain::note_disk_refusal(function, Some(name.owner()), format_args!("{reason}"));
}

fn environment() -> &'static str {
    if core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0 {
        "hypervisor"
    } else {
        "bare-metal"
    }
}

/// The plan, admission of every unit, tables, then the registers
/// (`Session::bring_up`). Prints its own refusal.
/// Judge each live master against the actual grants. PCI Code and ID
/// Assignment rev 1.12 §1 (base 06h, subclass 00h) identifies host
/// bridges. Their BME alone is not evidence of an initiating engine in
/// this model. Still check requester conflicts and never clear forwarding.
fn settle_inherited(plan: &select::Plan) -> bool {
    let bdf = |function: Function| dmar::Bdf {
        bus: function.bus,
        device: function.device,
        function: function.function,
    };
    let still = || crate::dma::inherited().filter(|master| pci::bus_master(master.function));
    for master in still() {
        let disposition = match crate::acpi_boot::dmar_inherited(plan, bdf(master.function)) {
            Ok(select::Inherited::Blocked) if master.class >> 8 == 0x0600 => "host-bridge-no-grant",
            Ok(select::Inherited::Blocked) => "no-grant-blocked-on-enable",
            Ok(select::Inherited::Untouched) => "untouched-unit",
            Ok(select::Inherited::DisplayBlocked) => {
                crate::contain::notice_display_blocked(master.function);
                "display-blocked"
            }
            Err(refusal) => {
                let _ = writeln!(
                    Serial,
                    "DMAR CONTAIN REFUSED stage=inherited reason={} pci={} bme=on-left-as-found registers=unwritten",
                    refusal.word(),
                    Pci(master.function)
                );
                return false;
            }
        };
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN INHERITED pci={} disposition={disposition}",
            Pci(master.function)
        );
    }
    true
}

/// On a refused VT-d boot nothing is cleared: bus mastering is left as
/// found on every function (no ownership is established), and enforced
/// mode keeps every later arm refused. Only the count is printed.
fn leave_masters_on_refusal() {
    let mut left = 0u32;
    pci::each(|function| left += u32::from(pci::bus_master(function)));
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INHERITED-BME closed=0 left={left} path=refusal custody=none claims=none"
    );
}

// Optional roles must fit beside all retained firmware requesters.
// Planning alone has not read the units. Read only the capability
// register of a validated enabled unit when the minimum cannot suffice.
fn optional_fits(targets: &[dmar::Bdf], keyboard: Option<dmar::Bdf>) -> bool {
    let Ok((table, plan)) = crate::acpi_boot::dmar_plan(targets, keyboard) else {
        return false;
    };
    fits_domains(table, &plan)
}

fn fits_domains(table: &dmar::Table, plan: &select::Plan) -> bool {
    plan.fits_domains(|index| {
        let unit = table.units().get(index)?;
        let address =
            crate::mmio::map(unit.base, unit.window, crate::mmio::Cache::Uncached).ok()?;
        Some(Mmio(address).read64(vtd::unit::CAPABILITY))
    })
}

fn named_targets(named: &Named) -> ([dmar::Bdf; select::MAX_TARGETS], usize) {
    let mut wanted = [dmar::Bdf {
        bus: 0,
        device: 0,
        function: 0,
    }; select::MAX_TARGETS];
    let mut count = 0;
    for (_, bdf) in named.targets() {
        wanted[count] = dmar::Bdf {
            bus: bdf.bus,
            device: bdf.device,
            function: bdf.function,
        };
        count += 1;
    }
    if named.word.ahci.is_some() {
        for function in functions(Name::Ahci).into_iter().skip(1).flatten() {
            wanted[count] = bdf_of(function);
            count += 1;
        }
    }
    if named.word.nvme.is_some() {
        for function in unsafe { *core::ptr::addr_of!(EXTRA_FLASH) }
            .into_iter()
            .flatten()
        {
            wanted[count] = bdf_of(function);
            count += 1;
        }
    }
    (wanted, count)
}

// Only the portable class request expands. An explicit controller word
// remains exact. The first address in the word is a planner anchor, never
// the disk selection. All admitted functions share the driver's bank map.
fn plan_storage(named: &mut Named, hint: Option<Function>) {
    if !crate::storage_scan::requested() {
        return;
    }
    let flash = named.word.nvme.take();
    let sata = named.word.ahci.take();
    if flash.is_some() {
        plan_family(named, Name::Nvme, "nvme", hint);
    }
    if sata.is_some() {
        plan_family(named, Name::Ahci, "ahci", hint);
    }
}

fn plan_family(named: &mut Named, name: Name, driver: &'static str, hint: Option<Function>) {
    let Some(facts) = crate::bind::facts() else {
        return;
    };
    // Check storage jointly before optional NIC/audio admission. Never
    // sacrifice an already feasible subset for another controller.
    let mut storage = *named;
    storage.word.hda = None;
    storage.word.rtl8125 = None;
    storage.intel_eth = None;
    let (mut wanted, base) = named_targets(&storage);
    let mut banks = [absd_kernel::dma_contain::Bdf::default(); amdvi::STORAGE_BANKS];
    let mut count = 0;
    for f in absd_kernel::bind_admit::storage_order(facts.functions, hint) {
        if !absd_kernel::bind_admit::storage_endpoint(f, driver) {
            continue;
        }
        let reason = if !crate::storage_scan::still_present(f) {
            "changed-before-admission"
        } else if pci::bus_master(f.at) {
            "bus-master-active"
        } else if let Err(reason) = containable(name, f.at) {
            reason
        } else if count == banks.len() {
            "controller-limit"
        } else {
            wanted[base + count] = bdf_of(f.at);
            if !optional_fits(&wanted[..=base + count], None) {
                "incompatible-dmar-plan"
            } else {
                banks[count] = absd_kernel::dma_contain::Bdf {
                    bus: f.at.bus,
                    device: f.at.device,
                    function: f.at.function,
                };
                count += 1;
                continue;
            }
        };
        crate::contain::note_disk_refusal(f.at, Some(driver), format_args!("{reason}"));
    }
    let first = banks[..count].first().copied();
    if name == Name::Ahci {
        named.word.ahci = first;
        amd::register_storage(&banks[..count]);
    } else {
        named.word.nvme = first;
        let mut extra = [None; amdvi::STORAGE_BANKS - 1];
        for (slot, b) in extra.iter_mut().zip(banks[..count].iter().skip(1)) {
            *slot = Some(Function {
                bus: b.bus,
                device: b.device,
                function: b.function,
            });
        }
        unsafe {
            *core::ptr::addr_of_mut!(EXTRA_FLASH) = extra;
        }
    }
}

// Keep the DMAR plan and session construction out of the boot frame
// that reports and publishes the completed operator.
#[inline(never)]
fn bring_up(named: &mut Named, console: bool, hint: Option<Function>) -> Option<Operator> {
    let refused = |stage: &str, reason: &dyn core::fmt::Display| {
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN REFUSED stage={stage} reason={reason} registers=unwritten"
        );
    };
    plan_storage(named, hint);
    let (mut wanted, mut count) = loop {
        let (targets, n) = named_targets(named);
        let network = crate::storage_scan::requested()
            && (named.intel_eth.is_some() || named.word.rtl8125.is_some());
        if (!network && named.word.hda.is_none()) || optional_fits(&targets[..n], None) {
            break (targets, n);
        }
        // Keep the existing storage policy when either subset fits.
        // Only prefer removing audio when removing networking alone
        // cannot resolve the conflict.
        let mut local = *named;
        local.intel_eth = None;
        local.word.rtl8125 = None;
        let local_fits = || {
            let (subset, len) = named_targets(&local);
            optional_fits(&subset[..len], None)
        };
        if let Some(at) = named.word.hda
            && n > 1
            && (!network || !local_fits())
        {
            let mut reduced = *named;
            reduced.word.hda = None;
            let (subset, len) = named_targets(&reduced);
            if optional_fits(&subset[..len], None) {
                let _ = writeln!(
                    Serial,
                    "HDA TARGET UNBOUND reason=dmar-plan pci={}",
                    Pci(Function {
                        bus: at.bus,
                        device: at.device,
                        function: at.function
                    }),
                );
                *named = reduced;
                break (subset, len);
            }
        }
        if !network {
            break (targets, n);
        }
        *named = local;
        crate::serial::write(
            "Network unavailable. Reserving isolated devices for storage and console.\n",
        );
    };
    // Still on the BSP before opening a unit or registering any target.
    unsafe { *core::ptr::addr_of_mut!(NAMED) = Some(*named) };
    // Add only individually eligible functions that keep the complete
    // plan feasible. One trusted console may retain a USB RMRR. Additional
    // controllers must fit without another reservation exception.
    let mut reserved_console = None;
    let mut extra = [None; amdvi::USB_BANKS - 1];
    let mut added = 0;
    if console && named.word.xhci.is_none() {
        pci::each(|function| {
            if pci::read32(function, 8) >> 8 != 0x0c0330 {
                return;
            }
            let skipped = |reason: &str| {
                crate::serial::record_only(|| {
                    let _ = writeln!(
                        Serial,
                        "DMAR XHCI SKIP pci={} reason={reason}",
                        Pci(function)
                    );
                });
            };
            if pci::bus_master(function) {
                return skipped("bus-master-active");
            }
            if count == wanted.len() || (named.word.xhci.is_some() && added == extra.len()) {
                return skipped("controller-limit");
            }
            if let Err(reason) = containable(Name::Xhci, function) {
                return skipped(reason);
            }
            wanted[count] = bdf_of(function);
            if !optional_fits(&wanted[..=count], reserved_console) {
                if reserved_console.is_some()
                    || !optional_fits(&wanted[..=count], Some(bdf_of(function)))
                {
                    return skipped("incompatible-dmar-plan");
                }
                reserved_console = Some(bdf_of(function));
            }
            if named.word.xhci.is_none() {
                named.word.xhci = Some(absd_kernel::dma_contain::Bdf {
                    bus: function.bus,
                    device: function.device,
                    function: function.function,
                });
            } else {
                extra[added] = Some(function);
                added += 1;
            }
            count += 1;
        });
        unsafe {
            *core::ptr::addr_of_mut!(NAMED) = Some(*named);
            *core::ptr::addr_of_mut!(EXTRA_USB) = extra;
        }
    }
    let plan = crate::acpi_boot::dmar_plan(&wanted[..count], reserved_console);
    let (table, plan) = match plan {
        Ok(found) => found,
        Err(reason) => {
            refused("plan", &reason);
            return None;
        }
    };
    if !fits_domains(table, &plan) {
        refused("plan", &"insufficient-or-unknown-domain-capacity");
        return None;
    }
    // Once more just before the units come up: a function seen bus-mastering
    // by either snapshot stays recorded.
    crate::dma::snapshot_inherited();
    if crate::dma::inherited_overflow() {
        refused("inherited", &"inherited-masters-overflow");
        return None;
    }
    if !settle_inherited(&plan) {
        return None;
    }
    let opened = Session::bring_up(
        table,
        &plan,
        |_, unit| {
            crate::mmio::map(unit.base, unit.window, crate::mmio::Cache::Uncached)
                .ok()
                .map(Mmio)
        },
        &mut Frames,
        POLLS,
    );
    match opened {
        Ok(session) => Some(Operator {
            session,
            terminal: false,
            other_faults: 0,
            overflows: 0,
        }),
        Err(Failure { refusal, rollback }) => {
            let _ = write!(
                Serial,
                "DMAR CONTAIN REFUSED stage=bring-up reason={} detail={refusal:?} ",
                refusal.word()
            );
            let _ = writeln!(
                Serial,
                "units-written={} units-stuck-on={} translation={} left-changed={}",
                rollback.written,
                rollback.stuck,
                rollback.translation(),
                rollback.left()
            );
            None
        }
    }
}

/// The containment report: what each unit is doing and what is not
/// contained. The second and third lines state the two unanswered owner
/// policies as they were applied.
fn report(op: &Operator) {
    let (mut enabled, mut untouched) = (0u32, 0u32);
    for unit in op.session.units() {
        match unit.enabled {
            Some((caps, invalidation)) => {
                enabled += 1;
                let _ = writeln!(
                    Serial,
                    "DMAR CONTAIN UNIT index={} state=enabled levels={} invalidation={invalidation} domain-bits={} caching-mode={} fault-records={} requesters=blocked",
                    unit.index,
                    caps.levels,
                    caps.domain_bits,
                    u8::from(caps.cm),
                    caps.fault_records
                );
            }
            None => {
                untouched += 1;
                let _ = writeln!(
                    Serial,
                    "DMAR CONTAIN UNIT index={} state=untouched-graphics display=uncontained-bus-master isolation=degraded policy=owner-20261204",
                    unit.index
                );
            }
        }
    }
    // The degraded isolation's exceptions, each by address.
    for &(unit, function) in op.session.plan().untouched() {
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN EXCEPTION pci={} unit={unit} state=untouched-graphics containment=uncontained isolation=degraded",
            Pci(function_of(function))
        );
    }
    let mut kept = 0u32;
    for region in op.session.kept() {
        kept += 1;
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN KEPT pci={} unit={} domain={} access=reserved-region-identity-only policy=owner-20261204",
            Pci(function_of(region.function)),
            region.unit,
            region.domain
        );
    }
    let _ = writeln!(
        Serial,
        "DMAR CONTAIN OPERATOR units-enabled={enabled} untouched-graphics={untouched} isolation={} kept-regions={kept} interrupts=not-remapped env={} qualification=none",
        if untouched == 0 {
            "all-units-enabled"
        } else {
            "degraded"
        },
        environment()
    );
}

/// The boot word was accepted and the backend is VT-d (or `both`: the root
/// lists an IVRS and a DMAR, which selects nothing). Selects `Enforced`
/// before anything else. A failure leaves every later arm refused, bus
/// mastering cleared as on AMD-Vi, and the boot continues.
pub fn enter(
    mut named: Named,
    both: bool,
    smp: crate::acpi_boot::SmpView,
    info: *const u8,
    total: usize,
    options: amd::Options,
) {
    unsafe {
        *core::ptr::addr_of_mut!(NAMED) = Some(named);
        *core::ptr::addr_of_mut!(AUTOMATIC) = options.automatic;
    }
    crate::dma::enter_contain_mode();
    crate::serial::write("DMA CONTAIN START\n");
    crate::acpi_boot::report(info, total, smp, options.poweroff, options.reset);
    let opened = if both {
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN REFUSED stage=backend reason=ivrs-and-dmar registers=unwritten"
        );
        None
    } else {
        let profile =
            absd_kernel::native_installer::keyboard_profile(crate::boot_words(info, total));
        bring_up(
            &mut named,
            profile.is_some_and(|p| p.trusts("xhci-vtd-trust-required")),
            absd_kernel::native_installer::root_probe(crate::boot_words(info, total)),
        )
    };
    unsafe { *core::ptr::addr_of_mut!(NAMED) = Some(named) };
    crate::serial::flush_screen();
    crate::dma::report_inherited();
    match opened {
        Some(ref op) => {
            report(op);
            unsafe { *core::ptr::addr_of_mut!(OPERATOR) = opened };
            poll();
        }
        None => {
            // No blanket clear (owner: "Conditional, not blanket"), as on
            // AMD-Vi since bind-migrate: the named drivers stay unbound
            // (every arm is refused in contain mode) and the ordinary
            // conditional quiesce decides the firmware masters (src/main.rs,
            // `bind_admit::contain_holds` with `contain::unit_up`).
            leave_masters_on_refusal();
            let _ = writeln!(
                Serial,
                "DMAR CONTAIN OPERATOR unit=refused env={} qualification=none",
                environment()
            );
        }
    }
    unsafe {
        *core::ptr::addr_of_mut!(FRAME_BASELINE) = crate::vm::frames().allocated_frames();
    }
}

/// Read-only planner precheck. The operator repeats the plan at entry and
/// checks the full endpoint scope at take and admit.
pub fn containable(name: Name, function: Function) -> Result<(), &'static str> {
    scope::precheck(name, &amd::gather(function, None)).map_err(|refusal| refusal.word())?;
    crate::acpi_boot::dmar_plan(
        &[bdf_of(function)],
        (name == Name::Xhci).then(|| bdf_of(function)),
    )
    .map(|_| ())
    .map_err(|refusal| refusal.word())
}

fn observe_scope(
    name: Name,
    function: Function,
    ecam: Option<u64>,
) -> Result<scope::Scope, &'static str> {
    scope::admit(name, &amd::gather(function, ecam)).map_err(|refusal| refusal.word())
}

/// Scope, Bus Master Enable clear and read back while the function still has
/// no context entry, ordering corrected. Refuses and prints on any failure.
pub fn take(name: Name, function: Function) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    let result = (|| -> Result<(), &'static str> {
        let slot = target_slot(name, function).ok_or("not-named")?;
        let op = operator().ok_or("unit-unavailable")?;
        if op.terminal {
            return Err("unit-failed");
        }
        if targets()[slot].is_some() {
            return Err("already-taken");
        }
        let express = amd::express_type(function).is_some();
        let ecam = if express {
            amd::map_ecam(function)
        } else {
            None
        };
        let observed = observe_scope(name, function, ecam)?;
        // Below bus 0 the scope required the root port's ACS; the same ECAM
        // write as AMD-Vi turns it on and reads it back before anything
        // more (lane generic-contain-consolidate-20261204).
        if function.bus != 0 {
            amd::enable_peer_redirect(function.bus)?;
        }
        let mut custody = CustodySequence::NEW;
        let inherited = pci::bus_master(function);
        custody.advance(CustodyStep::Eligible);
        pci::disable_dma(function);
        if pci::bus_master(function) {
            return Err("bus-master-stuck");
        }
        custody.advance(CustodyStep::BusMasterClear);
        if express {
            absd_kernel::rtl8125_pci::disable_ordering(
                |at| pci::read32(function, at),
                |at, value| pci::write32(function, at, value),
            )
            .map_err(|_| "ordering")?;
        }
        amd::check_ordering(function)?;
        custody.advance(CustodyStep::OrderingChecked);
        let _ = writeln!(
            Serial,
            "DMA CONTAIN TAKEN pci={} driver={} inherited={} scope=ok backend=vtd siblings={}{}",
            Pci(function),
            name.owner(),
            if inherited { "yes" } else { "no" },
            observed.siblings(),
            if observed.siblings() != 0 {
                " sibling-routing=unverified"
            } else {
                ""
            }
        );
        targets()[slot] = Some(Target {
            name,
            function,
            custody,
            scope: observed,
            ecam,
            grant: [(0, Perm::READ); amdvi::MAX_TARGET_GRANT],
            grant_len: 0,
            retired: false,
            r3: R3::Pending,
        });
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(name, function, reason);
    }
    result
}

fn translated(perm: Perm) -> vtd::Perm {
    match (perm.read, perm.write) {
        (true, false) => vtd::Perm::Read,
        (false, true) => vtd::Perm::Write,
        _ => vtd::Perm::ReadWrite,
    }
}

/// The driver has initialised its surface. Add exactly `pages` to any
/// validated console reservations. The surface is device-exposed for
/// the rest of the boot.
pub fn expose(name: Name, function: Function, pages: &[(u64, Perm)]) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    poll();
    let result = (|| -> Result<(), &'static str> {
        let op = operator().ok_or("unit-unavailable")?;
        if op.terminal {
            return Err("unit-failed");
        }
        {
            let target = target(name, function).ok_or("not-taken")?;
            if target.function != function || !target.custody.advance(CustodyStep::SurfaceReady) {
                return Err("custody-order");
            }
        }
        // No page of a table, a queue or the canary, none twice, none in the
        // interrupt address range, and none another target was granted.
        service::check_grant_within(
            pages,
            if name == Name::Xhci {
                amdvi::MAX_TARGET_GRANT
            } else {
                amdvi::MAX_GRANT
            },
            held(),
            core::ptr::addr_of!(CANARY) as u64,
            targets()
                .iter()
                .flatten()
                .filter(|t| t.function != function)
                .map(|t| &t.grant[..t.grant_len]),
        )?;
        let mut mapped = [(0u64, vtd::Perm::Read); amdvi::MAX_TARGET_GRANT];
        for (to, &(page, perm)) in mapped.iter_mut().zip(pages) {
            *to = (page, translated(perm));
        }
        let target = target(name, function).ok_or("not-taken")?;
        if !target.custody.advance(CustodyStep::Exposed) {
            return Err("custody-order");
        }
        target.grant[..pages.len()].copy_from_slice(pages);
        target.grant_len = pages.len();
        let (unit, domain) = op
            .session
            .grant(&mut Frames, bdf_of(function), &mapped[..pages.len()])
            .map_err(|refusal| refusal.word())?;
        if !crate::dma::register_contain_target(function, name.owner(), domain) {
            return Err("registration");
        }
        let _ = writeln!(
            Serial,
            "DMA CONTAIN pci={} driver={} domain={domain} unit={unit} scope=ok pages={} interrupts=not-remapped",
            Pci(function),
            name.owner(),
            pages.len()
        );
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(name, function, reason);
        poll();
    }
    result
}

/// The immutable scope compared with the first observation, ordering again.
/// The driver then arms through the dma seam.
pub fn admit(name: Name, function: Function) -> Result<(), &'static str> {
    crate::kernel_lock::assert_bsp_device_access();
    let result = (|| -> Result<(), &'static str> {
        operator().ok_or("unit-unavailable")?;
        let target = target(name, function).ok_or("not-taken")?;
        if observe_scope(name, function, target.ecam)? != target.scope {
            return Err("scope-changed");
        }
        amd::check_ordering(function)?;
        if !target.custody.advance(CustodyStep::Admitted) {
            return Err("custody-order");
        }
        Ok(())
    })();
    if let Err(reason) = result {
        refuse_target(name, function, reason);
    }
    result
}

fn target(name: Name, function: Function) -> Option<&'static mut Target> {
    let slot = target_slot(name, function)?;
    targets()[slot].as_mut()
}

pub fn taken(name: Name, function: Function) -> bool {
    target(name, function).is_some()
}

pub fn abandon(name: Name, function: Function) {
    if let Some(slot) = target_slot(name, function)
        && !exposed_function(name, function)
    {
        targets()[slot] = None;
    }
}

pub fn exposed_function(name: Name, function: Function) -> bool {
    target(name, function).is_some_and(|t| t.custody.exposed())
}

pub fn exposed(name: Name) -> bool {
    functions(name)
        .into_iter()
        .flatten()
        .any(|f| exposed_function(name, f))
}

/// The terminal transition, once: the latch, every live grant's context
/// withdrawn and the units invalidated (Codex vtd-contain round 2, item 6;
/// a mechanism of the units, not of the devices), then every target ended
/// through the one stop authority (`contain::end`), as on AMD-Vi: its
/// driver's service closed, its registration gone, and R4 only with a
/// token, which a terminal unit never gives. No Bus Master Enable is
/// cleared (Codex vtd-contain r4 item 3: never before quiescence).
/// Translation stays on; pages stay retained.
fn terminal(reason: &str) {
    if operator().is_some_and(|op| op.terminal) {
        return;
    }
    crate::dma::latch_contain_failed();
    if let Some(op) = operator() {
        op.terminal = true;
    }
    let withdrawal = operator()
        .map(|op| op.session.withdraw_all(&mut Frames))
        .unwrap_or_default();
    for name in Name::ALL {
        for function in functions(name).into_iter().flatten() {
            if taken(name, function) {
                crate::contain::end_function(name, function, crate::contain::End::Terminal);
            }
        }
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN TERMINAL reason={reason} contexts-withdrawn={} contexts-unconfirmed={} contexts={} other-events={} record=incomplete isolation=not-restored qualification=none",
        withdrawal.withdrawn,
        withdrawal.unconfirmed,
        // Codex review r1 #1: a context gone from memory whose invalidation
        // the unit did not complete is not withdrawn; the unit may still use
        // its cached translation.
        if withdrawal.unconfirmed == 0 {
            "withdrawn"
        } else {
            "withdrawn-in-memory-cache-unconfirmed"
        },
        operator().map_or(0, |op| op.other_faults)
    );
}

/// R2: a failure after exposure ends that surface for the boot. Safe from
/// inside a driver operation: it drops the registration and writes no
/// register; withdrawing the context entry (R3) is the next [`poll`]'s or
/// [`settle`]'s, and Bus Master Enable is R4's under the stop authority's
/// token.
pub fn retire(name: Name) {
    if let Some(function) = named(name) {
        retire_function(name, function);
    }
}

pub fn retire_function(name: Name, function: Function) {
    let Some(target) = target(name, function) else {
        return;
    };
    if !target.custody.exposed() || target.retired {
        return;
    }
    crate::dma::release_contain_target(target.function);
    target.retired = true;
}

/// Whether every unit still takes commands: no fatal path, no terminal
/// transition, no lost unit.
pub fn usable() -> bool {
    !FATAL.load(Ordering::Acquire)
        && operator().is_some_and(|op| !op.terminal && op.session.lost().is_none())
}

pub fn translation_enabled() -> bool {
    operator().is_some_and(|op| op.session.translation_enabled())
}

/// What R4 for `name` may rely on now (`stop_authority::Settled`), as
/// amdvi_hw::contain::settled reports it for AMD-Vi: whether its grant was
/// exposed, whether the units still take commands, and whether its context
/// entry was withdrawn again, recorded from the units' answer ([`R3`]).
pub fn settled(name: Name, function: Function) -> absd_kernel::stop_authority::Settled {
    let unit_usable = usable();
    let target = target(name, function).map(|t| &*t);
    absd_kernel::stop_authority::Settled {
        exposed: target.is_some_and(|t| t.custody.exposed()),
        unit_usable,
        dte_blocked: target.is_some_and(|t| t.retired && t.r3 == R3::Completed),
    }
}

/// What R3 left for `name`'s target, as its record says it (Codex review
/// r1 #1): withdrawn only once the unit confirmed the invalidation. A
/// target exposed by custody but refused its domain never had a context
/// entry, so nothing of it is translated.
pub fn translation(name: Name, function: Function) -> absd_kernel::stop_authority::Translation {
    use absd_kernel::stop_authority::Translation;
    let Some(target) = target(name, function) else {
        return Translation::NotHeld;
    };
    if !target.custody.exposed() {
        return Translation::NeverExposed;
    }
    match operator().and_then(|op| op.session.withdrawal(bdf_of(target.function))) {
        None => Translation::NeverExposed,
        Some((withdrawn, confirmed)) => Translation::of(true, withdrawn, confirmed),
    }
}

/// R3 for a retired `name`, completed synchronously: its context entry
/// withdrawn and the invalidation waited for (or the unit lost and the
/// operator terminal). What [`poll`] does on its way into service, without
/// its early returns, which would leave R3 undone.
pub fn settle(name: Name, function: Function) -> absd_kernel::stop_authority::Settled {
    if !FATAL.load(Ordering::Acquire) {
        block_and_settle();
    }
    settled(name, function)
}

/// Withdraws every retired driver grant and invalidates.
fn block_retired() {
    let Some(op) = operator() else {
        return;
    };
    for target in targets().iter_mut().flatten() {
        if op.terminal || op.session.lost().is_some() {
            return;
        }
        if !target.retired || target.r3 != R3::Pending {
            continue;
        }
        let done = op.session.revoke(&mut Frames, bdf_of(target.function));
        target.r3 = match done {
            Ok(()) | Err(absd_kernel::vtd::operator::Refusal::NotGranted)
                if op.session.lost().is_none() =>
            {
                R3::Completed
            }
            _ => R3::Failed,
        };
        let _ = writeln!(
            Serial,
            "DMA CONTAIN RETIRED pci={} driver={} r3={} retained=yes",
            Pci(target.function),
            target.name.owner(),
            match done {
                Ok(()) => "completed",
                // Exposed by custody but refused its domain: there was
                // never a context entry to withdraw.
                Err(absd_kernel::vtd::operator::Refusal::NotGranted) => "never-granted",
                Err(_) => "unit-failed",
            }
        );
    }
}

/// Blocks what is retired, then runs the terminal transition if a unit
/// stopped completing its invalidations. Returns whether the units are
/// still usable.
fn block_and_settle() -> bool {
    block_retired();
    if let Some((unit, refusal)) = operator().and_then(|op| op.session.lost()) {
        let _ = writeln!(
            Serial,
            "DMAR CONTAIN UNIT-LOST index={unit} reason={} cached-entries=not-known-withdrawn",
            refusal.word()
        );
        terminal("unit-failed");
        return false;
    }
    true
}

fn report_fault(unit: u8, fault: &Fault) {
    let _ = writeln!(
        Serial,
        "DMAR CONTAIN FAULT unit={unit} requester={} address={:#x} access={} reason={:#04x}",
        Pci(function_of_requester(fault.requester)),
        fault.address,
        if fault.write { "write" } else { "read" },
        fault.reason
    );
}

/// One target faulted: its end through the one stop authority, the same
/// steps as on AMD-Vi (`contain::end`); the other targets are left running.
fn revoke_target(name: Name, function: Function) {
    let _ = writeln!(
        Serial,
        "DMA CONTAIN REVOKED pci={} driver={} reason=dma-fault",
        Pci(function),
        name.owner()
    );
    crate::contain::end_function(name, function, crate::contain::End::Revoke);
}

/// Reads every unit's fault records. Returns the targets that faulted and
/// whether any unit dropped records; faults of other requesters are counted
/// and reported up to a bound. `seen` gets every fault.
fn read_faults(
    op: &mut Operator,
    mut seen: impl FnMut(u8, &Fault),
) -> ([Option<(Name, Function)>; select::MAX_TARGETS], bool) {
    let mut read = service::ReadOut::new();
    let summary = op.session.drain(|unit, fault| read.push(unit, fault));
    let dropped = read.dropped(summary.overflow);
    let mut faulted = [None; select::MAX_TARGETS];
    for &(unit, fault) in read.records() {
        seen(unit, &fault);
        let live = op.session.fault_target(unit, &fault).and_then(|bdf| {
            targets()
                .iter()
                .flatten()
                .find(|t| t.function == function_of(bdf))
                .map(|t| (t.name, t.function))
        });
        match live {
            Some((name, function)) => {
                if let Some(slot) = target_slot(name, function) {
                    faulted[slot] = Some((name, function));
                }
                report_fault(unit, &fault);
            }
            None => {
                // A noisy blocked master must not turn the console into its
                // log. All are counted.
                if op.other_faults < MAX_REPORTED_OTHERS {
                    report_fault(unit, &fault);
                }
                op.other_faults += 1;
            }
        }
    }
    op.other_faults += read.uncounted();
    if dropped {
        if op.overflows < MAX_REPORTED_OVERFLOWS {
            let _ = writeln!(
                Serial,
                "DMAR CONTAIN FAULT-OVERFLOW records-dropped=yes record=incomplete requesters=still-blocked next=terminal"
            );
        }
        op.overflows = op.overflows.saturating_add(1);
    }
    (faulted, dropped)
}

fn service() {
    if !block_and_settle() || operator().is_none_or(|op| op.terminal) {
        return;
    }
    let Some(op) = operator() else {
        return;
    };
    let (faulted, _) = read_faults(op, |_, _| {});
    if !block_and_settle() {
        return;
    }
    // Sticky: a read-out any path made incomplete (the check reads the
    // records itself) ends the targets at the next service boundary.
    if let service::Next::Terminal(reason) = service::after_read_out(op.overflows != 0, false) {
        terminal(reason);
        return;
    }
    for (name, function) in faulted.into_iter().flatten() {
        revoke_target(name, function);
    }
}

/// A fatal path may be inside any operation: nothing here touches a unit or
/// a driver. Stops later service and latches every later arm refused. No
/// Bus Master Enable is cleared: no stop is confirmed, and no token is given
/// from here on.
pub fn fatal() {
    FATAL.store(true, Ordering::Release);
    if !active() {
        return;
    }
    crate::dma::latch_contain_fatal();
}

/// The running boot's service boundary. BSP only, between driver operations.
pub fn poll() {
    static SERVICING: AtomicBool = AtomicBool::new(false);
    if FATAL.load(Ordering::Acquire)
        || SEALED.load(Ordering::Acquire)
        || SERVICING.swap(true, Ordering::AcqRel)
    {
        return;
    }
    service();
    SERVICING.store(false, Ordering::Release);
}

/// The whole named-driver sequence for a driver whose surface is ready
/// before it first touches bus mastering: take, expose, admit. A driver the
/// word does not name is not judged here: true, and the dma seam refuses it
/// as it refuses every unregistered function of a contain boot. A refusal
/// at any step leaves no registration behind.
pub fn arm_named(name: Name, function: Function, pages: &[(u64, Perm)]) -> bool {
    if named(name).is_none() {
        return true;
    }
    if take(name, function)
        .and_then(|()| expose(name, function, pages))
        .and_then(|()| admit(name, function))
        .is_ok()
    {
        return true;
    }
    // Refused after exposure: the registration must not outlive the refusal.
    retire_function(name, function);
    false
}

fn evidence_line() {
    crate::serial::finish_output();
    let (bytes, digest) = crate::serial::evidence();
    let _ = writeln!(
        Serial,
        "DMA CONTAIN EVIDENCE digest={digest:016x} bytes={bytes}"
    );
}

/// FNV-1a of a sector the CPU can read: what a read actually returned.
fn sector_digest(address: u64) -> u64 {
    let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, 512) };
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `dma-contain-check`: the AHCI target's permitted read, then one aimed at
/// a never-granted page. Writes nothing to disk. The kernel is the only
/// observer of this result. The verdict is `lifecycle::check_verdict`, the
/// AMD-Vi check's; the fault must come from the target, at the canary page,
/// as a write.
pub fn run_check(force_retire: bool) -> ! {
    let canary = core::ptr::addr_of!(CANARY) as u64;
    let canary_ptr = canary as *mut u8;
    unsafe { core::ptr::write_bytes(canary_ptr, 0xcc, PAGE) };
    fence();
    let target = named(Name::Ahci);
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
    let first_digest = first
        .as_ref()
        .ok()
        .map(|&(address, _)| sector_digest(address));
    if let (Some(op), true) = (operator(), facts.permitted_ok) {
        let (_, dropped) = read_faults(op, |_, _| {});
        facts.drained = !dropped && op.session.lost().is_none();
    }
    if let (Some(function), true) = (target, facts.drained) {
        if force_retire {
            crate::ahci_block::pretend_timeout();
        }
        let started = unsafe { core::arch::x86_64::_rdtsc() };
        let forbidden = crate::ahci_block::read_raw(0, 1, Some(canary));
        forbidden_cycles = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(started);
        facts.submitted = crate::ahci_block::last_command_submitted();
        facts.completed = matches!(forbidden, Ok((_, Completion::Done)));
        if let Some(op) = operator() {
            let mut matched = false;
            let (_, dropped) = read_faults(op, |_, fault| {
                matched |= service::forbidden_fault(fault, requester(function), canary);
                faults += 1;
            });
            facts.fault_matches = matched;
            facts.record_complete = !dropped && op.overflows == 0 && op.session.lost().is_none();
        }
        facts.canary_unchanged = unsafe { core::slice::from_raw_parts(canary_ptr, PAGE) }
            .iter()
            .all(|&byte| byte == 0xcc);
        facts.port_retired = crate::ahci_block::retired().0;
        facts.bme_clear = !pci::bus_master(function);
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
    // That service withdrew what was retired and may have found a unit lost.
    facts.record_complete &= operator()
        .is_some_and(|op| op.session.lost().is_none() && !op.terminal && op.overflows == 0);
    SEALED.store(true, Ordering::Release);
    let outcome = lifecycle::check_verdict(&facts);
    crate::framebuffer::clear();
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
        "DMA CONTAIN CHECK permitted={} forbidden={} attribution={} faults={faults} forbidden-cycles={forbidden_cycles} record={} observer=kernel-only backend=vtd qualification=none",
        if facts.permitted_ok { "ok" } else { "FAILED" },
        outcome.word(),
        Attribution::Address.word(),
        if facts.record_complete {
            "complete"
        } else {
            "incomplete"
        },
    );
    evidence_line();
    crate::exit_qemu(u32::from(outcome == CheckOutcome::Failed))
}

/// `dma-contain-inject=`, fixture builds only (the one reading,
/// `dma_contain::inject`; a production build ends the boot as AMD-Vi's
/// does). VT-d forms: the check with its port retired, and `overflow`.
pub fn run_inject(kind: &[u8]) -> ! {
    use absd_kernel::dma_contain::Inject;
    match absd_kernel::dma_contain::inject(kind, cfg!(feature = "contain-qemu-fixture")) {
        None => crate::exit_qemu(1),
        Some(Inject::CheckRetire) => run_check(true),
        Some(Inject::Overflow) => run_overflow(),
        Some(_) => {}
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INJECT REFUSED kind={} reason=no-vtd-form",
        core::str::from_utf8(kind).unwrap_or("?")
    );
    crate::exit_qemu(1)
}

/// `dma-contain-inject=overflow` on VT-d. A requester's faults alone do not
/// overflow q35's one fault record (QEMU 8.2.2: the named AHCI's four
/// forbidden transfers, back to back, left one record and no overflow), so
/// the fixture says it is waiting and the smoke starts DMA from unnamed,
/// blocked edus from outside. The fault record is not read while waiting:
/// the boot only watches the fault status register for Primary Fault
/// Overflow, reading nothing else and clearing nothing, for a bounded time.
/// The named AHCI then makes one forbidden transfer into the canary page,
/// and the ordinary service boundary reads the unit as every running boot
/// would (`read_faults`: `FAULT-OVERFLOW`, then `terminal`); every target
/// ends through the stop authority with whatever outcome it then has.
fn run_overflow() -> ! {
    // About a minute of cycles at 2 GHz: the smoke's edus fire in under one.
    const WAIT_CYCLES: u64 = 1 << 37;
    let canary = core::ptr::addr_of!(CANARY) as u64;
    unsafe { core::ptr::write_bytes(canary as *mut u8, 0xcc, PAGE) };
    fence();
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INJECT WAIT kind=overflow for=fault-overflow"
    );
    crate::serial::finish_output();
    let started = unsafe { core::arch::x86_64::_rdtsc() };
    let mut overflowed = false;
    while !overflowed && unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(started) < WAIT_CYCLES
    {
        overflowed = operator().is_some_and(|op| op.session.overflow_pending());
        core::hint::spin_loop();
    }
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INJECT WAITED overflow={}",
        if overflowed { "seen" } else { "not-seen" }
    );
    let _ = crate::ahci_block::read_raw(0, 1, Some(canary));
    poll();
    let mut sector = [0u8; absd_kernel::syscall::BLOCK_SECTOR_BYTES];
    let after = crate::block::read_sector(0, &mut sector);
    let function = named(Name::Ahci);
    let rearm = function.map(|f| crate::dma::arm(f, &absd_kernel::dma_policy::AHCI_BLOCK));
    let _ = writeln!(
        Serial,
        "DMA CONTAIN INJECT kind=overflow later-read={} rearm={} bme={}",
        if after.is_ok() { "ok" } else { "refused" },
        match rearm {
            Some(Ok(_)) => "armed",
            Some(Err(_)) => "refused",
            None => "no-target",
        },
        match function {
            Some(f) if pci::bus_master(f) => "on",
            Some(_) => "clear",
            None => "none",
        }
    );
    evidence_line();
    crate::exit_qemu(0)
}

/// The name a function could be given, by its class.
fn nameable(function: Function) -> Option<Name> {
    let (vendor, device) = pci::ids(function);
    match (pci::read32(function, 0x08) >> 8, vendor, device) {
        (0x01_0601, _, _) => Some(Name::Ahci),
        (0x01_0802, _, _) => Some(Name::Nvme),
        (0x04_0300, _, _) => Some(Name::Hda),
        (0x0c_0330, _, _) => Some(Name::Xhci),
        (0x02_0000, 0x10ec, 0x8125) => Some(Name::Rtl8125),
        (0x02_0000, 0x8086, _) => Some(Name::IntelEth),
        _ => None,
    }
}

/// `dma-contain=none`: every function a name could be given to, with its
/// scope verdict and what the plan would say with it as the one target;
/// then the units' fault records for a fixed time; then a summary. Starts no
/// driver and never continues into an ordinary boot.
pub fn run_census(seconds: Option<u64>) -> ! {
    pci::each(|function| {
        let Some(name) = nameable(function) else {
            return;
        };
        let ecam = if amd::express_type(function).is_some() {
            amd::map_ecam(function)
        } else {
            None
        };
        let (vendor, device) = pci::ids(function);
        let _ = writeln!(
            Serial,
            "DMA CENSUS pci={} driver={} name={} ids={vendor:04x}:{device:04x} bme={} scope={} plan={}",
            Pci(function),
            name.owner(),
            name.word(),
            u8::from(pci::bus_master(function)),
            match observe_scope(name, function, ecam) {
                Ok(_) => "ok",
                Err(word) => word,
            },
            match crate::acpi_boot::dmar_plan(&[bdf_of(function)], None) {
                Ok(_) => "ok",
                Err(refused) => refused.word(),
            },
        );
    });
    let mut requesters = [(0u16, 0u64); 8];
    let mut other = 0u64;
    let mut dropped = false;
    let target_ticks = seconds.unwrap_or(CENSUS_SECONDS) * 1000;
    let start = crate::timer_ticks.load(Ordering::Relaxed);
    unsafe { core::arch::asm!("sti", options(nostack, preserves_flags)) };
    let elapsed = loop {
        let elapsed = crate::timer_ticks
            .load(Ordering::Relaxed)
            .wrapping_sub(start);
        if elapsed >= target_ticks {
            break elapsed;
        }
        if let Some(op) = operator() {
            let summary = op.session.drain(|_, fault| {
                match requesters
                    .iter_mut()
                    .find(|(at, n)| *at == fault.requester || *n == 0)
                {
                    Some(row) => {
                        row.0 = fault.requester;
                        row.1 += 1;
                    }
                    None => other += 1,
                }
            });
            dropped |= summary.overflow;
            if op.session.lost().is_some() {
                break elapsed;
            }
        }
        core::hint::spin_loop();
    };
    unsafe { core::arch::asm!("cli", options(nostack, preserves_flags)) };
    let Some(op) = operator() else {
        let _ = writeln!(Serial, "DMA CENSUS unit=refused qualification=none");
        evidence_line();
        crate::exit_qemu(1)
    };
    crate::framebuffer::clear();
    let _ = writeln!(
        Serial,
        "DMA CENSUS SUMMARY inherited-masters={} qualification=none",
        crate::dma::inherited().count()
    );
    report(op);
    let _ = writeln!(
        Serial,
        "DMA CENSUS unit=enabled backend=vtd ticks={elapsed} units={} qualification=none",
        match op.session.lost() {
            Some(_) => "lost",
            None => "running",
        }
    );
    for &(id, count) in requesters.iter().filter(|(_, n)| *n != 0) {
        let _ = writeln!(
            Serial,
            "DMA CENSUS events requester={} count={count}",
            Pci(function_of_requester(id))
        );
    }
    // A census has no target to revoke, so overflow is reported, not acted
    // on: the counts are then a floor.
    let _ = writeln!(
        Serial,
        "DMA CENSUS events other-requesters={other} records-dropped={}",
        if dropped { "yes" } else { "no" }
    );
    evidence_line();
    crate::exit_qemu(0)
}
