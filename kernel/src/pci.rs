//! Just enough PCI for three polled bus-mastering drivers (NVMe, the
//! e1000 NIC, and the xHCI bring-up in `src/xhci.rs`): configuration mechanism #1 through ports 0xcf8/0xcfc, a
//! brute-force scan in bus/device/function order, and memory BARs.
//! Firmware assigns bus numbers. For an unassigned memory BAR behind
//! a bridge, `memory_bar_or_assign` can use its aperture or open a
//! closed leaf under an existing aperture (docs/PCI-RESOURCES.md).
//!
//! Device ownership (the tripwire in docs/DESIGN-INFLUENCES.md fired with
//! the NIC): a function has at most one kernel owner for the whole boot.
//! A driver `claim`s the function before it maps a BAR or enables bus
//! mastering, and a second claim of the same function is refused by name.
//! DMA is bus-mastering into static, identity-mapped kernel memory only.
//! Only a `dma-contain` boot programs an IOMMU (AMD-Vi, `amdvi_hw/contain.rs`).
//! Bus mastering is set only through `dma::arm` (src/dma.rs), which records
//! each driver's declared containment state. That is structural for safe
//! Rust: the configuration ports are reached only through the private
//! `port` module below, whose one writer takes a `port::Checked` value; a
//! `Checked` is made either by `port::guarded` (the command dword passes
//! `dma_policy::guard_command_write`, which never sets Bus Master Enable)
//! or by `port::armed` from a `dma::Armed` token, which only `dma` can
//! construct and which names the one function it admits. Code outside this
//! file can only call `write32` (guarded). What types cannot stop is
//! `unsafe` port I/O elsewhere naming 0xcf8–0xcff; the source check in
//! `dma_policy::tests` is a heuristic tripwire for that, not a proof.
//! INTx stays masked. NVMe/e1000 and the xHCI probe poll; the bounded
//! `xhci-controller` boot uses one BSP MSI-X vector (xhci_interrupt.rs).

const COMMAND: u8 = 0x04;
const COMMAND_MEMORY: u16 = 1 << 1;
const COMMAND_BUS_MASTER: u16 = 1 << 2;
const COMMAND_INTX_DISABLE: u16 = 1 << 10;
const BAR0: u8 = 0x10;
/// Distinct functions the kernel may own at once.
const MAX_OWNED: usize = crate::dma::MAX_RECORDS;

pub use absd_kernel::pci_selection::Function;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarError {
    /// BAR0 decodes I/O ports, not memory.
    NotMemory,
    /// The BAR is unassigned (zero).
    Unassigned,
    /// No such BAR, or a 64-bit BAR's upper half was named.
    Index,
    /// The BAR could not be sized safely: memory decode would not turn
    /// off (the BAR was not written), or it did not read back as found.
    Sizing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimError {
    /// Another driver already owns this function.
    Owned(&'static str),
    /// The ownership table is full.
    Full,
}

static mut OWNERS: [Option<(Function, &'static str)>; MAX_OWNED] = [None; MAX_OWNED];

/// Records `owner` as the one driver of `function` for the rest of the boot
/// (the one exception: [`hand_over`]).
pub fn claim(function: Function, owner: &'static str) -> Result<(), ClaimError> {
    crate::survey::forbid("pci device claim");
    let owners = unsafe { &mut *core::ptr::addr_of_mut!(OWNERS) };
    if let Some((_, current)) = owners
        .iter()
        .flatten()
        .find(|(owned, _)| *owned == function)
    {
        return Err(ClaimError::Owned(current));
    }
    let slot = owners
        .iter_mut()
        .find(|slot| slot.is_none())
        .ok_or(ClaimError::Full)?;
    *slot = Some((function, owner));
    Ok(())
}

/// Gives up `from`'s claim on `function`, and only that one: the bind
/// quiesce's hand-over of a stopped controller to contain custody
/// (src/bind.rs, `bind_admit::hands_over`). False when `from` does not hold
/// the function; no other claim is ever released.
pub fn hand_over(function: Function, from: &'static str) -> bool {
    let owners = unsafe { &mut *core::ptr::addr_of_mut!(OWNERS) };
    match owners
        .iter_mut()
        .find(|slot| matches!(slot, Some((owned, owner)) if *owned == function && *owner == from))
    {
        Some(slot) => {
            *slot = None;
            true
        }
        None => false,
    }
}

/// Whether a driver has claimed `function` in this boot.
pub fn claimed(function: Function) -> bool {
    unsafe { &*core::ptr::addr_of!(OWNERS) }
        .iter()
        .flatten()
        .any(|(owned, _)| *owned == function)
}

pub fn claimed_by(function: Function, owner: &str) -> bool {
    crate::kernel_lock::assert_bsp_device_access();
    // SAFETY: the BSP serializes all PCI claims during discovery and shutdown.
    unsafe { &*core::ptr::addr_of!(OWNERS) }
        .iter()
        .flatten()
        .any(|&(at, name)| at == function && name == owner)
}

// One bit per function. Only the AMD-Vi scope path can release this hold.
use core::sync::atomic::{AtomicU8, Ordering};
static HOLDS: [AtomicU8; 256 * 32] = [const { AtomicU8::new(0) }; 256 * 32];

fn hold_mask(function: Function) -> (&'static AtomicU8, u8) {
    (
        &HOLDS[usize::from(requester(function) >> 3)],
        1 << function.function,
    )
}

pub fn held(function: Function) -> bool {
    let (slot, bit) = hold_mask(function);
    slot.load(Ordering::Acquire) & bit != 0
}

pub fn hold(function: Function) {
    write32(
        function,
        COMMAND,
        u32::from(absd_kernel::amdvi::scope::hold_command(command(function))),
    );
    let (slot, bit) = hold_mask(function);
    slot.fetch_or(bit, Ordering::Release);
}

pub fn leave_hold(function: Function) {
    let (slot, bit) = hold_mask(function);
    slot.fetch_and(!bit, Ordering::Release);
}

/// Configuration mechanism #1: the only code that names the ports. Its one
/// writer takes a [`port::Checked`], which only [`port::guarded`] and
/// [`port::armed`] make (the fields are private to this module).
mod port {
    use super::{COMMAND, Function};
    use core::arch::asm;

    const ADDRESS: u16 = 0xcf8;
    const DATA: u16 = 0xcfc;

    /// A configuration write that may happen: guarded, or armed.
    pub struct Checked {
        function: Function,
        offset: u8,
        value: u32,
    }

    /// A write through the shared guard: a command-dword write can keep or
    /// clear Bus Master Enable but not set it. Returns whether a set was
    /// refused (written with the bit clear).
    pub fn guarded(function: Function, offset: u8, value: u32) -> (Checked, bool) {
        let (value, refused) = if offset & 0xfc == COMMAND {
            absd_kernel::dma_policy::guard_command_write(read(function, COMMAND) as u16, value)
        } else {
            (value, false)
        };
        (
            Checked {
                function,
                offset,
                value,
            },
            refused,
        )
    }

    /// The command register of the one function `dma::arm` admitted, with
    /// whatever bits the setter asks for (bus mastering included).
    pub fn armed(armed: crate::dma::Armed, command: u16) -> Checked {
        Checked {
            function: armed.function(),
            offset: COMMAND,
            value: u32::from(command),
        }
    }

    unsafe fn outl(port: u16, value: u32) {
        unsafe {
            asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags));
        }
    }

    unsafe fn inl(port: u16) -> u32 {
        let value: u32;
        unsafe {
            asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags));
        }
        value
    }

    fn select(function: Function, offset: u8) {
        let address = 0x8000_0000
            | (u32::from(function.bus) << 16)
            | (u32::from(function.device) << 11)
            | (u32::from(function.function) << 8)
            | u32::from(offset & 0xfc);
        unsafe { outl(ADDRESS, address) };
    }

    pub fn read(function: Function, offset: u8) -> u32 {
        select(function, offset);
        unsafe { inl(DATA) }
    }

    pub fn write(write: Checked) {
        // Steward ruling 2026-12-05 on outcome (iii), condition 2 (Codex
        // review r3): no configuration write (MSI and MSI-X controls, Bus
        // Master Enable, decoding) reaches a function once the unit behind
        // it is lost or its operator ended terminally.
        if !crate::contain::device_touch_allowed(write.function) {
            return;
        }
        if write.offset & 0xfc == COMMAND
            && super::held(write.function)
            && write.value as u16 & absd_kernel::amdvi::scope::HELD_COMMAND_BITS != 0
        {
            return;
        }
        crate::survey::forbid("pci configuration write");
        super::CONFIG_WRITES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        select(write.function, write.offset);
        unsafe { outl(DATA, write.value) };
    }
}

pub fn read32(function: Function, offset: u8) -> u32 {
    port::read(function, offset)
}

/// Configuration writes this boot, through the one writer: evidence that a
/// path wrote nothing (the AHCI takeover's eligibility checks).
static CONFIG_WRITES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn config_writes() -> u64 {
    CONFIG_WRITES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Writes a configuration dword. A write to the command register can keep
/// or clear Bus Master Enable but not set it: only `dma::arm` sets it
/// (through `set_polled_dma`/`set_ide_dma`). A refused set is written
/// with the bit clear and counted.
pub fn write32(function: Function, offset: u8, value: u32) {
    let (write, refused) = port::guarded(function, offset, value);
    if refused {
        BUS_MASTER_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    port::write(write);
}

/// Bus-master sets `write32` refused this boot (none is expected).
static BUS_MASTER_REFUSED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn bus_master_refusals() -> u32 {
    BUS_MASTER_REFUSED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Every present function in bus/device/function order, until `matches`
/// accepts one.
fn scan(mut matches: impl FnMut(Function) -> bool) -> Option<Function> {
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            let first = Function {
                bus,
                device,
                function: 0,
            };
            if read32(first, 0) & 0xffff == 0xffff {
                continue;
            }
            let multifunction = (read32(first, 0x0c) >> 16) & 0x80 != 0;
            let functions = if multifunction { 8 } else { 1 };
            for function in 0..functions {
                let candidate = Function {
                    bus,
                    device,
                    function,
                };
                if read32(candidate, 0) & 0xffff == 0xffff {
                    continue;
                }
                if matches(candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Calls `visit` for every present function in bus/device/function order.
/// Configuration reads only.
pub fn each(mut visit: impl FnMut(Function)) {
    scan(|candidate| {
        visit(candidate);
        false
    });
}

/// Development envelope evidence only. An ambiguous host bridge cannot
/// establish this single-bridge profile. Never infer it from a slot number.
pub fn host_bridge_id() -> u32 {
    let mut found = None;
    each(|at| {
        if read32(at, 8) >> 16 == 0x0600 {
            found = Some(if found.is_some() {
                u32::MAX
            } else {
                read32(at, 0)
            });
        }
    });
    found.unwrap_or(u32::MAX)
}

/// The first function, in bus/device/function order, whose class code,
/// subclass, and programming interface match.
pub fn find(class: u8, subclass: u8, interface: u8) -> Option<Function> {
    scan(|candidate| {
        let code = read32(candidate, 0x08);
        (code >> 24) as u8 == class
            && (code >> 16) as u8 == subclass
            && (code >> 8) as u8 == interface
    })
}

/// The first function with exactly these vendor and device identifiers.
pub fn find_id(vendor: u16, device: u16) -> Option<Function> {
    scan(|candidate| ids(candidate) == (vendor, device))
}

/// The first function, in bus/device/function order, whose
/// `(vendor, device)` identifiers `accept` admits. Configuration reads only.
pub fn find_ids(mut accept: impl FnMut(u16, u16) -> bool) -> Option<Function> {
    scan(|candidate| {
        let (vendor, device) = ids(candidate);
        accept(vendor, device)
    })
}

/// `(vendor, device)` identifiers.
pub fn ids(function: Function) -> (u16, u16) {
    let value = read32(function, 0);
    (value as u16, (value >> 16) as u16)
}

/// The physical base of memory BAR0 (32- or 64-bit).
pub fn memory_bar0(function: Function) -> Result<u64, BarError> {
    memory_bar(function, 0)
}

/// The physical base of memory BAR `index` (0..=5; a 64-bit BAR takes two
/// slots, and naming its upper half is refused).
pub fn memory_bar(function: Function, index: u8) -> Result<u64, BarError> {
    if index > 5 {
        return Err(BarError::Index);
    }
    let offset = BAR0 + 4 * index;
    let low = read32(function, offset);
    if low & 1 != 0 {
        return Err(BarError::NotMemory);
    }
    let mut base = u64::from(low & !0xf);
    if (low >> 1) & 3 == 2 {
        if index == 5 {
            return Err(BarError::Index);
        }
        base |= u64::from(read32(function, offset + 4)) << 32;
    }
    if base == 0 {
        return Err(BarError::Unassigned);
    }
    Ok(base)
}

/// The number of bytes memory BAR `index` decodes, by the standard sizing
/// write: all ones, read back, restore. The pattern is written only after
/// a read shows memory decoding off, and the BAR and command register must
/// read back as found afterwards (`pci_resources::size_in_place`); bus
/// mastering is left as found. A refusal prints one line. Call only after
/// `claim` and before `dma::arm`.
pub fn memory_bar_size(function: Function, index: u8) -> Result<u64, BarError> {
    memory_bar_sized(function, index, None)
}

/// As `memory_bar_size`, except that a BAR this boot assigned (`assigned`)
/// is not sized again: its size is the one the assignment measured.
pub fn memory_bar_sized(
    function: Function,
    index: u8,
    assigned: Option<&Assigned>,
) -> Result<u64, BarError> {
    memory_bar(function, index)?;
    resources::sized(&mut Port(function), index, assigned.map(|guard| &guard.0)).map_err(
        |failure| {
            let _ = writeln!(
                crate::serial::Serial,
                "PCI BAR SIZE REFUSED {} bar={} reason={} ({})",
                Bdf(function),
                index,
                failure.reason.name(),
                if failure.restored {
                    "BAR and command as found"
                } else {
                    "RESTORE FAILED"
                }
            );
            BarError::Sizing
        },
    )
}

/// Enables memory decoding (register access) and masks legacy INTx, but
/// leaves bus mastering as it is: a driver that must first stop a device
/// firmware left running maps and halts it before it may DMA.
pub fn enable_memory(function: Function) {
    let value = read32(function, COMMAND);
    let command = (value as u16) | COMMAND_MEMORY | COMMAND_INTX_DISABLE;
    write32(function, COMMAND, u32::from(command));
}

/// Whether memory decoding is on.
pub fn memory_enabled(function: Function) -> bool {
    command(function) & COMMAND_MEMORY != 0
}

/// Turns on memory decoding only: bus mastering and the INTx mask stay as
/// they are (the xHCI driver reads registers of a controller it does not
/// own yet).
pub fn enable_memory_decode(function: Function) {
    let value = read32(function, COMMAND);
    write32(
        function,
        COMMAND,
        u32::from((value as u16) | COMMAND_MEMORY),
    );
}

/// Turns memory decoding off again (after `enable_memory_decode`, when the
/// driver leaves a function it did not take as it found it).
pub fn disable_memory_decode(function: Function) {
    let value = read32(function, COMMAND);
    write32(
        function,
        COMMAND,
        u32::from((value as u16) & !COMMAND_MEMORY),
    );
}

/// Requests that PCI Bus Master Enable be cleared, preserving memory
/// decoding and the INTx mask. [`bus_master`] reads the bit back. The
/// request and readback do not drain outstanding DMA or enforce isolation.
pub fn disable_dma(function: Function) {
    let value = read32(function, COMMAND);
    let command = (value as u16) & !COMMAND_BUS_MASTER;
    write32(function, COMMAND, u32::from(command));
}

/// The requester ID of `function` (bus << 8 | device << 3 | function).
pub fn requester(function: Function) -> u16 {
    (u16::from(function.bus) << 8)
        | (u16::from(function.device) << 3)
        | u16::from(function.function)
}

/// Clears bus mastering of a function that was given DMA or is being taken
/// over, under the one stop authority's permission (`stop_authority::Quiet`,
/// lane generic-contain-consolidate-20261204): only a confirmed stop, or
/// a stop in a boot with no enforcement, gives one. A permission for
/// another function writes nothing. Returns whether the bit reads back
/// clear.
pub fn clear_bus_master(function: Function, quiet: absd_kernel::stop_authority::Quiet) -> bool {
    if quiet.requester() == requester(function) {
        disable_dma(function);
    }
    !bus_master(function)
}

/// The command register, for reports.
pub fn command(function: Function) -> u16 {
    read32(function, COMMAND) as u16
}

/// Whether bus mastering is enabled.
pub fn bus_master(function: Function) -> bool {
    command(function) & COMMAND_BUS_MASTER != 0
}

/// Enables memory decoding and bus mastering (the controller DMAs queues
/// and data), and masks legacy INTx: completion is polled. Only through
/// `dma::arm`, which holds the containment decision.
pub fn set_polled_dma(armed: crate::dma::Armed) {
    let value = read32(armed.function(), COMMAND);
    let command = (value as u16) | COMMAND_MEMORY | COMMAND_BUS_MASTER | COMMAND_INTX_DISABLE;
    // The upper half is the status register; writing its RW1C bits back as
    // read would clear them, so write zeros there.
    port::write(port::armed(armed, command));
}

/// Enables assigned I/O decoding and DMA without changing legacy IRQ routing.
/// The caller owns the function and has stopped both bus-master channels.
/// Only through `dma::arm_ide`.
pub fn set_ide_dma(armed: crate::dma::Armed) {
    let command = command(armed.function()) | 1 | COMMAND_BUS_MASTER;
    // Zero status half: do not clear unrelated RW1C status.
    port::write(port::armed(armed, command));
}

// Resource assignment (docs/PCI-RESOURCES.md): the kernel side of
// `absd_kernel::pci_resources`. It supplies the inventory, the memory map,
// the port access and the console lines; every decision is the library's.

use absd_kernel::pci_resources as resources;
use core::fmt::Write;

/// Functions the inventory holds; more refuse every assignment.
const MAX_FUNCTIONS: usize = 256;
/// Lowest address `mmio::map` accepts.
const MAP_FLOOR: u64 = 1 << 30;
const MAX_ECAM: usize = 8;

static mut INVENTORY: [resources::Facts; MAX_FUNCTIONS] = [resources::Facts::EMPTY; MAX_FUNCTIONS];
static mut MEMORY_MAP: Option<&'static [u8]> = None;

/// Keeps the Multiboot2 memory-map tag (the block stays mapped for the
/// whole boot) and, in a fixture build, whether `pci-unassign-test` was
/// given. Without the feature that word stops the boot.
pub fn note_boot_info(info: *const u8, total_size: usize, unassign_test: bool) {
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let tag = absd_kernel::survey_facts::tags(block)
        .find(|(kind, _)| *kind == absd_kernel::survey_facts::TAG_MEMORY_MAP)
        .map(|(_, tag)| tag);
    unsafe { *core::ptr::addr_of_mut!(MEMORY_MAP) = tag };
    if unassign_test {
        #[cfg(feature = "pci-unassign-fixture")]
        fixture::ARMED.store(true, core::sync::atomic::Ordering::Relaxed);
        #[cfg(not(feature = "pci-unassign-fixture"))]
        {
            crate::serial::write("PCI UNASSIGN FIXTURE UNAVAILABLE\n");
            crate::exit_qemu(1);
        }
    }
}

struct Port(Function);

impl resources::Config for Port {
    fn read(&mut self, offset: u8) -> u32 {
        read32(self.0, offset)
    }

    /// Through the guard: this can clear Bus Master Enable, never set it.
    fn write(&mut self, offset: u8, value: u32) {
        write32(self.0, offset, value);
    }

    fn unchanged(&mut self, env: &resources::Environment, staged: resources::Facts) -> bool {
        let mut expected = env.functions.iter();
        let mut same = true;
        each(|f| {
            let actual = resources::Facts::read(f, |offset| read32(f, offset));
            same &= expected.next().is_some_and(|old| {
                old.function == f && actual == if f == self.0 { staged } else { *old }
            });
        });
        same && expected.next().is_none()
    }

    fn leaf(&mut self, bridge: Function, endpoint: Function) -> Option<resources::Facts> {
        if claimed(bridge) || endpoint != self.0 {
            return None;
        }
        let mut sole = true;
        each(|f| {
            if f.bus == endpoint.bus && f != endpoint {
                sole = false;
            }
        });
        sole.then(|| resources::Facts::read(bridge, |at| read32(bridge, at)))
    }

    fn write_window(&mut self, bridge: Function, raw: u32) {
        write32(bridge, 0x20, raw);
    }
}

fn physical_bits() -> u8 {
    use core::arch::x86_64::__cpuid;
    if __cpuid(0x8000_0000).eax >= 0x8000_0008 {
        __cpuid(0x8000_0008).eax as u8
    } else {
        36
    }
}

/// Takes the inventory (configuration reads only) and runs `f` on it.
fn with_environment<T>(f: impl FnOnce(&resources::Environment) -> T) -> T {
    crate::kernel_lock::assert_bsp_device_access();
    let inventory = unsafe { &mut *core::ptr::addr_of_mut!(INVENTORY) };
    let mut count = 0;
    let mut complete = true;
    each(|function| {
        if count < MAX_FUNCTIONS {
            inventory[count] = resources::Facts::read(function, |offset| read32(function, offset));
            count += 1;
        } else {
            complete = false;
        }
    });
    // A map with no rows is malformed, not a machine without RAM.
    let map = unsafe { *core::ptr::addr_of!(MEMORY_MAP) }
        .filter(|tag| absd_kernel::acpi::memory_map_entries(tag).next().is_some());
    let rows = |visit: &mut dyn FnMut(u64, u64)| {
        for (base, length, _) in map
            .into_iter()
            .flat_map(absd_kernel::acpi::memory_map_entries)
        {
            if length != 0 {
                visit(base, base.saturating_add(length));
            }
        }
    };
    let rows: resources::Rows = &rows;
    let mut fixed = [resources::FIXED_X86; 1 + MAX_ECAM];
    let mut used = 1;
    crate::acpi_boot::ecam_spans(&mut |start, end| {
        if used < fixed.len() {
            fixed[used] = (start, end);
            used += 1;
        }
    });
    f(&resources::Environment {
        functions: &inventory[..count],
        complete,
        memory: map.map(|_| rows),
        fixed: &fixed[..used],
        floor: MAP_FLOOR,
        physical_bits: physical_bits(),
    })
}

fn owned_by(function: Function, owner: &'static str) -> bool {
    let owners = unsafe { &*core::ptr::addr_of!(OWNERS) };
    owners
        .iter()
        .flatten()
        .any(|&(owned, name)| owned == function && name == owner)
}

struct Bdf(Function);

impl core::fmt::Display for Bdf {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}.{}",
            self.0.bus, self.0.device, self.0.function
        )
    }
}

/// A memory BAR this boot assigned. Dropping it puts the BAR and the
/// command register back as found; `keep` makes the assignment permanent
/// once the driver has accepted the device.
#[must_use = "dropping an assignment undoes it"]
pub struct Assigned(resources::Assignment);

impl Assigned {
    pub fn keep(self) {
        core::mem::forget(self);
    }
}

impl Drop for Assigned {
    fn drop(&mut self) {
        let result = resources::release(&mut Port(self.0.function), &self.0);
        if matches!(self.0.plan.rule, resources::Rule::OpenLeaf { .. }) {
            crate::serial::write("STACK SAMPLE open-leaf-release\n");
            crate::report_boot_stack();
        }
        let _ = writeln!(
            crate::serial::Serial,
            "PCI RESOURCE {} {} bar={} restored={:#x} command={:#06x}{}",
            if result.is_ok() {
                "RELEASED"
            } else {
                "RESTORE FAILED"
            },
            Bdf(self.0.function),
            self.0.index,
            u64::from(self.0.original.1) << 32 | u64::from(self.0.original.0),
            self.0.command,
            match result {
                Ok(()) => "",
                // Decode would not turn off: the BAR was left at the
                // assigned address rather than moved while decoding.
                Err(resources::Refusal::DecodeStuck) => " reason=decode-stuck left=assigned",
                Err(_) => " reason=bar-readback",
            }
        );
    }
}

fn refused(function: Function, index: u8, owner: &str, failure: resources::Failure) {
    let _ = writeln!(
        crate::serial::Serial,
        "PCI RESOURCE REFUSED {} bar={} owner={} reason={} ({})",
        Bdf(function),
        index,
        owner,
        failure.reason.name(),
        if failure.restored {
            "BAR and command as found"
        } else {
            "RESTORE FAILED"
        }
    );
}

/// The physical base of memory BAR `index` for the driver `owner`, which
/// must already hold the function's claim. A BAR firmware assigned is
/// returned as it is. An unassigned one is sized and given an address in
/// its parent bridge's window when that can be proven free
/// (docs/PCI-RESOURCES.md), with one console line saying so; the returned
/// guard undoes the assignment unless the driver `keep`s it. Every refusal
/// prints its reason and reports the BAR as unassigned. Assigning grants
/// nothing: bus mastering is still set only through `dma::arm`.
pub fn memory_bar_or_assign(
    function: Function,
    index: u8,
    owner: &'static str,
) -> Result<(u64, Option<Assigned>), BarError> {
    #[cfg(feature = "pci-unassign-fixture")]
    fixture::unassign(function, index);
    let found = memory_bar(function, index);
    match found {
        // Bus 0 has no parent bridge: a nonzero BAR there is firmware's.
        Ok(base) if function.bus == 0 => return Ok((base, None)),
        Err(BarError::NotMemory | BarError::Index) => return found.map(|base| (base, None)),
        _ => {}
    }
    let result = with_environment(|env| {
        match resources::classify(env, function, index) {
            Ok(resources::State::Assigned(_)) => return Ok(None),
            Ok(resources::State::Unassigned) => {}
            Err(reason) => {
                return Err(resources::Failure {
                    reason,
                    restored: true,
                });
            }
        }
        if !owned_by(function, owner) {
            return Err(resources::Failure {
                reason: resources::Refusal::NotClaimed,
                restored: true,
            });
        }
        resources::assign(&mut Port(function), env, function, index).map(Some)
    });
    match result {
        Ok(None) => found.map(|base| (base, None)),
        Ok(Some(assignment)) => {
            let plan = assignment.plan;
            if matches!(plan.rule, resources::Rule::OpenLeaf { .. }) {
                crate::serial::write("STACK SAMPLE open-leaf-assigned\n");
                crate::report_boot_stack();
            }
            let _ = writeln!(
                crate::serial::Serial,
                "PCI RESOURCE ASSIGNED {} bar={} owner={} size={:#x} at={:#x} rule={} bridge={} window={:#x}..{:#x} was={:#x}",
                Bdf(function),
                index,
                owner,
                plan.size,
                plan.base,
                plan.rule.name(),
                Bdf(plan.bridge),
                plan.window.start,
                plan.window.end,
                u64::from(assignment.original.1) << 32 | u64::from(assignment.original.0),
            );
            Ok((plan.base, Some(Assigned(assignment))))
        }
        Err(failure) => {
            refused(function, index, owner, failure);
            Err(BarError::Unassigned)
        }
    }
}

/// The survey's report: for each function a driver would claim whose
/// needed memory BAR is unassigned, what an ordinary boot would do. Reads
/// only; the size is unknown because sizing is a write, so the line gives
/// the largest size that would fit.
pub fn survey_resources() {
    let mut checked = 0u32;
    let mut unassigned = 0u32;
    with_environment(|env| {
        for facts in env.functions {
            let Some((driver, index)) = resources::driver_bar(facts.id, facts.class) else {
                continue;
            };
            checked += 1;
            if !matches!(
                resources::classify(env, facts.function, index),
                Ok(resources::State::Unassigned)
            ) {
                continue;
            }
            unassigned += 1;
            let _ = match resources::prospect(env, facts.function, index) {
                Ok(plan) => writeln!(
                    crate::serial::Serial,
                    "PCI RESOURCE WOULD ASSIGN {} bar={} driver={} rule={} bridge={} window={:#x}..{:#x} fits_up_to={:#x} at={:#x} (unsized)",
                    Bdf(facts.function),
                    index,
                    driver,
                    plan.rule.name(),
                    Bdf(plan.bridge),
                    plan.window.start,
                    plan.window.end,
                    plan.size,
                    plan.base
                ),
                Err(reason) => writeln!(
                    crate::serial::Serial,
                    "PCI RESOURCE WOULD REFUSE {} bar={} driver={} reason={}",
                    Bdf(facts.function),
                    index,
                    driver,
                    reason.name()
                ),
            };
        }
    });
    let _ = writeln!(
        crate::serial::Serial,
        "PCI RESOURCES driver_bars={checked} unassigned={unassigned} (reads only; nothing sized or assigned)"
    );
}

/// Test machinery, absent from every build without the feature: QEMU
/// firmware assigns every BAR, so the `pci-unassign-test` word clears the
/// first memory BAR a driver asks for behind a bridge, once.
#[cfg(feature = "pci-unassign-fixture")]
mod fixture {
    use super::*;
    use core::sync::atomic::{AtomicBool, Ordering};

    pub static ARMED: AtomicBool = AtomicBool::new(false);

    pub fn unassign(function: Function, index: u8) {
        if function.bus == 0 || bus_master(function) || memory_bar(function, index).is_err() {
            return;
        }
        if !ARMED.swap(false, Ordering::Relaxed) {
            return;
        }
        let offset = BAR0 + 4 * index;
        let low = read32(function, offset);
        let command = command(function);
        write32(function, COMMAND, u32::from(command & !COMMAND_MEMORY));
        write32(function, offset, 0);
        if (low >> 1) & 3 == 2 {
            write32(function, offset + 4, 0);
        }
        write32(function, COMMAND, u32::from(command));
        let _ = writeln!(
            crate::serial::Serial,
            "PCI UNASSIGN FIXTURE {} bar={} was={:#x}",
            Bdf(function),
            index,
            low
        );
    }
}
