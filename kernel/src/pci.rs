//! Just enough PCI for three polled bus-mastering drivers (NVMe, the
//! e1000 NIC, and the xHCI bring-up in `src/xhci.rs`): configuration mechanism #1 through ports 0xcf8/0xcfc, a
//! brute-force scan in bus/device/function order, and memory BARs.
//! Firmware has already assigned bus numbers and BAR addresses; nothing
//! here moves them.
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
const MAX_OWNED: usize = 4;

pub use absd_kernel::pci_selection::Function;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarError {
    /// BAR0 decodes I/O ports, not memory.
    NotMemory,
    /// The BAR is unassigned (zero).
    Unassigned,
    /// No such BAR, or a 64-bit BAR's upper half was named.
    Index,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimError {
    /// Another driver already owns this function.
    Owned(&'static str),
    /// The ownership table is full.
    Full,
}

static mut OWNERS: [Option<(Function, &'static str)>; MAX_OWNED] = [None; MAX_OWNED];

/// Records `owner` as the one driver of `function` for the rest of the boot.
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
/// write: all ones, read back, restore, with memory decoding off for the
/// duration so the BAR never decodes the probe value. Call only after
/// `claim` and before `dma::arm`.
pub fn memory_bar_size(function: Function, index: u8) -> Result<u64, BarError> {
    memory_bar(function, index)?;
    let offset = BAR0 + 4 * index;
    let low = read32(function, offset);
    let wide = (low >> 1) & 3 == 2;
    let command = read32(function, COMMAND) as u16;
    write32(function, COMMAND, u32::from(command & !COMMAND_MEMORY));
    write32(function, offset, u32::MAX);
    let mut mask = u64::from(read32(function, offset) & !0xf) | 0xffff_ffff_0000_0000;
    write32(function, offset, low);
    if wide {
        let high = read32(function, offset + 4);
        write32(function, offset + 4, u32::MAX);
        mask = (mask & 0xffff_ffff) | (u64::from(read32(function, offset + 4)) << 32);
        write32(function, offset + 4, high);
    }
    // As in `set_polled_dma`: zeros into the status half.
    write32(function, COMMAND, u32::from(command));
    match (!mask).wrapping_add(1) {
        0 => Err(BarError::Unassigned),
        size => Ok(size),
    }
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

/// Clears bus mastering: the function can no longer reach memory. Memory
/// decoding and the INTx mask are kept.
pub fn disable_dma(function: Function) {
    let value = read32(function, COMMAND);
    let command = (value as u16) & !COMMAND_BUS_MASTER;
    write32(function, COMMAND, u32::from(command));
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
