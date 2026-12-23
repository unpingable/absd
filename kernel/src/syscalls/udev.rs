//! #218 user-space device owner (feature `udev-experiment`, boot word
//! `udev=BB:DD.F`, or `udev=BB:DD.F,KNOB` for lab fault injection).
//! Private calls let the boot-selected external workload
//! drive the one PCI function the boot line names, through the existing
//! authority seams: `pci::claim` (owner "udev"), `dma::arm_in_vm` with the
//! `dma_policy::UDEV` declaration (bus mastering only inside the observed
//! KVM/q35 envelope, as RTL8125), and the guarded `pci::write32`. The
//! admission rules are `absd_kernel::udev_policy` (host-tested).
//!
//! - `0x7fe4` open(devid): only the external workload
//!   (`udev_policy::OWNER_PROGRAM`), only a type-0 non-bridge function.
//!   Clears and verifies bus mastering, sizes the memory BARs, enables
//!   memory decoding with INTx masked, and returns a non-transferable
//!   `Object::Udev` handle with read and write rights, carrying the
//!   ownership generation. One owner at a time; a successor only after the
//!   quiesce below (`ERROR_AGAIN` while it runs, `ERROR_UNAVAILABLE` once
//!   it has refused).
//! - `0x7fe5` map_bar(handle, index, out): maps one whole-page, naturally
//!   aligned memory BAR uncached; `out` receives `{va, length}`. A BAR
//!   holding the MSI-X table or pending array is refused, unless `index`
//!   carries `udev_policy::MAP_PARTIAL`: then `out` holds, on entry, the mask of pages
//!   the owner needs (bit k = page k) and receives `{va, length, holes}`;
//!   the hole pages (any byte of either MSI-X structure,
//!   `udev_policy::msix_holes`) stay unmapped, and a needed page that is a
//!   hole refuses the map (`udev_policy::admit_partial`).
//! - `0x7fe6` dma(handle, length, out): maps the retained DMA region
//!   (delegated frames outside the kernel image, below 4 GiB) and arms bus
//!   mastering; `out`
//!   receives `{va, device address}`.
//! - `0x7fe7` config(handle, offset | width << 16 | write << 24, value):
//!   reads of the 256-byte space; writes only by `udev_policy::config_write`.
//!
//! - `0x7fe8` irq(handle, op << 56 | a, b): op 0 programs the function's
//!   MSI capability (one message) to the BSP vector
//!   `interrupt_vector::UDEV`; op 1 waits until the interrupt count exceeds
//!   `a` or `b` ticks pass (returns the count, 0 on timeout); op 2 reads the
//!   count; op 3 disables MSI; op 4 returns the boot's TSC calibration
//!   (cycles per 1 ms tick) for the owner's clock; op 5 relinquishes the
//!   function (teardown as on last-handle close, but the caller's handles
//!   stay in its table as tokens of an ended generation, which every call
//!   refuses); op 6 returns the caller's generation. MSI-X is never touched.
//!
//! Confinement: none from ABSD. In a KVM guest the host IOMMU (VFIO) keeps
//! the device inside guest memory, but within the guest the device can
//! reach all of it, kernel included; the granted region is where the
//! driver host puts its buffers, not a bound on the device.
//!
//! Teardown: when the owner exits (or closes its last handle), in this
//! order, before its address space is destroyed (`process_exit`, called
//! from `release_resources` ahead of `vm::destroy`): 1. bus mastering
//! cleared and read back; 2. MSI disabled and read back, the vector
//! disowned (a late message is counted as orphaned, never delivered) and
//! any waiter dropped; 3. only then are the BAR and region mappings torn
//! down with the address space. On last-handle close the process lives
//! on, so step 3 instead unmaps its BAR pages and flushes their TLB
//! entries: the device's MMIO config route (rtw88's DBI window) closes with
//! the handle, and so does the DMA region mapping. The DMA region is
//! retained, never reclaimed, and used for nothing but this function.
//!
//! Successor grant (in-boot restart). The kernel, not any owner, then
//! quiesces the function, driven from the BSP scheduler pass:
//! Released -> the parent bridge is found (`udev_policy::admit_bridge`:
//! its secondary bus carries this function and nothing else; a function
//! on a root bus has none and is never re-granted), memory decoding is
//! put on so a reset is visible, and the bridge's Secondary Bus Reset is
//! asserted (the device has no FLR, and nothing the old driver left is
//! trusted) -> after `RESET_ASSERT_TICKS` it is released and read back ->
//! after `RESET_SETTLE_TICKS` the function must read back reset (no
//! decode, no bus mastering, no BAR): otherwise the reset is not observed
//! and nothing is restored. Then the containment-at-open record (command
//! word, BARs and three PCIe control words from the first open) is
//! written back and read back, bus mastering, MSI and MSI-X are read back
//! off, and no interrupt may have arrived since the teardown. The bus reset does not
//! stop the device itself (on the RTL8125B the MAC keeps its enables,
//! interrupt mask and ring addresses across it), so a trusted per-device
//! helper then does: `udev_policy::helper_for` names the only device that
//! has one, the helper runs the native driver's release sequence
//! (`rtl8125::quiesce`) through the function's I/O BAR, and the kernel
//! reads back transmit and receive off, the interrupt mask zero and the
//! ring addresses zero. A device with no helper is never re-granted. The
//! former owner's mappings must be gone (address space destroyed, or
//! revoked on close), and only then is the retained region zeroed and
//! read back zero. The one gate `udev_policy::admit_successor` takes
//! those read-backs; any unproven step latches a refusal for the rest of
//! the boot. Neither the bridge nor the helper is reachable from an
//! owner: every owner call names the `udev=` function only. A successor's
//! open is the same open path, so every open-time guard runs again. Each
//! ownership is a generation: it ends in teardown, and a handle of an
//! ended generation is refused everywhere.
//!
//! Every open, the first of a boot included, runs the same helper and
//! read-back before it returns a handle, so bus mastering is never armed
//! (`DMA_REGION`, later) over a MAC another boot's owner left running: no
//! host reset stops it, and the refusal latch does not outlive the boot.
//! A function with no helper is opened as in #218, its device state
//! unexamined; it is never given a successor.
//!
//! What each step proves. The reset: in a KVM guest the kernel observes
//! the virtual function's configuration reset; what the host does to the
//! physical device is the environment's (on a test host VFIO runs the host's
//! bus reset, which leaves the MAC running). The helper: the register
//! values of `udev_policy::Rtl8125Readback`, read from the device itself
//! through the 256-port window: transmit, receive and reset off, the
//! interrupt mask and status zero, both transmit rings' and the receive
//! ring's addresses zero, no counter-dump address, no receive accept
//! bit, no loopback. That is the state an rge owner that crashed leaves.
//! It is not the whole device: a former owner had the whole BAR, and
//! nothing at offset 0x100 or above (MAC OCP and MCU patch registers,
//! PHY state) is read or reset, so a hostile former owner's state there
//! must be assumed to persist. Neither step bounds the device's DMA; the
//! IOMMU remains an environment assumption.
use super::*;
use crate::dma;
use crate::pci;
use absd_kernel::dma_policy;
use absd_kernel::memory::{Frame, FrameAllocator, FrameOwner};
use absd_kernel::rtl8125_pci;
use absd_kernel::syscall::{ERROR_AGAIN, ERROR_STALE};
use absd_kernel::udev_policy as policy;
use core::fmt::Write as _;

pub const OPEN: u64 = 0x7fe4;
pub const MAP_BAR: u64 = 0x7fe5;
pub const DMA_REGION: u64 = 0x7fe6;
pub const CONFIG: u64 = 0x7fe7;
pub const IRQ: u64 = 0x7fe8;

use absd_kernel::interrupt_vector::UDEV as VECTOR;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Interrupts taken for the owner, interrupts taken with no owner (must
/// stay 0), and the LAPIC EOI register address (0 until configured).
static COUNT: AtomicU64 = AtomicU64::new(0);
static ORPHANED: AtomicU64 = AtomicU64::new(0);
static EOI: AtomicU64 = AtomicU64::new(0);
static OWNED: AtomicBool = AtomicBool::new(false);

core::arch::global_asm!(
    ".global udev_interrupt_stub",
    ".type udev_interrupt_stub, @function",
    "udev_interrupt_stub:",
    // As `clear_ac` (smp_epoch.S): a ring-3 AC must not suspend SMAP here.
    "    pushfq",
    "    andq $~0x40000, (%rsp)",
    "    popfq",
    "    pushq %rax",
    "    pushq %rcx",
    "    pushq %rdx",
    "    pushq %rsi",
    "    pushq %rdi",
    "    pushq %r8",
    "    pushq %r9",
    "    pushq %r10",
    "    pushq %r11",
    "    pushq %r12",
    "    cld",
    "    movq %rsp, %r12",
    "    andq $-16, %rsp",
    "    call udev_interrupt",
    "    movq %r12, %rsp",
    "    popq %r12",
    "    popq %r11",
    "    popq %r10",
    "    popq %r9",
    "    popq %r8",
    "    popq %rdi",
    "    popq %rsi",
    "    popq %rdx",
    "    popq %rcx",
    "    popq %rax",
    "    iretq",
    options(att_syntax)
);

pub fn interrupt_stub_address() -> u64 {
    unsafe extern "C" {
        static udev_interrupt_stub: u8;
    }
    core::ptr::addr_of!(udev_interrupt_stub) as u64
}

/// BSP only, interrupts off, no kernel lock: count and EOI. Integer work
/// only, so no FPU state is saved.
#[unsafe(no_mangle)]
pub extern "C" fn udev_interrupt() {
    if OWNED.load(Ordering::Acquire) {
        COUNT.fetch_add(1, Ordering::AcqRel);
    } else {
        ORPHANED.fetch_add(1, Ordering::AcqRel);
    }
    let eoi = EOI.load(Ordering::Acquire);
    if eoi != 0 {
        unsafe { core::ptr::write_volatile(eoi as *mut u32, 0) };
    }
}

/// Before `mmio::freeze`: map and enable the BSP LAPIC for the vector;
/// returns the BSP's APIC id, the MSI destination.
fn prepare_lapic() -> Option<u8> {
    let (low, high): (u32, u32);
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") 0x1bu32, out("eax") low, out("edx") high,
            options(nomem, nostack));
    }
    if core::arch::x86_64::__cpuid(1).edx & (1 << 9) == 0
        || low & (1 << 8) == 0
        || low & (1 << 10) != 0
    {
        return None;
    }
    let physical = ((u64::from(high) << 32) | u64::from(low)) & 0x000f_ffff_ffff_f000;
    let lapic = crate::mmio::map(physical, 4096, crate::mmio::Cache::Uncached).ok()?;
    crate::ap::configure_bsp_lapic_mapping(lapic);
    crate::ap::enable_bsp_lapic();
    let read = |o: u64| unsafe { core::ptr::read_volatile((lapic + o) as *const u32) };
    if read(0x80) & 0xff >= u32::from(VECTOR) {
        return None;
    }
    EOI.store(lapic + 0xb0, Ordering::Release);
    Some((read(0x20) >> 24) as u8)
}

/// The retained DMA region: 12 MiB of contiguous allocator frames tagged
/// `FrameOwner::Delegated(devid)`, taken once at boot when `udev=` names a
/// function and never returned. It lies outside the kernel image, so the
/// owner's mapping never names a kernel-image frame; `DMA_REGION` refuses
/// unless its physical (= bus, in a guest without a vIOMMU) addresses are
/// below 4 GiB. The kernel reaches it through its identity map.
pub const DMA_BYTES: usize = 12 << 20;
const DMA_PAGES: usize = DMA_BYTES / PAGE_SIZE as usize;
const DEVICE_WINDOW: u64 = absd_kernel::layout::USER_REGION_BASE + 0x4000_0000;
const DEVICE_WINDOW_END: u64 = DEVICE_WINDOW + 0x1000_0000;
const _: () = assert!(DEVICE_WINDOW >= absd_kernel::layout::MAX_HEAP_END);
const _: () = assert!(DEVICE_WINDOW_END <= absd_kernel::layout::USER_REGION_END);
const ERROR_UNAVAILABLE: i64 = -19;

/// The kernel image and the pages of the boot information block, each
/// `[start, end)`: no frame of either is ever mapped here.
fn kept_ranges() -> [(u64, u64); 2] {
    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    [
        (
            core::ptr::addr_of!(__kernel_start) as u64,
            core::ptr::addr_of!(__kernel_end) as u64,
        ),
        crate::early_boot::info_pages(),
    ]
}

/// What decides a frame's class here: the kept ranges, and the boot memory
/// map's RAM, none of which is ever a device page.
fn kernel_ranges(kept: &[(u64, u64); 2]) -> absd_kernel::memory::KernelRanges<'_> {
    absd_kernel::memory::KernelRanges {
        kept,
        ram: state().ram.rows(),
    }
}

/// Takes and zeroes the region for the configured function; `None` leaves
/// no frame allocated.
fn allocate_region(frames: &mut FrameAllocator, id: u32) -> Option<u64> {
    let owner = FrameOwner::Delegated(id);
    let base = frames
        .allocate_contiguous(DMA_PAGES, owner)?
        .start_address();
    let end = base + DMA_BYTES as u64;
    if end > 1 << 32 || kept_ranges().iter().any(|r| base < r.1 && end > r.0) {
        for page in 0..DMA_PAGES as u64 {
            let _ = frames.free(Frame(base + page * PAGE_SIZE), owner);
        }
        return None;
    }
    unsafe { core::ptr::write_bytes(base as *mut u8, 0, DMA_BYTES) };
    Some(base)
}

/// Where the function is between owners.
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    /// Never owned, or quiesced and proven: open may grant.
    Free,
    Owned,
    /// The owner ended with clean teardown read-backs; quiesce not begun.
    Released,
    /// The bridge holds the secondary bus in reset until this tick.
    ResetAsserted(u64),
    /// Reset released; configuration is not read before this tick.
    Settling(u64),
    /// A step was unproven: nothing is granted again this boot.
    Refused(policy::SuccessorRefusal),
}

struct State {
    configured: Option<pci::Function>,
    phase: Phase,
    consumer: Option<(u32, absd_kernel::accounting::Consumer)>,
    /// The live generation: the owner's while owned, the next one's after.
    generation: u32,
    /// The function is claimed in `pci` (once per boot).
    claimed: bool,
    /// The containment-at-open record, taken at the first open.
    record: Option<policy::Containment>,
    /// The orphaned-interrupt count when the last owner's teardown ended.
    orphans_at_stop: u64,
    /// The parent bridge while its reset is in progress.
    bridge: Option<pci::Function>,
    evidence: policy::Quiesce,
    knob: policy::TestKnob,
    /// A former owner whose address space still holds device mappings.
    old_space: Option<u32>,
    /// The region mapping `(va, pages)` in the owner, for revocation.
    region_mapping: Option<(u64, u64)>,
    /// The boot memory map's RAM; set with `configured`.
    ram: policy::RamMap,
    /// Base of the delegated region; set with `configured`, never cleared.
    region: u64,
    region_retained: bool,
    owner: Option<u32>,
    bar_size: [u64; 6],
    /// A BAR or the region is attempted at most once, success or not.
    bar_tried: [bool; 6],
    dma_tried: bool,
    pcie_cap: u8,
    msi_cap: u8,
    msi_on: bool,
    destination: Option<u8>,
    /// The boot's own TSC calibration (TSC cycles per 1 ms PIT tick).
    tsc_per_tick: u64,
    /// The MSI-X table and pending array as the capability places them:
    /// their pages are never mapped (`policy::msix_holes`).
    msix_windows: [Option<policy::MsixWindow>; 2],
    /// Each mapped BAR's `(va, pages, holes)` in the owner, for revocation;
    /// hole pages (mask bits) are reserved address space, never mapped.
    bar_mapping: [Option<(u64, u64, u64)>; 6],
    /// The owner's process-table slot while it waits, and the count it
    /// waits to exceed.
    waiter: Option<(usize, u64)>,
}

static mut STATE: State = State {
    configured: None,
    phase: Phase::Free,
    consumer: None,
    generation: policy::FIRST_GENERATION,
    claimed: false,
    record: None,
    orphans_at_stop: 0,
    bridge: None,
    evidence: policy::Quiesce {
        teardown_bus_master_off: false,
        teardown_msi_off: false,
        reset_observed: false,
        restored: false,
        bus_master_off: false,
        interrupts_off: false,
        device_stopped: false,
        no_orphans: false,
        old_mappings_gone: false,
        region_zero: false,
    },
    knob: policy::TestKnob::None,
    old_space: None,
    region_mapping: None,
    ram: policy::RamMap::EMPTY,
    region: 0,
    region_retained: false,
    owner: None,
    bar_size: [0; 6],
    bar_tried: [false; 6],
    dma_tried: false,
    pcie_cap: 0,
    msi_cap: 0,
    msi_on: false,
    destination: None,
    tsc_per_tick: 0,
    msix_windows: [None, None],
    bar_mapping: [None; 6],
    waiter: None,
};

fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

/// Boot-time configuration from the `udev=` word.
pub fn configure(
    word: Option<&[u8]>,
    tsc_per_tick: Option<u64>,
    frames: &mut FrameAllocator,
    boot_info: &[u8],
) {
    if let Some(word) = word {
        // `udev=BB:DD.F` or, for lab fault injection, `udev=BB:DD.F,KNOB`.
        let (word, test) = policy::split_word(word);
        state().tsc_per_tick = tsc_per_tick.unwrap_or(0);
        state().knob = policy::test_knob(test);
        if state().knob != policy::TestKnob::None {
            let _ = writeln!(
                crate::serial::Serial,
                "UDEV TEST KNOB {:?} (lab fault injection)",
                state().knob
            );
        }
        state().configured = policy::parse(word).map(|(bus, device, function)| pci::Function {
            bus,
            device,
            function,
        });
        // The RAM map and the region come first: a function is not offered
        // without both.
        match policy::RamMap::from_boot_info(boot_info) {
            Some(ram) => state().ram = ram,
            None => {
                state().configured = None;
                let _ = writeln!(
                    crate::serial::Serial,
                    "UDEV memory map unusable: no RAM rows, malformed, or more than {} rows; function not offered",
                    policy::MAX_RAM_ROWS
                );
            }
        }
        if let Some(function) = state().configured {
            match allocate_region(frames, devid(function) as u32) {
                Some(base) => {
                    state().region = base;
                    let _ = writeln!(
                        crate::serial::Serial,
                        "UDEV region delegated base={base:#x} bytes={DMA_BYTES:#x} tag=delegated id={:#x} kernel-image=outside",
                        devid(function)
                    );
                }
                None => {
                    state().configured = None;
                    let _ = writeln!(
                        crate::serial::Serial,
                        "UDEV region unavailable: no {DMA_BYTES:#x} contiguous bytes below 4 GiB; function not offered"
                    );
                }
            }
        }
        if state().configured.is_some() {
            state().destination = prepare_lapic();
        }
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV configured={}",
            if state().configured.is_some() {
                "yes"
            } else {
                "malformed"
            }
        );
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV msi-vector={:#x} lapic={}",
            VECTOR,
            if state().destination.is_some() {
                "ready"
            } else {
                "unavailable"
            }
        );
    }
}

fn devid(f: pci::Function) -> u64 {
    (u64::from(f.bus) << 8) | (u64::from(f.device) << 3) | u64::from(f.function)
}

fn capability(function: pci::Function, id: u32) -> u8 {
    let mut pos = (pci::read32(function, 0x34) & 0xfc) as u8;
    for _ in 0..48 {
        if pos < 0x40 {
            return 0;
        }
        let header = pci::read32(function, pos);
        if header & 0xff == id {
            return pos;
        }
        pos = ((header >> 8) & 0xfc) as u8;
    }
    0
}

struct Config(pci::Function);

impl absd_kernel::pci_interrupt::ConfigSpace for Config {
    fn read32(&mut self, offset: u8) -> u32 {
        pci::read32(self.0, offset)
    }
}

/// ABSD's VM-environment check (as RTL8125's): detected, not verified.
fn envelope() -> Option<absd_kernel::dma_policy::VmEnvelopeObserved> {
    rtl8125_pci::containment(&rtl8125_pci::Envelope::probe(
        pci::host_bridge_id(),
        crate::bind::dev_vm_word(),
    ))
    .ok()
}

/// Clears any inherited MSI and MSI-X enable (MSI-X also function-masked),
/// reads both back through the checked capability walk, and records the
/// MSI capability and where the MSI-X table and pending array lie, whose
/// pages `map_bar` then never maps (owner writes there would choose message
/// addresses the kernel never set).
fn interrupts_quiet(function: pci::Function) -> Result<(), &'static str> {
    use absd_kernel::pci_interrupt::discover;
    let st = state();
    let caps = discover(&mut Config(function)).map_err(|_| "capability list malformed")?;
    if let Some(msi) = caps.msi {
        let header = pci::read32(function, msi.capability);
        pci::write32(function, msi.capability, header & !(1 << 16));
        st.msi_cap = msi.capability;
    }
    if let Some(msix) = caps.msix {
        let header = pci::read32(function, msix.capability);
        // Enable (bit 15 of control) off, Function Mask (bit 14) on.
        pci::write32(function, msix.capability, (header & !(1 << 31)) | (1 << 30));
        st.msix_windows = policy::msix_windows(&msix);
    }
    let after = discover(&mut Config(function)).map_err(|_| "capability list malformed")?;
    if after.msi.is_some_and(|m| m.enabled) {
        return Err("MSI enable stuck");
    }
    if after.msix.is_some_and(|m| m.enabled) {
        return Err("MSI-X enable stuck");
    }
    Ok(())
}

/// Owner's exit, before its address space is destroyed: the device stops
/// mastering first.
pub fn process_exit(pid: u32) {
    if state().owner == Some(pid) {
        stop("exit", false);
    }
}

/// After `vm::destroy`: a former owner's BAR and region mappings went with
/// its address space. Until then no successor is admitted.
pub fn address_space_gone(pid: u32) {
    if state().old_space == Some(pid) {
        state().old_space = None;
    }
}

/// Ends ownership: bus mastering cleared and read back, MSI off and read
/// back, the generation ended. The read-backs decide whether the function
/// can be quiesced for a successor or is refused for the rest of the boot.
fn stop(why: &str, revoke: bool) {
    let st = state();
    let (Some(pid), Some(function)) = (st.owner, st.configured) else {
        return;
    };
    // 1. No DMA after this point.
    // Through the one stop authority (a user driver's device is never a
    // contain target: with no enforcement the bit is the fence).
    if st.knob != policy::TestKnob::BusMasterStuck {
        crate::contain::fence(absd_kernel::stop_authority::Path::UdevStop, function, false);
    }
    let bme = pci::bus_master(function);
    if bme {
        // Unproven for any successor (latched below), but never left on.
        crate::contain::fence(absd_kernel::stop_authority::Path::UdevStop, function, false);
    }
    // 2. No message after this point; the vector has no owner.
    msi_disable(function);
    let msi = st.msi_cap != 0 && pci::read32(function, st.msi_cap) & (1 << 16) != 0;
    OWNED.store(false, Ordering::Release);
    st.waiter = None;
    st.owner = None;
    // 3. Exit: the caller destroys the address space (BAR, region mappings)
    //    next and reports it (`address_space_gone`). Last-handle close or
    //    relinquish: the process lives on, so revoke its BAR and region
    //    mappings now; any later touch page-faults.
    let mapped: u64 = st
        .bar_mapping
        .iter()
        .flatten()
        .map(|m| policy::mapped_pages(m.1, m.2))
        .sum::<u64>()
        + st.region_mapping.map_or(0, |m| m.1);
    let revoked = if !revoke {
        0
    } else if st.knob == policy::TestKnob::KeepMapping {
        unsafe { revoke_bars(pid) }
    } else {
        unsafe { revoke_bars(pid) + revoke_region(pid) }
    };
    st.old_space = if revoke && revoked == mapped {
        None
    } else {
        Some(pid)
    };
    // The records end with the ownership: what an exit leaves mapped is
    // the dying address space's, tracked by `old_space` alone.
    st.bar_mapping = [None; 6];
    st.region_mapping = None;
    // 4. The generation ends with its owner: its handles name nothing now.
    //    Any interrupt the function raises from here on is evidence.
    st.orphans_at_stop = ORPHANED.load(Ordering::Acquire);
    let ended = st.generation;
    st.evidence = policy::Quiesce {
        teardown_bus_master_off: !bme,
        teardown_msi_off: !msi,
        ..Default::default()
    };
    st.phase = match policy::next_generation(ended) {
        None => Phase::Refused(policy::SuccessorRefusal::Generations),
        Some(next) => {
            st.generation = next;
            if bme {
                Phase::Refused(policy::SuccessorRefusal::TeardownBusMaster)
            } else if msi {
                Phase::Refused(policy::SuccessorRefusal::TeardownMsi)
            } else {
                Phase::Released
            }
        }
    };
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV owner {why} pid={} step1 bus-master={} step2 msi-enabled={} interrupts={} orphaned={} step3 {} pages={} tlb={} generation={ended} ended",
        pid,
        if bme { "STILL-ON" } else { "off" },
        if msi { "STILL-ON" } else { "off" },
        COUNT.load(Ordering::Acquire),
        ORPHANED.load(Ordering::Acquire),
        if revoke {
            "bar-revoked"
        } else {
            "mappings-next"
        },
        revoked,
        if revoke {
            "flushed"
        } else {
            "with-address-space"
        },
    );
    if let Phase::Refused(refusal) = st.phase {
        report_refusal(refusal);
    }
}

fn report_refusal(refusal: policy::SuccessorRefusal) {
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV successor refused: {refusal:?} (latched for this boot)"
    );
}

/// Unmaps every BAR page mapped for `pid` and flushes each TLB entry. Runs
/// in the owner's own close call (its address space is the active one; the
/// process stays on the one CPU it was placed on: the BSP in an ordinary
/// boot, an AP in native-app mode; either way only that CPU caches it).
unsafe fn revoke_bars(pid: u32) -> u64 {
    let st = state();
    let Some(process) = unsafe { table() }
        .entries
        .iter_mut()
        .find(|p| p.pid as u32 == pid)
    else {
        return 0;
    };
    let mut pages = 0;
    for slot in st.bar_mapping.iter_mut() {
        if let Some((va, count, holes)) = slot.take() {
            for page in (0..count).filter(|page| !policy::is_hole(holes, *page)) {
                let address = va + page * PAGE_SIZE;
                if unsafe { vm::unmap_foreign_page(&mut process.address_space, address) }.is_ok() {
                    crate::invalidate_page(address);
                    pages += 1;
                }
            }
        }
    }
    pages
}

/// As `revoke_bars`, for the DMA region mapping: a process that gave the
/// function up must not see the memory a successor's device will use.
unsafe fn revoke_region(pid: u32) -> u64 {
    let st = state();
    let Some(process) = unsafe { table() }
        .entries
        .iter_mut()
        .find(|p| p.pid as u32 == pid)
    else {
        return 0;
    };
    let mut pages = 0;
    if let Some((va, count)) = st.region_mapping.take() {
        for page in 0..count {
            let address = va + page * PAGE_SIZE;
            if unsafe { vm::unmap_foreign_page(&mut process.address_space, address) }.is_ok() {
                crate::invalidate_page(address);
                pages += 1;
            }
        }
    }
    pages
}

fn read_bars(function: pci::Function) -> [u32; 6] {
    core::array::from_fn(|index| pci::read32(function, 0x10 + 4 * index as u8))
}

/// The bridge above `function` whose secondary bus reset reaches this
/// function and nothing else.
fn parent_bridge(function: pci::Function) -> Result<pci::Function, policy::SuccessorRefusal> {
    let mut search = policy::BridgeSearch::new((function.bus, function.device, function.function));
    pci::each(|candidate| {
        search.visit(
            (candidate.bus, candidate.device, candidate.function),
            pci::read32(candidate, 0x0c),
            pci::read32(candidate, 0x18),
        );
    });
    let (bridge, peer) = search.conflict();
    let (bus, device, function) = search.finish().inspect_err(|_| {
        crate::serial::hardware_notice(format_args!(
            "Device {:02x}:{:02x}.{} has no verified private reset. Restart withheld.\n",
            function.bus, function.device, function.function
        ));
        if let Some((b, d, f)) = bridge {
            crate::serial::hardware_notice(format_args!(
                "Bridge {b:02x}:{d:02x}.{f} may reset other devices. Left unchanged.\n"
            ));
        }
        if let Some((b, d, f)) = peer {
            crate::serial::hardware_notice(format_args!(
                "Device {b:02x}:{d:02x}.{f} shares this bus.\n"
            ));
        }
    })?;
    Ok(pci::Function {
        bus,
        device,
        function,
    })
}

/// The function's configuration as the containment record holds it.
fn read_containment(function: pci::Function) -> policy::Containment {
    let cap = state().pcie_cap;
    policy::Containment {
        command: pci::command(function),
        bars: read_bars(function),
        // `cap` is the device's own pointer: no register is computed from
        // it without `config_register`, which cannot leave the space.
        pcie: policy::PCIE_CONTROL.map(|offset| {
            policy::config_register(cap, offset)
                .map_or(0, |register| pci::read32(function, register) as u16)
        }),
    }
}

/// Quiesce step 1: find the bridge, make the reset observable, assert it.
fn quiesce_begin(function: pci::Function, now: u64) -> Phase {
    let st = state();
    let bridge = match parent_bridge(function) {
        Ok(bridge) => bridge,
        Err(refusal) => return Phase::Refused(refusal),
    };
    let Some(record) = st.record else {
        return Phase::Refused(policy::SuccessorRefusal::WitnessUnarmed);
    };
    // No reset is started for a device the kernel cannot then stop.
    if policy::helper_for(pci::read32(function, 0)).is_none()
        || policy::helper_ports(&record).is_none()
    {
        return Phase::Refused(policy::SuccessorRefusal::NoHelper);
    }
    // Decode on (the guarded writer cannot set bus mastering), so that a
    // reset reaching the function is visible as decode and BARs ending.
    pci::enable_memory(function);
    if !policy::reset_witness_armed(pci::command(function), &read_bars(function), &record) {
        return Phase::Refused(policy::SuccessorRefusal::WitnessUnarmed);
    }
    st.bridge = Some(bridge);
    // Discard Timer Status (bit 26) is write-one-to-clear: written zero.
    let control = pci::read32(bridge, policy::BRIDGE_CONTROL) & !(1 << 26);
    if st.knob != policy::TestKnob::NoReset {
        pci::write32(
            bridge,
            policy::BRIDGE_CONTROL,
            control | policy::BRIDGE_BUS_RESET,
        );
    }
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV quiesce step1 bridge={:02x}:{:02x}.{} secondary-bus-reset={} tick={now}",
        bridge.bus,
        bridge.device,
        bridge.function,
        if pci::read32(bridge, policy::BRIDGE_CONTROL) & policy::BRIDGE_BUS_RESET != 0 {
            "asserted"
        } else {
            "NOT-ASSERTED"
        },
    );
    Phase::ResetAsserted(now + policy::RESET_ASSERT_TICKS)
}

/// Quiesce step 2: release the reset and read the bridge back.
fn quiesce_release(now: u64) -> Phase {
    let st = state();
    let Some(bridge) = st.bridge else {
        return Phase::Refused(policy::SuccessorRefusal::NoBridge);
    };
    let control = pci::read32(bridge, policy::BRIDGE_CONTROL) & !(1 << 26);
    if st.knob != policy::TestKnob::NoReset {
        pci::write32(
            bridge,
            policy::BRIDGE_CONTROL,
            control & !policy::BRIDGE_BUS_RESET,
        );
    }
    if pci::read32(bridge, policy::BRIDGE_CONTROL) & policy::BRIDGE_BUS_RESET != 0 {
        return Phase::Refused(policy::SuccessorRefusal::BridgeControl);
    }
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV quiesce step2 secondary-bus-reset=released tick={now}"
    );
    Phase::Settling(now + policy::RESET_SETTLE_TICKS)
}

/// Writes the containment-at-open record back: BARs first (decode is off
/// after a reset), the three PCIe control words, the command word last.
fn restore_containment(function: pci::Function, record: &policy::Containment) {
    let st = state();
    for (index, bar) in record.bars.iter().enumerate() {
        pci::write32(function, 0x10 + 4 * index as u8, *bar);
    }
    for (word, offset) in record.pcie.iter().zip(policy::PCIE_CONTROL) {
        if let Some(register) = policy::config_register(st.pcie_cap, offset) {
            pci::write32(function, register, u32::from(*word));
        }
    }
    pci::write32(function, 0x04, u32::from(record.command));
}

/// The helper's register access: the function's own I/O BAR, which mirrors
/// the first 256 register bytes, so the kernel maps no BAR an owner maps.
/// Port access is not bound to a CPU: the quiesce uses it from the BSP
/// scheduler pass, an open from whichever CPU runs the opener's call (an
/// AP in native-app mode). Delays spin on the boot's TSC calibration and
/// refuse without one, so every wait of the stop sequence is bounded.
struct Ports {
    base: u16,
    tsc_per_tick: u64,
    /// An access outside the window was asked for: nothing was done.
    stray: bool,
}

impl Ports {
    fn port(&mut self, offset: u32, width: u32) -> Option<u16> {
        if offset + width > policy::HELPER_WINDOW {
            self.stray = true;
            return None;
        }
        Some(self.base + offset as u16)
    }
}

impl absd_kernel::rtl8125::Io for Ports {
    fn read8(&mut self, offset: u32) -> u8 {
        let Some(port) = self.port(offset, 1) else {
            return u8::MAX;
        };
        let value: u8;
        unsafe {
            core::arch::asm!("in al, dx", in("dx") port, out("al") value,
                options(nomem, nostack, preserves_flags));
        }
        value
    }
    fn read16(&mut self, offset: u32) -> u16 {
        let Some(port) = self.port(offset, 2) else {
            return u16::MAX;
        };
        let value: u16;
        unsafe {
            core::arch::asm!("in ax, dx", in("dx") port, out("ax") value,
                options(nomem, nostack, preserves_flags));
        }
        value
    }
    fn read32(&mut self, offset: u32) -> u32 {
        let Some(port) = self.port(offset, 4) else {
            return u32::MAX;
        };
        let value: u32;
        unsafe {
            core::arch::asm!("in eax, dx", in("dx") port, out("eax") value,
                options(nomem, nostack, preserves_flags));
        }
        value
    }
    fn write8(&mut self, offset: u32, value: u8) {
        if let Some(port) = self.port(offset, 1) {
            unsafe {
                core::arch::asm!("out dx, al", in("dx") port, in("al") value,
                    options(nomem, nostack, preserves_flags));
            }
        }
    }
    fn write16(&mut self, offset: u32, value: u16) {
        if let Some(port) = self.port(offset, 2) {
            unsafe {
                core::arch::asm!("out dx, ax", in("dx") port, in("ax") value,
                    options(nomem, nostack, preserves_flags));
            }
        }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        if let Some(port) = self.port(offset, 4) {
            unsafe {
                core::arch::asm!("out dx, eax", in("dx") port, in("eax") value,
                    options(nomem, nostack, preserves_flags));
            }
        }
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        if self.tsc_per_tick == 0 || milliseconds > 2_000 {
            return false;
        }
        let end = unsafe { core::arch::x86_64::_rdtsc() }
            .wrapping_add(u64::from(milliseconds) * self.tsc_per_tick);
        while (end.wrapping_sub(unsafe { core::arch::x86_64::_rdtsc() }) as i64) > 0 {
            core::hint::spin_loop();
        }
        true
    }
}

/// The trusted per-device helper (quiesce step 5, and every open): stops
/// the device with kernel code that owes nothing to the old driver and
/// reads the stop back from the device. `Ok(false)`: the stop was not read
/// back. `quiescing` is false at open, where no fault-injection knob
/// applies. What is proven is `policy::Rtl8125Readback`, no more.
fn helper_stop(
    function: pci::Function,
    record: &policy::Containment,
    quiescing: bool,
) -> Result<bool, policy::SuccessorRefusal> {
    use absd_kernel::rtl8125::{self, Io as _};
    let Some(policy::Helper::Rtl8125) = policy::helper_for(pci::read32(function, 0)) else {
        return Err(policy::SuccessorRefusal::NoHelper);
    };
    let place = if quiescing { "quiesce step5" } else { "open" };
    let Some(base) = policy::helper_ports(record) else {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV {place} helper=rtl8125 unavailable cause=no-io-window (I/O decode off at the first open, or BAR 0 is not an I/O BAR at 0x1000..=0xff00)"
        );
        return Err(policy::SuccessorRefusal::NoHelper);
    };
    let mut io = Ports {
        base,
        tsc_per_tick: state().tsc_per_tick,
        stray: false,
    };
    // Only the chip the release sequence was written for; after any error
    // nothing more is written.
    let txcfg = io.read32(rtl8125::TXCFG);
    let before = (io.read8(rtl8125::CMD), io.read32(rtl8125::IMR));
    let stop = if quiescing && state().knob == policy::TestKnob::NoHelper {
        Ok(rtl8125::Waits::default())
    } else {
        rtl8125::chip(txcfg)
            .and_then(|_| rtl8125::quiesce(&mut io))
            .inspect(|_| {
                // The rest of the window a former owner could have set.
                for register in policy::RTL8125_CLEARED {
                    io.write32(register, 0);
                }
                let loopback = io.read32(rtl8125::TXCFG);
                io.write32(rtl8125::TXCFG, loopback & !policy::RTL8125_TX_LOOPBACK);
                let pending = io.read32(rtl8125::ISR);
                io.write32(rtl8125::ISR, pending);
            })
    };
    let read = policy::Rtl8125Readback {
        command: io.read8(rtl8125::CMD),
        mask: io.read32(rtl8125::IMR),
        status: io.read32(rtl8125::ISR),
        rings: policy::RTL8125_RINGS.map(|ring| io.read32(ring)),
        cleared: policy::RTL8125_CLEARED.map(|register| io.read32(register)),
        rxcfg: io.read32(rtl8125::RXCFG),
        txcfg: io.read32(rtl8125::TXCFG),
    };
    // Why a stop is not read back, in words: the first two (and a missing
    // I/O window, above) are no fault of any owner.
    let cause = match stop {
        Err(rtl8125::Error::UnsupportedRevision(_)) => "not-the-8125B-revision",
        Err(rtl8125::Error::TimerUnavailable) => "no-tsc-calibration",
        Err(_) => "stop-sequence-failed",
        Ok(_) if io.stray => "access-outside-the-window",
        Ok(_) if !policy::device_stopped(&read) => "read-back-not-stopped",
        Ok(_) => "none",
    };
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV {place} helper=rtl8125 ports={base:#06x} found cmd={:#04x} imr={:#010x} stop={stop:?} read-back cmd={:#04x} imr={:#010x} isr={:#010x} rings={:08x?} cleared={:08x?} rxcfg={:#010x} txcfg={:#010x} cause={cause}",
        before.0,
        before.1,
        read.command,
        read.mask,
        read.status,
        read.rings,
        read.cleared,
        read.rxcfg,
        read.txcfg,
    );
    Ok(stop.is_ok() && !io.stray && policy::device_stopped(&read))
}

fn region_is_zero() -> bool {
    let words = state().region as *const u64;
    (0..DMA_BYTES / 8).all(|index| unsafe { core::ptr::read_volatile(words.add(index)) } == 0)
}

/// Quiesce step 3: every read-back, the zeroing, and the one gate.
fn quiesce_finish(function: pci::Function, now: u64) -> Phase {
    use absd_kernel::pci_interrupt::discover;
    let st = state();
    let Some(record) = st.record else {
        return Phase::Refused(policy::SuccessorRefusal::WitnessUnarmed);
    };
    let (command, bars) = (pci::command(function), read_bars(function));
    st.evidence.reset_observed = policy::reset_observed(command, &bars, &record);
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV quiesce step3 reset-observed={} command={command:#06x} bars={bars:08x?} tick={now}",
        if st.evidence.reset_observed {
            "yes"
        } else {
            "NO"
        },
    );
    if !st.evidence.reset_observed {
        // Nothing is restored into a function that was not seen reset.
        return Phase::Refused(policy::SuccessorRefusal::ResetNotObserved);
    }
    restore_containment(function, &record);
    let found = read_containment(function);
    st.evidence.restored = policy::restored(&found, &record);
    st.evidence.bus_master_off = !pci::bus_master(function);
    st.evidence.interrupts_off = discover(&mut Config(function)).is_ok_and(|caps| {
        !caps.msi.is_some_and(|m| m.enabled) && !caps.msix.is_some_and(|m| m.enabled)
    });
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV quiesce step4 restored={} command={:#06x} bars={:08x?} pcie={:04x?} bus-master={} interrupts={}",
        if st.evidence.restored { "yes" } else { "NO" },
        found.command,
        found.bars,
        found.pcie,
        if st.evidence.bus_master_off {
            "off"
        } else {
            "ON"
        },
        if st.evidence.interrupts_off {
            "off"
        } else {
            "ON"
        },
    );
    // The device itself, only once its configuration is as recorded and it
    // cannot master: the helper needs the recorded I/O window.
    if st.evidence.restored && st.evidence.bus_master_off {
        match helper_stop(function, &record, true) {
            Ok(stopped) => st.evidence.device_stopped = stopped,
            Err(refusal) => return Phase::Refused(refusal),
        }
    }
    // Bus mastering has been off since teardown, so the function had no
    // way to raise a message: one that arrived anyway is unexplained.
    st.evidence.no_orphans = ORPHANED.load(Ordering::Acquire) == st.orphans_at_stop;
    st.evidence.old_mappings_gone = st.old_space.is_none();
    // The region is written only once the device cannot write it and no
    // former owner can read it.
    if let Err(refusal) = policy::may_zero(&st.evidence) {
        return Phase::Refused(refusal);
    }
    unsafe { core::ptr::write_bytes(st.region as *mut u8, 0, DMA_BYTES) };
    st.evidence.region_zero = region_is_zero();
    // Still off, and still silent, after the region was written.
    st.evidence.bus_master_off = !pci::bus_master(function);
    st.evidence.no_orphans = ORPHANED.load(Ordering::Acquire) == st.orphans_at_stop;
    match policy::admit_successor(&st.evidence) {
        Ok(()) => {
            let _ = writeln!(
                crate::serial::Serial,
                "UDEV quiesce ok step6 device=stopped orphaned-since-teardown=0 old-mappings=gone region-zeroed bytes={DMA_BYTES:#x} read-back=zero bus-master=off next-generation={} grantable",
                st.generation
            );
            st.consumer = None;
            Phase::Free
        }
        Err(refusal) => Phase::Refused(refusal),
    }
}

/// BSP scheduler pass: advances the quiesce of a function whose owner
/// ended. No owner call takes part in it.
fn quiesce_progress() {
    let st = state();
    let Some(function) = st.configured else {
        return;
    };
    let now = crate::sched::now();
    st.phase = match st.phase {
        Phase::Released => quiesce_begin(function, now),
        Phase::ResetAsserted(until) if now >= until => quiesce_release(now),
        Phase::Settling(until) if now >= until => quiesce_finish(function, now),
        _ => return,
    };
    if let Phase::Refused(refusal) = st.phase {
        report_refusal(refusal);
    }
}

pub(super) fn accounting_consumer() -> Option<(u64, absd_kernel::accounting::Consumer, u64)> {
    use absd_abi::status::{DEVICE_REFUSED, QUIESCE_DEVICE, REMOVE_MAPPINGS};
    let st = state();
    let (issue, consumer) = st.consumer?;
    let blocker = match st.phase {
        Phase::Free => return None,
        Phase::Owned => 0,
        Phase::Refused(_) => DEVICE_REFUSED,
        _ if st.old_space.is_some() => REMOVE_MAPPINGS,
        _ => QUIESCE_DEVICE,
    };
    Some((u64::from(issue), consumer, blocker))
}

static mut HANDLES: u32 = 0;

/// Whether a handle minted in `generation` still names the function.
fn live(generation: u32) -> bool {
    policy::handle_current(generation, state().generation, state().owner.is_some())
}

/// A duplicate of the owner's handle (non-transferable, so in-process). A
/// handle of an ended generation counts for nothing.
pub fn retain(generation: u32) {
    if live(generation) {
        unsafe { HANDLES += 1 };
    }
}

/// The last handle closed ends ownership as exit does. Closing a handle of
/// an ended generation never touches the live owner.
pub fn release(generation: u32) {
    if !live(generation) {
        return;
    }
    unsafe {
        HANDLES = HANDLES.saturating_sub(1);
        if HANDLES == 0 {
            stop("handle-closed", true);
        }
    }
}

unsafe fn put_pair(current: usize, out: u64, a: u64, b: u64) -> bool {
    let space = unsafe { table() }.entries[current].address_space;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&a.to_le_bytes());
    bytes[8..].copy_from_slice(&b.to_le_bytes());
    unsafe { copy_to_user(&space, out, &bytes) }.is_ok()
}

unsafe fn put_triple(current: usize, out: u64, a: u64, b: u64, c: u64) -> bool {
    let space = unsafe { table() }.entries[current].address_space;
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&a.to_le_bytes());
    bytes[8..16].copy_from_slice(&b.to_le_bytes());
    bytes[16..].copy_from_slice(&c.to_le_bytes());
    unsafe { copy_to_user(&space, out, &bytes) }.is_ok()
}

/// Maps `pages` device or region pages at a fresh run in the device window,
/// all or none, except the pages in `holes` (bit k = page k), which stay
/// unmapped so a touch faults. A run is never placed over a recorded BAR
/// mapping, so no later mapping can fill a hole.
unsafe fn map_run(
    current: usize,
    pages: u64,
    holes: u64,
    base_phys: impl Fn(u64) -> u64,
    class: vm::Foreign,
) -> Result<u64, i64> {
    let reserved = state().bar_mapping;
    let process = &mut unsafe { table() }.entries[current];
    let pid = process.pid as u32;
    let mut from = DEVICE_WINDOW;
    let va = loop {
        let va = unsafe {
            vm::find_unmapped_run(&process.address_space, from, DEVICE_WINDOW_END, pages)
        }
        .ok_or(ERROR_NO_MEMORY)?;
        let end = va + pages * PAGE_SIZE;
        match reserved
            .iter()
            .flatten()
            .find(|(at, count, _)| va < at + count * PAGE_SIZE && *at < end)
        {
            Some((at, count, _)) => from = at + count * PAGE_SIZE,
            None => break va,
        }
    };
    let frames = unsafe { vm::frames() };
    let space = &mut process.address_space;
    let kept = kept_ranges();
    policy::map_all_or_none(
        space,
        pages,
        |space, page| {
            if policy::is_hole(holes, page) {
                return Ok(());
            }
            unsafe {
                vm::map_foreign_page(
                    frames,
                    space,
                    pid,
                    va + page * PAGE_SIZE,
                    base_phys(page),
                    class,
                    &kernel_ranges(&kept),
                )
            }
            .map_err(|_| ERROR_NO_MEMORY)
        },
        |space, page| {
            if policy::is_hole(holes, page) {
                return;
            }
            let address = va + page * PAGE_SIZE;
            if unsafe { vm::unmap_foreign_page(space, address) }.is_ok() {
                crate::invalidate_page(address);
            }
        },
    )?;
    // Every leaf of the owner, after the change: none names a kernel frame.
    debug_assert!(
        unsafe { vm::check_user_frames(frames, space, pid, &kernel_ranges(&kept)) }.is_ok()
    );
    Ok(va)
}

/// The caller's handle, with `right`, naming the open function in its live
/// generation; returns that generation. A handle whose generation ended
/// (its owner exited, closed or relinquished) is refused as stale.
unsafe fn require(current: usize, handle: u64, right: u32) -> Result<u32, i64> {
    let found = unsafe { table() }.entries[current]
        .handles
        .lookup(handle)
        .map_err(|e| unsafe { handle_error(e) })?;
    let Object::Udev(generation) = found.object else {
        return Err(unsafe { handle_error(HandleError::Invalid) });
    };
    found
        .require(right)
        .map_err(|e| unsafe { handle_error(e) })?;
    if !live(generation) {
        return Err(ERROR_STALE);
    }
    Ok(generation)
}

unsafe fn open(current: usize, a: u64, b: u64, c: u64, function: pci::Function) -> i64 {
    let st = state();
    if a != devid(function) || b != 0 || c != 0 {
        return ERROR_INVALID;
    }
    match st.phase {
        Phase::Free => {}
        // Owned, or the kernel is still quiescing it: try again later.
        Phase::Owned | Phase::Released | Phase::ResetAsserted(_) | Phase::Settling(_) => {
            return ERROR_AGAIN;
        }
        Phase::Refused(_) => return ERROR_UNAVAILABLE,
    }
    let process = &unsafe { table() }.entries[current];
    let (pid, program) = (process.pid as u32, process.program as u64);
    let consumer = absd_kernel::accounting::Consumer::capture(process, current);
    if let Err(refusal) = policy::admit_open(
        program,
        pci::read32(function, 0),
        pci::read32(function, 0x08),
        pci::read32(function, 0x0c),
    ) {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV open refused: {refusal:?} pid={pid}"
        );
        return if refusal == policy::OpenRefusal::Program {
            ERROR_RIGHTS
        } else {
            ERROR_UNAVAILABLE
        };
    }
    // Outside the KVM/q35 envelope nothing is granted at all: the owner
    // could reach configuration through device MMIO (rtw88's DBI window is
    // one such route), so the config allow-list is no boundary there.
    if envelope().is_none() {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV open refused: outside the KVM/q35 envelope pid={pid}"
        );
        return ERROR_RIGHTS;
    }
    if !st.claimed {
        if pci::claim(function, "udev").is_err() {
            return ERROR_RIGHTS;
        }
        st.claimed = true;
    }
    // Nothing reaches memory before the arm: clear what firmware left on.
    pci::disable_dma(function);
    if let Err(refusal) = policy::bus_master_clear(pci::command(function)) {
        let _ = writeln!(crate::serial::Serial, "UDEV open refused: {refusal:?}");
        // Claimed and refused: never retried this boot.
        st.phase = Phase::Refused(policy::SuccessorRefusal::BusMasterOn);
        return ERROR_IO;
    }
    // No message may leave with an address the kernel did not choose.
    if let Err(why) = interrupts_quiet(function) {
        let _ = writeln!(crate::serial::Serial, "UDEV open refused: {why}");
        st.phase = Phase::Refused(policy::SuccessorRefusal::InterruptsOn);
        return ERROR_IO;
    }
    let handle = match unsafe { table() }.entries[current]
        .handles
        .insert(Object::Udev(st.generation), RIGHT_READ | RIGHT_WRITE)
    {
        Ok(h) => h,
        Err(e) => return unsafe { handle_error(e) },
    };
    st.phase = Phase::Owned;
    st.owner = Some(pid);
    unsafe { HANDLES = 1 };
    // Nothing of a former owner carries over.
    st.bar_tried = [false; 6];
    st.bar_mapping = [None; 6];
    st.dma_tried = false;
    st.msi_on = false;
    st.waiter = None;
    COUNT.store(0, Ordering::Release);
    // Size every memory BAR now, before any bus mastering is armed.
    let mut index = 0u8;
    while index < 6 {
        let low = pci::read32(function, 0x10 + 4 * index);
        let wide = low & 1 == 0 && (low >> 1) & 3 == 2;
        if let Ok(size) = pci::memory_bar_size(function, index) {
            st.bar_size[index as usize] = size;
        }
        index += if wide { 2 } else { 1 };
    }
    pci::enable_memory(function);
    // A capability the device places where its registers would not fit is
    // treated as absent: nothing is read, written or allowed through it.
    st.pcie_cap = policy::pcie_capability(capability(function, 0x10));
    // The first open records the containment state; every later open must
    // find exactly that state again (the quiesce restored it).
    let found = read_containment(function);
    let record = *st.record.get_or_insert(found);
    if !policy::restored(&found, &record) {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV open refused: configuration is not the containment-at-open record"
        );
        stop("open-refused", true);
        st.phase = Phase::Refused(policy::SuccessorRefusal::RestoreMismatch);
        return ERROR_IO;
    }
    // A device the kernel can stop is read back stopped before any owner,
    // the first of a boot included, can have bus mastering armed over it:
    // no host reset stops this MAC, so what the previous boot's last owner
    // left running is still running. A function with no helper is opened
    // as before (#218): its inherited device state is not examined.
    if policy::helper_for(pci::read32(function, 0)).is_some()
        && !matches!(helper_stop(function, &record, false), Ok(true))
    {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV open refused: the device was not read back stopped (cause on the helper line above)"
        );
        stop("open-refused", true);
        st.phase = Phase::Refused(policy::SuccessorRefusal::DeviceNotStopped);
        return ERROR_IO;
    }
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV open pci={:02x}:{:02x}.{} id={:08x} pid={} command={:#06x} pcie-cap={:#x} msi-cap={:#x} handle={} generation={}",
        function.bus,
        function.device,
        function.function,
        pci::read32(function, 0),
        pid,
        pci::command(function),
        st.pcie_cap,
        st.msi_cap,
        handle,
        st.generation
    );
    st.consumer = Some((st.generation, consumer));
    handle as i64
}

pub(super) unsafe fn call(current: usize, number: u64, a: u64, b: u64, c: u64) -> i64 {
    let st = state();
    let Some(function) = st.configured else {
        return ERROR_NOT_IMPLEMENTED;
    };
    if number == OPEN {
        return unsafe { open(current, a, b, c, function) };
    }
    let write = match number {
        CONFIG => (b >> 24) & 0xff != 0,
        _ => true,
    };
    if let Err(e) = unsafe { require(current, a, if write { RIGHT_WRITE } else { RIGHT_READ }) } {
        return e;
    }
    if st.owner != Some(unsafe { table() }.entries[current].pid as u32) {
        return ERROR_RIGHTS;
    }
    match number {
        MAP_BAR => {
            // `b`: BAR index, plus MAP_PARTIAL for a map that leaves the
            // MSI-X pages out; then `c` holds the owner's needed-page mask
            // on entry and receives `{va, length, holes}`.
            let Some((index, partial)) = policy::map_bar_request(b) else {
                return ERROR_INVALID;
            };
            if st.bar_tried[index] || st.bar_size[index] == 0 {
                return ERROR_INVALID;
            }
            let size = st.bar_size[index];
            let Ok(base) = pci::memory_bar(function, index as u8) else {
                return ERROR_INVALID;
            };
            let needed = if partial {
                let space = unsafe { table() }.entries[current].address_space;
                let mut word = [0u8; 8];
                if unsafe { copy_from_user(&space, c, &mut word) }.is_err() {
                    return ERROR_FAULT;
                }
                u64::from_le_bytes(word)
            } else {
                0
            };
            // Exactly the BAR (admitted before any hole is computed) and
            // never an MSI-X page: a whole map of a BAR holding one is
            // refused; a partial map leaves those pages out.
            let Some(holes) =
                policy::bar_map_plan(base, size, index as u8, st.msix_windows, partial, needed)
            else {
                return ERROR_INVALID;
            };
            // Never RAM the kernel tracks, MMIO it maps itself (the LAPIC
            // page included), the boot information block, or any RAM of
            // the boot memory map (a boot module or RAM beyond the tracked
            // span is the kernel's too).
            if crate::whole_ram::overlaps_direct_map(base, base + size)
                || crate::mmio::overlaps(base, base + size)
                || crate::early_boot::overlaps(base, base + size)
                || st.ram.overlaps(base, base + size)
                || base < unsafe { vm::frames() }.tracked_limit()
            {
                return ERROR_INVALID;
            }
            st.bar_tried[index] = true;
            let pages = size / PAGE_SIZE;
            let device = vm::Foreign::Device;
            let va =
                match unsafe { map_run(current, pages, holes, |p| base + p * PAGE_SIZE, device) } {
                    Ok(va) => va,
                    Err(e) => return e,
                };
            st.bar_mapping[index] = Some((va, pages, holes));
            let _ = writeln!(
                crate::serial::Serial,
                "UDEV bar{} mapped bytes={:#x} uncached msix-holes={:#x}",
                index,
                size,
                holes
            );
            let written = if partial {
                unsafe { put_triple(current, c, va, size, holes) }
            } else {
                unsafe { put_pair(current, c, va, size) }
            };
            if written { 0 } else { ERROR_FAULT }
        }
        DMA_REGION => {
            if st.dma_tried {
                return ERROR_AGAIN;
            }
            if b == 0 || b > DMA_BYTES as u64 {
                return ERROR_INVALID;
            }
            let region = st.region;
            if region == 0 || region + DMA_BYTES as u64 > 1 << 32 {
                return ERROR_UNAVAILABLE;
            }
            let observed = match envelope() {
                Some(observed) => observed,
                None => {
                    let _ = writeln!(
                        crate::serial::Serial,
                        "UDEV dma refused: outside the KVM/q35 envelope"
                    );
                    return ERROR_RIGHTS;
                }
            };
            st.dma_tried = true;
            let pages = b.div_ceil(PAGE_SIZE);
            let delegated = vm::Foreign::Delegated(devid(function) as u32);
            let va = match unsafe {
                map_run(current, pages, 0, |p| region + p * PAGE_SIZE, delegated)
            } {
                Ok(va) => va,
                Err(e) => return e,
            };
            st.region_mapping = Some((va, pages));
            if !st.region_retained {
                dma::retain_region(dma_policy::UDEV.owner, region, DMA_BYTES as u64);
                st.region_retained = true;
            }
            if dma::arm_in_vm(function, &dma_policy::UDEV, &observed).is_err() {
                return ERROR_RIGHTS;
            }
            let _ = writeln!(
                crate::serial::Serial,
                "UDEV dma region bytes={:#x} device-address={:#x} retained bus-master=armed confinement=none-in-guest",
                pages * PAGE_SIZE,
                region
            );
            if unsafe { put_pair(current, c, va, region) } {
                0
            } else {
                ERROR_FAULT
            }
        }
        CONFIG => {
            let offset = b & 0xffff;
            let width = (b >> 16) & 0xff;
            if b >> 25 != 0 || !policy::config_access_valid(offset, width) {
                return ERROR_INVALID;
            }
            if !write {
                let dword = pci::read32(function, (offset & !3) as u8);
                let shift = (offset & 3) * 8;
                let mask = if width == 4 {
                    u32::MAX
                } else {
                    (1u32 << (width * 8)) - 1
                };
                return i64::from((dword >> shift) & mask);
            }
            match policy::config_write(offset, width, c, st.pcie_cap) {
                Some(value) => {
                    pci::write32(function, offset as u8, value);
                    0
                }
                None => ERROR_RIGHTS,
            }
        }
        _ => ERROR_INVALID,
    }
}

fn msi_disable(function: pci::Function) {
    let st = state();
    if st.msi_cap != 0 {
        let header = pci::read32(function, st.msi_cap);
        pci::write32(function, st.msi_cap, header & !(1 << 16));
    }
    st.msi_on = false;
}

fn msi_enable(function: pci::Function) -> i64 {
    let st = state();
    let Some(destination) = st.destination else {
        return ERROR_UNAVAILABLE;
    };
    if st.msi_cap == 0 {
        return ERROR_UNAVAILABLE;
    }
    let cap = st.msi_cap;
    let header = pci::read32(function, cap);
    let control = header >> 16;
    let wide = control & (1 << 7) != 0;
    // The layout is read from the device now, so every register is bounded
    // here, not by the walk at open: `msi_program` gives every write for
    // this layout or, if one would leave the space, none.
    let Some(program) = policy::msi_program(
        cap,
        control as u16,
        0xfee0_0000 | (u32::from(destination) << 12),
        VECTOR,
    ) else {
        return ERROR_UNAVAILABLE;
    };
    // Disabled while programmed; one message (MME = 0).
    pci::write32(function, cap, header & !(0x71 << 16));
    for (register, value) in program.into_iter().flatten() {
        pci::write32(function, register, value);
    }
    OWNED.store(true, Ordering::Release);
    pci::write32(function, cap, (header & !(0x70 << 16)) | (1 << 16));
    st.msi_on = true;
    let _ = writeln!(
        crate::serial::Serial,
        "UDEV msi enabled cap={:#x} 64bit={} vector={:#x} destination={}",
        cap,
        u8::from(wide),
        VECTOR,
        destination
    );
    0
}

/// Scheduler pass (BSP): completes the owner's interrupt wait.
pub fn wake_waiter() {
    quiesce_progress();
    // After teardown: report any message that still arrives (none expected).
    static REPORTED: AtomicU64 = AtomicU64::new(0);
    let orphaned = ORPHANED.load(Ordering::Acquire);
    if orphaned != REPORTED.swap(orphaned, Ordering::AcqRel) {
        let _ = writeln!(
            crate::serial::Serial,
            "UDEV ORPHANED interrupts={orphaned} (after owner teardown)"
        );
    }
    let st = state();
    let Some((slot, seen)) = st.waiter else {
        return;
    };
    let entry = &mut unsafe { table() }.entries[slot];
    if entry.wait_kind != WaitKind::Sleep {
        // Its deadline woke it (result 0), or it is gone.
        st.waiter = None;
        return;
    }
    if !entry.can_wake() {
        return;
    }
    let count = COUNT.load(Ordering::Acquire);
    if count > seen {
        st.waiter = None;
        entry.clear_wait();
        entry.task.context.set_result(count as i64);
        crate::sched::make_runnable(entry);
    }
}

/// `0x7fe8`, dispatched with blocking support.
pub(super) unsafe fn irq_call(current: usize, handle: u64, word: u64, b: u64) -> WaitOutcome {
    let st = state();
    let Some(function) = st.configured else {
        return WaitOutcome::Done(ERROR_NOT_IMPLEMENTED);
    };
    let (op, a) = (word >> 56, word & ((1 << 56) - 1));
    let right = if op == 2 { RIGHT_READ } else { RIGHT_WRITE };
    let generation = match unsafe { require(current, handle, right) } {
        Ok(generation) => generation,
        Err(e) => return WaitOutcome::Done(e),
    };
    if st.owner != Some(unsafe { table() }.entries[current].pid as u32) {
        return WaitOutcome::Done(ERROR_RIGHTS);
    }
    match op {
        0 => WaitOutcome::Done(msi_enable(function)),
        1 => {
            if !st.msi_on {
                return WaitOutcome::Done(ERROR_INVALID);
            }
            let count = COUNT.load(Ordering::Acquire);
            if count > a {
                return WaitOutcome::Done(count as i64);
            }
            let Some(wake_at) = deadline(b) else {
                return WaitOutcome::Done(0);
            };
            let waiter = &mut unsafe { table() }.entries[current];
            waiter.state = ProcessState::Waiting;
            waiter.wait_kind = WaitKind::Sleep;
            waiter.wake_at = Some(wake_at);
            st.waiter = Some((current, a));
            WaitOutcome::Blocked
        }
        2 => WaitOutcome::Done(COUNT.load(Ordering::Acquire) as i64),
        // The boot's TSC calibration, so the owner's clock does not depend
        // on PIT ticks that KVM may deliver in catch-up bursts.
        4 => WaitOutcome::Done(if st.tsc_per_tick == 0 {
            ERROR_UNAVAILABLE
        } else {
            st.tsc_per_tick as i64
        }),
        3 => {
            msi_disable(function);
            WaitOutcome::Done(0)
        }
        // Relinquish: teardown as on last-handle close. The caller's
        // handles stay in its table, naming an ended generation.
        5 => {
            stop("relinquished", true);
            WaitOutcome::Done(0)
        }
        6 => WaitOutcome::Done(i64::from(generation)),
        _ => WaitOutcome::Done(ERROR_INVALID),
    }
}
