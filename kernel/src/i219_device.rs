//! Opt-in SPT I219 backend. Queue storage is pinned for the entire boot.
//! No physical execution has qualified this backend. No reset/reprobe after DMA.
//! Uses the existing BSP-only NIC frame ABI, with one legacy RX/TX queue.

use crate::{
    e1000::{Identity, SendError},
    mmio, pci,
};
use absd_kernel::dma_policy;
use absd_kernel::e1000_ring::{
    BUFFER_BYTES, RX_DESCRIPTORS, RxVerdict, TX_DESCRIPTORS, TxCounters, TxSlots,
};
use absd_kernel::i219::{self, Io};
use absd_kernel::i219_pci;
use absd_kernel::i219_ring::{
    self, CarrierFault, CarrierStep, I219Tx, PostedDuplex, SendStep, TxFault, TxRing,
};
use absd_kernel::nic::{NIC_FLAG_DISABLED, NIC_FLAG_LINK_UP, NicInfo};
use absd_kernel::stop_authority::{self as authority, Path};
use core::sync::atomic::{Ordering, fence};

const STATUS: u32 = 0x8;
const TCTL: u32 = 0x400;
const RDH: u32 = 0x2810;
const RDT: u32 = 0x2818;
const TDH: u32 = 0x3810;
const TDT: u32 = 0x3818;
const MPC: u32 = 0x4010;
// The transmit port (`i219_ring::I219Tx`) names the same registers.
const _: () =
    assert!(STATUS == i219_ring::STATUS && TCTL == i219_ring::TCTL && TDT == i219_ring::TDT);

#[allow(dead_code)] // Nested refusal details are emitted through Debug.
#[derive(Clone, Copy, Debug)]
pub enum Error {
    Absent,
    QualificationOnly,
    AlreadyAttempted,
    Pci(i219_pci::Refusal),
    Claim(pci::ClaimError),
    /// The binding planner binds no I219 in this boot (`bind::choose`
    /// printed why); nothing was claimed or touched.
    Binding,
    Map(mmio::MapError),
    Initialization(i219::Error),
    BusMaster,
}

#[allow(dead_code)] // TX error bits are retained in the diagnostic reason.
#[derive(Clone, Copy, Debug)]
pub enum Disabled {
    Head,
    TxTimeout,
    TxError(u8),
    LinkProfile,
    Activation,
    Clock,
    /// The operator ended the target (`contain::end`).
    Contained,
    /// The kernel is exiting (`exit_qemu`).
    Exit,
}

struct Registers {
    base: u64,
    function: pci::Function,
    /// The Lynx Point flash-register BAR, mapped; `None` on generations
    /// that reach the flash through the LAN memory BAR, and where firmware
    /// left the BAR unassigned.
    flash: Option<u64>,
    /// A ring flush may be offered: frame-serving bring-up (`probe`) only.
    /// Initialization only (`i219-init`) never arms DMA and never
    /// transmits, so a due flush is refused there.
    flush_offered: bool,
}

/// A read of the DMA registry: contained only when a live domain this
/// kernel programmed is registered for this function and owner. Touches no
/// device.
fn flush_standing(function: pci::Function, flush_offered: bool) -> i219::FlushDma {
    if !flush_offered {
        i219::FlushDma::Unavailable
    } else if crate::dma::domain_for(function, dma_policy::I219.owner).is_some() {
        i219::FlushDma::Contained
    } else {
        i219::FlushDma::Uncontained
    }
}

/// The driver's one arming site: frame DMA and the descriptor-ring flush
/// both ask for the VT-d domain over every page the device is ever given
/// (`contain::arm_named`; outside a VT-d contain boot it decides nothing),
/// then the kernel's choke point with the same declaration. A refusal is
/// printed by the step that refused.
fn arm(function: pci::Function) -> Result<(), ()> {
    if !crate::contain::arm_named(
        absd_kernel::dma_contain::Name::IntelEth,
        function,
        &dma_grant(),
    ) {
        return Err(());
    }
    crate::dma::arm(function, &dma_policy::I219).map_err(|_| ())
}

impl Registers {
    fn flash_at(&self, offset: u32, bytes: u32) -> Option<u64> {
        debug_assert!(offset.is_multiple_of(bytes));
        (u64::from(offset) + u64::from(bytes) <= i219_pci::FLASH_REGISTER_BYTES)
            .then_some(self.flash? + u64::from(offset))
    }
}
impl Io for Registers {
    fn read32(&mut self, offset: u32) -> u32 {
        debug_assert!(offset & 3 == 0 && u64::from(offset) < i219_pci::REGISTER_BYTES);
        let at = self.base + u64::from(offset);
        // ICR is read-to-clear: a read that changes the device, under the
        // device gate (Codex review r3). Refused, it reads as a function
        // that no longer answers.
        if offset == i219_ring::ICR {
            return crate::device_mmio::read32_touching(self.function, at).unwrap_or(u32::MAX);
        }
        unsafe { core::ptr::read_volatile(at as *const u32) }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        debug_assert!(offset & 3 == 0 && u64::from(offset) < i219_pci::REGISTER_BYTES);
        crate::device_mmio::write32(self.function, self.base + u64::from(offset), value);
    }
    fn read_config32(&mut self, offset: u8) -> u32 {
        pci::read32(self.function, offset)
    }
    fn delay_ms(&mut self, ms: u32) -> bool {
        delay_ms(ms)
    }
    fn flash_mapped(&mut self) -> bool {
        self.flash.is_some()
    }
    fn flush_dma(&mut self) -> i219::FlushDma {
        flush_standing(self.function, self.flush_offered)
    }
    fn flash_read16(&mut self, offset: u32) -> u16 {
        self.flash_at(offset, 2).map_or(u16::MAX, |at| unsafe {
            core::ptr::read_volatile(at as *const u16)
        })
    }
    fn flash_read32(&mut self, offset: u32) -> u32 {
        self.flash_at(offset, 4).map_or(u32::MAX, |at| unsafe {
            core::ptr::read_volatile(at as *const u32)
        })
    }
    fn flash_write16(&mut self, offset: u32, value: u16) {
        if let Some(at) = self.flash_at(offset, 2) {
            crate::device_mmio::write16(self.function, at, value);
        }
    }
    fn flash_write32(&mut self, offset: u32, value: u32) {
        if let Some(at) = self.flash_at(offset, 4) {
            crate::device_mmio::write32(self.function, at, value);
        }
    }
    /// The rings for a descriptor-ring flush, armed through the kernel's
    /// one DMA choke point with the same declaration frame DMA uses: what
    /// `dma_policy` refuses for this function, it refuses here. Before the
    /// arm, every transmit descriptor names the first owned transmit
    /// buffer (512 bytes of zeros, with the frame check sequence inserted;
    /// the reference sends 512 bytes of its ring instead) and every receive
    /// descriptor an owned receive buffer, so whatever the engines fetch
    /// stays inside memory this driver owns for the rest of the boot. Each
    /// ring is installed with its own length, so the engines can fetch only
    /// descriptors written here; the shared e1000 rings are unequal (16
    /// transmit, 32 receive).
    fn arm_flush(&mut self) -> Option<i219::FlushRings> {
        // Defence in depth: the bring-up asks only on `Contained`.
        if self.flush_dma() != i219::FlushDma::Contained {
            return None;
        }
        const {
            // Each length a nonzero multiple of 128 bytes, each ring inside
            // its 4 KiB storage, and a buffer holds the 512-byte frame.
            assert!(TX_DESCRIPTORS > 0 && (TX_DESCRIPTORS * 16).is_multiple_of(128));
            assert!(RX_DESCRIPTORS > 0 && (RX_DESCRIPTORS * 16).is_multiple_of(128));
            assert!(TX_DESCRIPTORS * 2 <= 512 && RX_DESCRIPTORS * 2 <= 512);
            assert!(BUFFER_BYTES >= 512);
        };
        for index in 0..TX_DESCRIPTORS {
            unsafe {
                core::ptr::write_volatile(tx().add(index * 2), tx_buffer(0) as u64);
                core::ptr::write_volatile(tx().add(index * 2 + 1), 512 | (1 << 25));
            }
        }
        for index in 0..RX_DESCRIPTORS {
            unsafe {
                core::ptr::write_volatile(rx().add(index * 2), rx_buffer(index) as u64);
                core::ptr::write_volatile(rx().add(index * 2 + 1), 0);
            }
        }
        fence(Ordering::SeqCst);
        if arm(self.function).is_err() {
            // A VT-d registration must not outlive the refusal, as
            // `Nic::disable` withdraws it for frame DMA.
            crate::contain::retire_named(absd_kernel::dma_contain::Name::IntelEth);
            return None;
        }
        Some(i219::FlushRings {
            tx: tx() as u64,
            tx_bytes: (TX_DESCRIPTORS * 16) as u32,
            rx: rx() as u64,
            rx_bytes: (RX_DESCRIPTORS * 16) as u32,
        })
    }
}

/// The already-probed PIT supplies minimum delays; TSC bounds a stalled PIT.
/// Like the boot timer probe, spin with interrupts enabled instead of an
/// unbounded HLT. Only UP is admitted, and IRQs cannot switch a kernel frame.
pub(crate) fn delay_ms(ms: u32) -> bool {
    if ms > 2_000 {
        return false;
    }
    let start = ticks();
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    let bound = (u64::from(ms) + 1) * (1 << 28);
    unsafe {
        core::arch::asm!("sti", options(nostack));
    }
    let ok = loop {
        // One extra tick avoids an arbitrarily short first partial interval.
        if ticks().wrapping_sub(start) > u64::from(ms) {
            break true;
        }
        if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(tsc) > bound {
            break false;
        }
        core::hint::spin_loop();
    };
    unsafe {
        core::arch::asm!("cli", options(nostack));
    }
    ok
}
fn ticks() -> u64 {
    crate::timer_ticks.load(Ordering::Relaxed)
}

#[repr(C, align(4096))]
struct Ring([u64; 512]);
#[repr(C, align(4096))]
struct RxBuffers([[u8; BUFFER_BYTES]; RX_DESCRIPTORS]);
#[repr(C, align(4096))]
struct TxBuffers([[u8; BUFFER_BYTES]; TX_DESCRIPTORS]);
static mut RX: Ring = Ring([0; 512]);
static mut TX: Ring = Ring([0; 512]);
static mut RX_BUFFERS: RxBuffers = RxBuffers([[0; BUFFER_BYTES]; RX_DESCRIPTORS]);
static mut TX_BUFFERS: TxBuffers = TxBuffers([[0; BUFFER_BYTES]; TX_DESCRIPTORS]);
static mut ATTEMPTED: bool = false;
static mut NIC: Option<Nic> = None;
fn rx() -> *mut u64 {
    unsafe { core::ptr::addr_of_mut!(RX.0).cast() }
}
fn tx() -> *mut u64 {
    unsafe { core::ptr::addr_of_mut!(TX.0).cast() }
}
const BUFFER_PAGES: usize = (RX_DESCRIPTORS + TX_DESCRIPTORS) * BUFFER_BYTES / 4096;
// The grant is counted in whole pages: a buffer area that stopped being a
// multiple of 4 KiB would leave its last part page silently ungranted.
const _: () = assert!(
    (RX_DESCRIPTORS * BUFFER_BYTES).is_multiple_of(4096)
        && (TX_DESCRIPTORS * BUFFER_BYTES).is_multiple_of(4096)
);
/// Every page the device is ever given, for a VT-d `dma-contain=i219@` boot:
/// both descriptor rings, the receive buffers (the device writes them) and
/// the transmit buffers (it only reads them).
fn dma_grant() -> [(u64, absd_kernel::amdvi::Perm); 2 + BUFFER_PAGES] {
    use absd_kernel::amdvi::Perm;
    let rx_pages = RX_DESCRIPTORS * BUFFER_BYTES / 4096;
    core::array::from_fn(|index| match index {
        0 => (rx() as u64, Perm::READ_WRITE),
        1 => (tx() as u64, Perm::READ_WRITE),
        n if n - 2 < rx_pages => (
            rx_buffer(0) as u64 + ((n - 2) * 4096) as u64,
            Perm::READ_WRITE,
        ),
        n => (
            tx_buffer(0) as u64 + ((n - 2 - rx_pages) * 4096) as u64,
            Perm::READ,
        ),
    })
}
fn rx_buffer(index: usize) -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!(RX_BUFFERS.0[index]).cast() }
}
fn tx_buffer(index: usize) -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!(TX_BUFFERS.0[index]).cast() }
}
/// The queue-zero transmit ring and register window as
/// `i219_ring::I219Tx` reaches them. Descriptor word 0 (the buffer
/// address) is written once by `probe` and never again.
struct MmioRing<'a> {
    io: &'a mut Registers,
}
impl TxRing for MmioRing<'_> {
    fn read32(&mut self, offset: u32) -> u32 {
        self.io.read32(offset)
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.io.write32(offset, value)
    }
    fn status_word(&mut self, index: usize) -> u64 {
        debug_assert!(index < TX_DESCRIPTORS);
        unsafe { core::ptr::read_volatile(tx().add(index * 2 + 1)) }
    }
    fn set_status_word(&mut self, index: usize, word: u64) {
        debug_assert!(index < TX_DESCRIPTORS);
        unsafe { core::ptr::write_volatile(tx().add(index * 2 + 1), word) }
    }
    fn fence(&mut self) {
        fence(Ordering::SeqCst)
    }
    fn ticks(&mut self) -> u64 {
        ticks()
    }
    fn delay_ms(&mut self, ms: u32) -> bool {
        delay_ms(ms)
    }
}
fn tx_disabled(fault: TxFault) -> Disabled {
    match fault {
        TxFault::Timeout => Disabled::TxTimeout,
        TxFault::Error(bits) => Disabled::TxError(bits),
        TxFault::Clock => Disabled::Clock,
    }
}
struct Nic {
    io: Registers,
    info: NicInfo,
    rx_next: usize,
    rx_chain: i219_ring::RxChain,
    /// Transmit ring ownership (T6's `TxSlots`): at most one descriptor
    /// held without its done bit after a bound expired without carrier.
    tx: TxSlots,
    active: bool,
    last_link_up: bool,
    /// The link was last configured at half duplex (`report_link`).
    half_duplex: bool,
    /// The duplex each outstanding transmit descriptor was posted at
    /// (`i219_ring::PostedDuplex`): a late completion is judged by it, not
    /// by `half_duplex`, which may describe a later link.
    tx_posted: PostedDuplex,
    disabled: Option<Disabled>,
    /// What the bring-up took from management firmware; given back by
    /// `disable`.
    held: i219::Held,
}
fn nic() -> Option<&'static mut Nic> {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { (*core::ptr::addr_of_mut!(NIC)).as_mut() }
}

fn initialize_device(
    chosen: Option<pci::Function>,
    flush_offered: bool,
) -> Result<(Registers, i219::Initialized, Identity, i219::Held), Error> {
    crate::kernel_lock::assert_bsp_device_access();
    if crate::smp_user::enabled() || crate::smp_startup::enabled() {
        return Err(Error::QualificationOnly);
    }
    if unsafe { *core::ptr::addr_of!(ATTEMPTED) } {
        return Err(Error::AlreadyAttempted);
    }
    unsafe {
        *core::ptr::addr_of_mut!(ATTEMPTED) = true;
    }
    // A contain boot's target is the word's, resolved before any claim,
    // configuration write or reset (audit #13).
    let chosen = absd_kernel::dma_contain::target(
        crate::contain::active(),
        crate::contain::named_target(absd_kernel::dma_contain::Name::IntelEth),
        chosen,
    )
    .map_err(|_| Error::Binding)?;
    let function = match chosen {
        Some(function) => function,
        None => pci::find_ids(|vendor, device| i219_pci::status(vendor, device).is_some())
            .ok_or(Error::Absent)?,
    };
    // The state as found, for the operator's screen: configuration reads
    // here, and the MMIO record `initialize_observed` takes before its first
    // write. Printed whatever the outcome, before the caller's result line.
    let _ = i219_pci::Config::read(|offset| pci::read32(function, offset))
        .write_lines(&mut crate::serial::Serial);
    // Ownership first, before any configuration write: a function another
    // driver owns is left exactly as it is, its bus mastering included
    // (no fence: nothing here was written, and the bit is not ours).
    pci::claim(function, "i219-spt").map_err(Error::Claim)?;
    // The lines above are on the screen before the first configuration
    // write; the line below says which writes admission made. A pending
    // flush that could not be armed is refused before admission writes.
    let mut fixed = i219_pci::Prepared::default();
    let admitted = i219_pci::prepare(
        |offset| pci::read32(function, offset),
        |offset, value| pci::write32(function, offset, value),
        delay_ms,
        i219::flush_may_arm(flush_standing(function, flush_offered)),
        &mut fixed,
    );
    let _ = fixed.write_line(&mut crate::serial::Serial);
    // `prepare` may have woken the function or enabled decoding with bus
    // mastering as firmware left it. The function is this driver's (claimed
    // above), but a claim is ownership, not idleness: owner ruling
    // 2026-12-04 (P5), inherited bus mastering is cleared only once the
    // bring-up's MAC reset has established the function idle
    // (`i219::may_clear_inherited_bus_master`). A refusal before that
    // leaves it as found and says so.
    let fence = || {
        i219_pci::fence(
            |offset| pci::read32(function, offset),
            |offset, value| pci::write32(function, offset, value),
        )
    };
    let refuse = |error: Error| {
        if !i219::may_clear_inherited_bus_master(false) {
            crate::serial::write(i219::BUS_MASTER_LEFT);
        } else if !fence() {
            crate::serial::write("I219 DIAG pci bus-master=stuck\n");
        }
        error
    };
    let bar = admitted.map_err(|error| refuse(Error::Pci(error)))?;
    let base = mmio::map(bar, i219_pci::REGISTER_BYTES, mmio::Cache::Uncached)
        .map_err(|error| refuse(Error::Map(error)))?;
    // The flash-register BAR only where the generation's NVM is behind it.
    // Unassigned or unmappable is not an error here: it becomes the
    // `FlashUnmapped` refusal if the bring-up turns out to need the NVM.
    let flash_bar = i219_pci::device_of(pci::read32(function, 0))
        .filter(|row| row.generation.nvm == i219_pci::NvmAccess::FlashBar)
        .and_then(|_| i219_pci::flash_bar(|offset| pci::read32(function, offset)));
    let flash = flash_bar
        .and_then(|bar| mmio::map(bar, i219_pci::FLASH_REGISTER_BYTES, mmio::Cache::Uncached).ok());
    let mut io = Registers {
        base,
        function,
        flash,
        flush_offered,
    };
    // The record is reads only and is on the screen before the first MMIO
    // write; what the attempt did follows it, whatever the outcome
    // (`i219::observed_bring_up`, which fences its own failures once the
    // function is shown idle).
    let (initialized, mut held) =
        i219::observed_bring_up(&mut io, &mut crate::serial::Serial, fence)
            .map_err(Error::Initialization)?;
    // initialize has drained the MAC and left GIO master disable asserted.
    // Keep PCI mastering off as well until the complete owned rings are ready.
    let command = (pci::read32(function, 4) as u16 & !4) | (1 << 10);
    pci::write32(function, 4, u32::from(command));
    if pci::read32(function, 4) as u16 & 4 != 0 {
        i219::release_management(&mut io, &mut held);
        return Err(Error::BusMaster);
    }
    let identity = Identity {
        pci: function,
        mac: initialized.mac,
    };
    Ok((io, initialized, identity, held))
}

/// Hardware bring-up only: no ring addresses installed and no DMA enabled.
/// This lets the operator qualify initialization before admitting frame DMA.
pub fn initialize_only() -> Result<(Identity, i219::Initialized), Error> {
    // The planner's `i219-init` row names the function (no DMA: it binds
    // wherever the device is); its refusals are printed.
    let chosen = match crate::bind::choose_row("i219-init") {
        absd_kernel::bind_admit::Choice::Today => None,
        absd_kernel::bind_admit::Choice::Bind(function) => Some(function),
        absd_kernel::bind_admit::Choice::Absent => return Err(Error::Absent),
        absd_kernel::bind_admit::Choice::Refused => return Err(Error::Binding),
    };
    let (mut io, initialized, identity, mut held) = initialize_device(chosen, false)?;
    // Nothing serves the port after this: em_release_manageability and
    // em_release_hw_control, as the reference on detach.
    i219::release_management(&mut io, &mut held);
    Ok((identity, initialized))
}

pub fn probe() -> Result<Identity, Error> {
    // `net-i219` is a bind request: the frame path arms bus mastering, so
    // the planner names the function before anything is claimed or reset
    // (containment, or this device's own selection inside the experimental
    // profile). The initialization-only entry above installs no DMA rings
    // and never arms, and is not asked.
    let chosen = match crate::bind::choose(dma_policy::I219.owner) {
        absd_kernel::bind_admit::Choice::Today => None,
        absd_kernel::bind_admit::Choice::Bind(function) => Some(function),
        absd_kernel::bind_admit::Choice::Absent => return Err(Error::Absent),
        absd_kernel::bind_admit::Choice::Refused => return Err(Error::Binding),
    };
    let (mut io, initialized, identity, mut held) = initialize_device(chosen, true)?;
    for index in 0..RX_DESCRIPTORS {
        unsafe {
            core::ptr::write_volatile(rx().add(index * 2), rx_buffer(index) as u64);
            core::ptr::write_volatile(rx().add(index * 2 + 1), 0);
        }
    }
    for index in 0..TX_DESCRIPTORS {
        unsafe {
            core::ptr::write_volatile(tx().add(index * 2), tx_buffer(index) as u64);
            core::ptr::write_volatile(tx().add(index * 2 + 1), 0);
        }
    }
    fence(Ordering::SeqCst);
    i219::configure_legacy_rings(
        &mut io,
        tx() as u64,
        TX_DESCRIPTORS as u16,
        rx() as u64,
        RX_DESCRIPTORS as u16,
    )
    .map_err(|error| {
        i219::release_management(&mut io, &mut held);
        Error::Initialization(error)
    })?;
    // Publication does not depend on carrier. No user pointer is ever a DMA address.
    let device = Nic {
        io,
        info: NicInfo {
            mac: initialized.mac,
            ..NicInfo::default()
        },
        rx_next: 0,
        rx_chain: i219_ring::RxChain::default(),
        tx: TxSlots::new(),
        active: false,
        last_link_up: false,
        half_duplex: false,
        tx_posted: PostedDuplex::default(),
        disabled: None,
        held,
    };
    // Carrier may already be present. Leave operational activation to
    // take_frame or send, exactly as for a cable connected after boot.
    unsafe {
        *core::ptr::addr_of_mut!(NIC) = Some(device);
    }
    Ok(identity)
}

impl Nic {
    fn disable(&mut self, why: Disabled) {
        if self.disabled.is_some() {
            return;
        }
        // R1 first: every later send and receive is refused.
        self.disabled = Some(why);
        let function = self.io.function;
        self.stop(crate::contain::stop(Path::I219Disable, function));
        self.report_disabled(why);
    }

    /// R4 with what the stop authority decided (audit #4, Codex vtd-contain
    /// r4 item 3: before, the disable retired the registration, then wrote
    /// the engine stops with no confirmation and no token). With a token:
    /// both engines off and the PCIe master drain observed
    /// (`i219::stop_engines`), then Bus Master Enable through the token, and
    /// management handed back. Refused: no register access. Rings and
    /// buffers are never freed, reused or reprobed after this.
    fn stop(&mut self, decided: Result<authority::Stop, authority::Outcome>) {
        let Ok(token) = decided else {
            return;
        };
        let function = self.io.function;
        crate::contain::run(token, function, || i219::stop_engines(&mut self.io));
        // Management is handed back only to a port that answers (audit #7).
        if i219::answering(&mut self.io) {
            i219::release_management(&mut self.io, &mut self.held);
        }
    }

    fn report_disabled(&mut self, why: Disabled) {
        // Nothing of the transmit ring outlives the disable: a held
        // descriptor is abandoned for the boot, never reaped, counted or
        // reused.
        self.tx = TxSlots::new();
        use core::fmt::Write;
        struct Log;
        impl core::fmt::Write for Log {
            fn write_str(&mut self, text: &str) -> core::fmt::Result {
                crate::serial::write(text);
                Ok(())
            }
        }
        let _ = writeln!(Log, "I219 DISABLED reason={why:?}");
    }
    fn retire(&mut self, fault: CarrierFault) -> Disabled {
        let why = match fault {
            CarrierFault::LinkProfile => Disabled::LinkProfile,
            CarrierFault::Activation => Disabled::Activation,
        };
        self.disable(why);
        why
    }
    /// The negotiated speed and duplex, after each link configuration.
    fn report_link(&mut self) {
        if let Some(link) = i219::Link::of(self.io.read32(STATUS)) {
            self.half_duplex = !link.full;
            crate::serial::write("I219 LINK ");
            crate::serial::write(link.name());
            crate::serial::write("\n");
        }
    }
    fn ensure_active(&mut self) -> Result<bool, Disabled> {
        if let Some(why) = self.disabled {
            return Err(why);
        }
        let status = self.io.read32(STATUS);
        let io = &mut self.io;
        match i219_ring::carrier(
            status,
            || io.read32(i219_ring::ICR),
            self.active,
            self.last_link_up,
        ) {
            CarrierStep::Fault(fault) => Err(self.retire(fault)),
            CarrierStep::Refresh => match i219_ring::refreshed(i219::refresh_link(&mut self.io)) {
                Ok(now_up) => {
                    self.last_link_up = now_up;
                    if now_up {
                        self.report_link();
                    }
                    Ok(now_up)
                }
                Err(fault) => Err(self.retire(fault)),
            },
            CarrierStep::Down => Ok(false),
            CarrierStep::Up => Ok(true),
            CarrierStep::Activate => {
                match i219_ring::activated(i219::enable_legacy(&mut self.io)) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(fault) => return Err(self.retire(fault)),
                }
                if arm(self.io.function).is_err() {
                    return Err(self.retire(CarrierFault::Activation));
                }
                if let Err(fault) = i219_ring::bus_master(pci::read32(self.io.function, 4)) {
                    return Err(self.retire(fault));
                }
                self.active = true;
                self.last_link_up = true;
                self.report_link();
                Ok(true)
            }
        }
    }
    fn heads(&mut self) -> Result<(), Disabled> {
        if let Some(why) = self.disabled {
            return Err(why);
        }
        if !i219_ring::head_in_ring(self.io.read32(RDH), RX_DESCRIPTORS)
            || !i219_ring::head_in_ring(self.io.read32(TDH), TX_DESCRIPTORS)
        {
            self.disable(Disabled::Head);
            return Err(Disabled::Head);
        }
        Ok(())
    }
    fn recycle(&mut self) {
        let index = self.rx_next;
        unsafe {
            core::ptr::write_volatile(rx().add(index * 2 + 1), 0);
        }
        fence(Ordering::SeqCst);
        self.io.write32(RDT, index as u32);
        self.rx_next = i219_ring::next(index, RX_DESCRIPTORS);
    }
    /// Counts a held transmit descriptor whose done bit has appeared (once,
    /// in `tx_frames`) and frees it; one lost to collisions at half duplex
    /// is also counted in `tx_errors`, and one with any other
    /// completion-error bit then disables the NIC. Reads one descriptor
    /// word; writes nothing.
    fn reap_held(&mut self) {
        let mut counters = TxCounters {
            frames: self.info.tx_frames,
            errors: self.info.tx_errors,
        };
        let mut port = I219Tx::resume(
            MmioRing { io: &mut self.io },
            self.half_duplex,
            self.tx_posted,
        );
        let fault = i219_ring::reap_held(&mut self.tx, &mut port, &mut counters);
        self.tx_posted = port.posted;
        (self.info.tx_frames, self.info.tx_errors) = (counters.frames, counters.errors);
        if let Some(fault) = fault {
            self.disable(tx_disabled(fault));
        }
    }
}

pub fn present() -> bool {
    nic().is_some()
}
pub fn disabled() -> bool {
    nic().is_some_and(|n| n.disabled.is_some())
}
pub fn link_up() -> bool {
    nic().is_some_and(|n| n.disabled.is_none() && i219_ring::observed_link(n.io.read32(STATUS)))
}

pub fn take_frame(deliver: impl FnOnce(&[u8]) -> bool) -> Result<Option<usize>, Disabled> {
    let Some(n) = nic() else {
        return Ok(None);
    };
    if !n.ensure_active()? {
        return Ok(None);
    }
    n.heads()?;
    for _ in 0..RX_DESCRIPTORS {
        let index = n.rx_next;
        let word = unsafe { core::ptr::read_volatile(rx().add(index * 2 + 1)) };
        match n
            .rx_chain
            .classify((word >> 32) as u8, (word >> 40) as u8, word as u16)
        {
            RxVerdict::Empty => return Ok(None),
            RxVerdict::Refused(_) => {
                n.info.rx_refused += 1;
                n.recycle();
            }
            RxVerdict::Frame(bytes) => {
                fence(Ordering::SeqCst);
                let frame = unsafe { core::slice::from_raw_parts(rx_buffer(index), bytes) };
                let copied = deliver(frame);
                n.recycle();
                if !copied {
                    return Ok(None);
                }
                n.info.rx_frames += 1;
                return Ok(Some(bytes));
            }
        }
    }
    Ok(None)
}

/// Sends one frame of `length` bytes that `fill` copies into the transmit
/// buffer, under the §10 rule (`i219_ring::send_step` over T6's
/// `TxSlots`): no carrier before posting, or a bound that saw carrier
/// absent, is `NoCarrier` with the NIC left enabled and any posted
/// descriptor left the device's; a frame the MAC gave up for collisions at
/// half duplex is counted in `tx_errors` and the send succeeds; a bound
/// that expires with carrier present, a done bit with an underrun (or with
/// collision bits at full duplex), or a stalled clock disables the NIC.
pub fn send(length: u64, fill: impl FnOnce(&mut [u8]) -> bool) -> Result<(), SendError> {
    let Some(n) = nic() else {
        return Err(SendError::Disabled);
    };
    if n.disabled.is_some() {
        return Err(SendError::Disabled);
    }
    let Some((bytes, wire)) = i219_ring::send_length(length) else {
        n.info.tx_refused += 1;
        return Err(SendError::Length);
    };
    // The carrier decision, and with carrier the ring heads, before any
    // descriptor is read or posted. Link loss itself does not retire the
    // NIC, and receive can resume once gigabit carrier returns.
    let carrier = match n.ensure_active() {
        Ok(true) => n.heads().map(|()| true),
        other => other,
    };
    let mut counters = TxCounters {
        frames: n.info.tx_frames,
        errors: n.info.tx_errors,
    };
    let mut port = I219Tx::resume(MmioRing { io: &mut n.io }, n.half_duplex, n.tx_posted);
    let step = i219_ring::send_step(
        carrier,
        &mut n.tx,
        &mut port,
        &mut counters,
        wire,
        |index| {
            let buffer = unsafe { core::slice::from_raw_parts_mut(tx_buffer(index), BUFFER_BYTES) };
            if !fill(&mut buffer[..bytes]) {
                return false;
            }
            buffer[bytes..wire].fill(0);
            true
        },
    );
    n.tx_posted = port.posted;
    (n.info.tx_frames, n.info.tx_errors) = (counters.frames, counters.errors);
    match step {
        SendStep::Sent => n.heads().map_err(|_| SendError::Disabled),
        SendStep::NoCarrier => Err(SendError::NoCarrier),
        SendStep::Copy => Err(SendError::Copy),
        SendStep::Retired => Err(SendError::Disabled),
        SendStep::Disable(fault) => {
            n.disable(tx_disabled(fault));
            Err(SendError::Disabled)
        }
    }
}

pub fn info() -> Option<NicInfo> {
    let n = nic()?;
    let link = n.disabled.is_none() && i219_ring::observed_link(n.io.read32(STATUS));
    if n.disabled.is_none() {
        n.info.rx_missed += u64::from(n.io.read32(MPC));
        // A late done bit is counted here too, as `e1000::info` does, so
        // `tx_frames` is current without waiting for the next send. A
        // disabled NIC's descriptors are not consulted.
        n.reap_held();
    }
    let mut out = n.info;
    // Reaping may retire the NIC after the carrier observation above.
    out.flags = if n.disabled.is_none() && link {
        NIC_FLAG_LINK_UP
    } else {
        0
    };
    if n.disabled.is_some() {
        out.flags |= NIC_FLAG_DISABLED;
    }
    Some(out)
}

/// R1 of the operator's end of the I219 target (`contain::end`): every later
/// send and receive refused. No register access.
pub fn contain_close() {
    if let Some(found) = nic()
        && found.disabled.is_none()
    {
        found.disabled = Some(Disabled::Contained);
        found.tx = TxSlots::new();
    }
}

/// R4 of the operator's end of the I219 target (VT-d terminal and revoke
/// parity with the other targets), with what the stop authority decided.
pub fn contain_stop(decided: Result<authority::Stop, authority::Outcome>) {
    if let Some(found) = nic() {
        found.stop(decided);
        found.report_disabled(Disabled::Contained);
    }
}

/// Poll only a descriptor still held by a live transmitter.
pub fn tx_pending() -> bool {
    let Some(n) = nic() else { return false };
    if n.disabled.is_some() || n.tx.held().is_none() {
        return false;
    }
    n.reap_held();
    n.disabled.is_none() && n.tx.held().is_some()
}

/// The exit stop (`exit_qemu`, audit #9): an enabled port is stopped through
/// the one stop authority, like any other end.
pub fn shutdown() {
    if let Some(found) = nic()
        && found.disabled.is_none()
    {
        found.disabled = Some(Disabled::Exit);
        let function = found.io.function;
        found.stop(crate::contain::stop(Path::I219Exit, function));
        found.report_disabled(Disabled::Exit);
    }
}
