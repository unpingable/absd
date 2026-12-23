//! Bounded xHCI bring-up and polled keyboard input. The portable console can also address a keyboard one tier below a hub.
//!
//! The controller follows the kernel's device pattern (src/nvme.rs,
//! src/e1000.rs): found by PCI class (serial bus, USB, xHCI), claimed
//! (`pci::claim`) before its BAR is sized or mapped; BAR0 mapped uncached
//! through `mmio`; every register offset checked against the sized BAR
//! (`absd_kernel::xhci_ring::layout`) before the first operational access.
//!
//! Ownership comes before any change to the controller. Until ABSD owns
//! it, the driver only reads registers (and sizes BAR0, a configuration
//! access restored as found). It owns the controller when the extended
//! capability list (walked with bounds, `absd_kernel::xhci_legacy::walk`)
//! has no USB Legacy Support capability, or when the BIOS-to-OS handoff
//! (`xhci_legacy::handoff`) has observed the firmware's semaphore clear and
//! its own set; only then are legacy SMIs disabled. A controller whose
//! ownership could not be established (firmware kept it, the semaphores
//! contradicted each other, or the layout or capability list could not be
//! trusted) is left exactly as found, bus mastering included, and reported
//! `XHCI PRESERVED`. A controller ABSD owns and then refuses or fails is
//! halted (bounded) and taken off the bus (`XHCI DMA OFF`).
//!
//! Firmware may hand the controller over running, with its own rings live
//! and bus mastering on (SeaBIOS does): this driver enables bus mastering
//! itself only after it has halted and reset the controller.
//! DMA uses page-aligned pages kept for the boot below 1 GiB, where RAM
//! is identity-mapped (each page's address is its
//! bus address; `xhci_scratch::check_page` checks that range, the
//! alignment, and 4 GiB for a controller without 64-bit addressing). x86
//! keeps those write-back pages coherent with bus-master DMA; a full fence
//! orders TRB and context writes before each doorbell and each event's
//! cycle bit before its other words.
//!
//! Each controller generation uses a set containing all DMA structures,
//! including its scratchpad pool. A device-reported halt, reset and BME
//! readback leave the set retained. A successor uses a bounded fresh
//! reservation, or consumes a shared receipt for its blocked IOMMU grant.
//!
//! `xhci-probe` keeps interrupts off and polls; `xhci-controller` uses one
//! BSP vector, delivered by MSI-X or, on a controller without usable MSI-X,
//! by MSI (xhci_interrupt.rs). INTx stays masked in both modes.
//! Waits use calibrated TSC milliseconds on the protected installer, PIT ticks elsewhere, and the
//! number of events consumed per wait is bounded too, so a controller that
//! stops answering or floods the ring ends in a named error, never a hang.
//! At most one command or one control transfer is outstanding. An event
//! that does not answer it, a TRB on the event ring that is not an event,
//! a timeout, or USBSTS.HSE/HCE marks the controller failed: nothing more
//! is submitted and it is halted. A command the controller completes with
//! an error code is reported by name and is not fatal.
//!
//! The bring-up runs only in the `xhci-probe` boot, on the bootstrap CPU,
//! before any application processor or process exists. Every round ends
//! with a halt attempt (Run/Stop cleared, HCHalted awaited within its
//! bound, `halted=no` reported otherwise), the bring-up ends with bus
//! mastering cleared, and the boot then continues whatever happened.

use absd_kernel::usb_hub::Route;
use core::cell::Cell;
use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};

use absd_kernel::memory::{Frame, FrameOwner};
use absd_kernel::xhci_legacy::{
    self as legacy, CapabilitySpace, ContentRefusal, HandoffError, LegacyAccess, WalkError,
};
use absd_kernel::xhci_quiesce::{self as quiesce, StepError};
use absd_kernel::xhci_ring::{
    self as rules, COMMAND_RING_TRBS, DescriptorError, DeviceDescriptor, EVENT_RING_TRBS, Event,
    INSTALLER_CONTROLLERS, Layout, LayoutError, Malformed, Producer, TRANSFER_RING_TRBS, Verdict,
    Wait,
};
use absd_kernel::xhci_scratch::{
    self as scratch, AddressError, PageSizeError, Pool, PoolError, PoolState, Set, SetBudget,
    SetError,
};

#[cfg(feature = "test-init")]
pub use absd_kernel::xhci_legacy::model::Behaviour;
#[cfg(feature = "test-init")]
use absd_kernel::xhci_legacy::model::Firmware;
/// #188 U1b: what the firmware model saw; the model is test-init only, so a
/// production report is uninhabited and every slot is provably empty.
#[cfg(feature = "test-init")]
type ModelReport = Firmware;
#[cfg(not(feature = "test-init"))]
#[derive(Clone, Copy, Debug)]
enum ModelReport {}

#[path = "xhci_events.rs"]
mod events;
#[path = "xhci_keyboard.rs"]
mod keyboard;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyboardRecoveryTest {
    None,
    LateEntry,
    ResetTimeout,
    EnumerationHold,
}

impl KeyboardRecoveryTest {
    /// #188 slice 3: the selected substitution, constant None outside the
    /// fault-qualification build so every fixture branch compiles out.
    pub const fn active(self) -> Self {
        if cfg!(feature = "fault-qualification") {
            self
        } else {
            Self::None
        }
    }
}

pub use keyboard::iso_out::{close_iso_out, iso_out_status, submit_iso_out};

/// Kernel-owned class setup for a parsed full-speed OUT alternate. The
/// selector runs at boot before any periodic TD has been posted.
#[derive(Clone, Copy)]
pub struct IsoSelection {
    pub endpoint: absd_kernel::xhci_iso::Endpoint,
    pub set_configuration: u64,
    pub set_interface: u64,
    pub set_sampling_frequency: Option<(u64, [u8; 3])>,
}

pub type IsoSelector = fn(&[u8]) -> Option<IsoSelection>;

#[derive(Clone, Copy)]
pub struct ExtraDevices {
    pub direct_console: bool,
    pub local_hid: bool,
    pub primary: absd_kernel::usb_keyboard::Input,
    pub mouse: bool,
    pub iso: Option<IsoSelector>,
}

pub fn initialize_keyboard(
    controller: Result<Option<pci::Function>, pci_selection::Error>,
    observe: bool,
    masked: bool,
    test_race: bool,
    recover: bool,
    recovery_test: KeyboardRecoveryTest,
    extra: ExtraDevices,
) {
    keyboard::initialize(
        controller,
        observe,
        masked,
        test_race,
        recover,
        recovery_test,
        extra,
    );
}

pub fn console_handoff(requires_grant: bool) {
    keyboard::console_handoff(requires_grant);
}

pub fn keyboard_console() -> Option<absd_kernel::operator_policy::UsbConsole> {
    keyboard::console()
}

pub fn keyboard_installed() -> bool {
    installed_console() || keyboard::installed()
}

pub(crate) fn installed_console() -> bool {
    INSTALLED_CONSOLE.load(Ordering::Acquire)
}

pub fn keyboard_quiet_at_exit() -> bool {
    keyboard::quiet_at_exit()
}

pub fn pointer_runtime() -> bool {
    keyboard::pointer_runtime()
}

pub fn pointer_status() -> bool {
    keyboard::pointer_status()
}

#[path = "xhci_display.rs"]
mod display;
#[path = "xhci_portable.rs"]
mod portable;
pub use display::{
    consumed as installer_consumed, details as installer_details, installer_usb_responded,
};

// Set once on the BSP before PCI binding, only for a protected installer.
// Admission and handoff policy must be independent of display capacity.
static PROTECTED_INSTALLER: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn protected_installer() -> bool {
    PROTECTED_INSTALLER.load(Ordering::Acquire)
}

pub fn installer_census() {
    PROTECTED_INSTALLER.store(true, Ordering::Release);
    pci::each(|f| {
        if pci::read32(f, 8) >> 8 == 0x0c0330 {
            display::begin(f);
        }
    });
}

pub fn installer_watching() -> bool {
    (!crate::contain::unit_up() || crate::contain::installer_holds()) && portable::watching()
}

pub fn retry_installer_keyboards() {
    serial::record_only(portable::rescan);
}

/// Discover all xHCI class functions and start independent
/// installer sessions, each with its own retained DMA pages. The installer
/// pumps the existing polled event path, so it needs no shared IRQ route.
#[derive(Default)]
pub struct InstallerDiscovery {
    pub detected: bool,
    pub count: usize,
    trusted: bool,
    pub refusal: Option<&'static str>,
}

impl InstallerDiscovery {
    pub fn trusted(&self) -> bool {
        self.trusted
    }

    pub fn report_trust(&self) {
        if self.trusted {
            serial::write(
                "USB devices are trusted with memory access on this computer. Full isolation is unavailable.\nTo require isolation, add strict-isolation to the boot line.\n",
            );
        }
    }
}

pub fn initialize_installer_keyboards(
    profile: absd_kernel::native_installer::KeyboardProfile,
) -> InstallerDiscovery {
    let installed = !protected_installer();
    let mut discovery = InstallerDiscovery::default();
    let mut started = 0;
    pci::each(|function| {
        if pci::read32(function, 0x08) >> 8 != 0x0c0330 {
            return;
        }
        discovery.detected = true;
        discovery.count += 1;
        serial::write("INSTALL XHCI DETECTED pci=");
        report_bdf(function);
        serial::write("\n");
        if started == INSTALLER_CONTROLLERS {
            serial::write("INSTALL XHCI SKIPPED reason=controller-limit\n");
            display::update(function, |r| r.stage = "controller limit");
            discovery.refusal.get_or_insert("controller-limit");
            return;
        }
        match crate::contain::prepare_installer_xhci(function, started, profile) {
            Err(reason) => {
                let _ = writeln!(
                    serial::Serial,
                    "INSTALL INPUT REFUSED source=xhci reason={reason}"
                );
                display::update(function, |r| {
                    if r.error.is_none() {
                        r.stage = reason
                    }
                });
                discovery.refusal.get_or_insert(reason);
            }
            Ok(trusted) => {
                discovery.trusted |= trusted;
                if trusted {
                    serial::write("USB DEVICE TRUST isolation=degraded pci=");
                    report_bdf(function);
                    serial::write("\n");
                }
                // Quiesce may have stopped and claimed this firmware master
                // before the remapper could be enabled.
                pci::hand_over(function, "xhci-unbound");
                if let Err(error) = portable::initialize(function, started) {
                    display::update(function, |r| r.error = Some(error));
                    discovery.refusal.get_or_insert(match error {
                        XhciError::Refused(Refusal::Contain(reason)) => reason,
                        XhciError::Refused(Refusal::Binding) => "xhci-binding-refused",
                        _ => "xhci-startup-failed",
                    });
                }
                if crate::contain::unit_up()
                    && !crate::contain::on_vtd()
                    && !portable::retained(started)
                {
                    crate::amdvi_hw::contain::restore_installer_hold(function);
                }
                started += 1;
            }
        }
    });
    if installed {
        INSTALLED_READY.store(portable::ready_mask(), Ordering::Relaxed);
        LAST_SCAN.store(ticks(), Ordering::Relaxed);
        INSTALLED_CONSOLE.store(true, Ordering::Release);
    }
    discovery
}

// BSP-only. Never run the installer firmware policy or change the explicit
// interrupt-driven keyboard profile to enable installed input.
use core::sync::atomic::{AtomicBool, AtomicU64};
static INSTALLED_CONSOLE: AtomicBool = AtomicBool::new(false);
static INSTALLED_READY: AtomicU64 = AtomicU64::new(0);
static LAST_SCAN: AtomicU64 = AtomicU64::new(0);

pub fn installer_keyboards_ready() -> u64 {
    portable::ready_mask()
}

// Serviced on BSP system call entry, outside scheduler selection.
// Enumeration may release the lock during hub delays and descriptor waits.
// Publish losses before the caller can read input or reuse a retired tag.
pub(crate) fn service_installed_keyboards() {
    if INSTALLED_CONSOLE.load(Ordering::Acquire) && crate::cpu::is_bootstrap_processor() {
        let now = ticks();
        if now.wrapping_sub(LAST_SCAN.load(Ordering::Relaxed)) >= rules::scan_interval(now) {
            serial::record_only(portable::rescan);
            LAST_SCAN.store(ticks(), Ordering::Relaxed);
            publish_installed_keyboards();
        }
    }
}

fn publish_installed_keyboards() {
    let ready = portable::ready_mask();
    if crate::syscalls::keyboard::alternate_text()
        && let Some(now) = crate::shutdown_milliseconds()
    {
        serial::repeat_held(now, ready);
    } else {
        // Returning to text focus or recovering the clock needs a fresh press.
        serial::repeat_held(0, 0);
    }
    let before = INSTALLED_READY.swap(ready, Ordering::Relaxed);
    let lost = before & !ready;
    if lost != 0 {
        serial::purge_installer_input(lost);
        serial::report_keyboard_loss(ready);
    } else if before == 0 && ready != 0 {
        serial::report_keyboard_gain();
    }
}

pub fn keyboard_progress() {
    if protected_installer() {
        serial::record_only(portable::progress);
    } else if INSTALLED_CONSOLE.load(Ordering::Acquire) {
        serial::record_only(portable::progress);
        publish_installed_keyboards();
    } else {
        keyboard::progress();
    }
}

pub fn exit_bare_keyboards() {
    if !crate::contain::unit_up() {
        portable::exit_bare();
    }
}

pub fn keyboard_stop_before_finish() -> bool {
    if protected_installer() || INSTALLED_CONSOLE.load(Ordering::Acquire) {
        portable::stop_before_finish()
    } else {
        keyboard::stop_before_finish()
    }
}

use crate::{mmio, pci, serial, xhci_interrupt};
use absd_kernel::stop_authority::{self as authority, Path};
use absd_kernel::xhci_irq;
use absd_kernel::{dma_policy, pci_selection};

const CAP_CAPLENGTH: u64 = 0x00;
const CAP_HCSPARAMS1: u64 = 0x04;
const CAP_HCSPARAMS2: u64 = 0x08;
const CAP_HCCPARAMS1: u64 = 0x10;
const CAP_DBOFF: u64 = 0x14;
const CAP_RTSOFF: u64 = 0x18;

const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_PAGESIZE: u64 = 0x08;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400;
/// Qualification only: where the firmware model's capability is placed,
/// inside the operational block's reserved span (0x3C..0x3FF), which no
/// driver access touches.
#[cfg(feature = "test-init")]
const OP_MODEL: u64 = 0x100;

const IR_IMAN: u64 = 0x00;
const IR_IMOD: u64 = 0x04;
const ERDP_EHB: u64 = 1 << 3;

const USBCMD_RUN: u32 = 1;
const USBCMD_RESET: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
const USBSTS_HALTED: u32 = 1;
const USBSTS_HOST_SYSTEM_ERROR: u32 = 1 << 2;
const USBSTS_NOT_READY: u32 = 1 << 11;
const USBSTS_HOST_CONTROLLER_ERROR: u32 = 1 << 12;

/// The identity map covers the first GiB (src/mmio.rs).
const IDENTITY_LIMIT: u64 = 1 << 30;

use absd_kernel::xhci_grant::{
    CONTROLLER_PAGES, FIXED, SCRATCHPAD_ARRAY as SCRATCHPAD_ARRAY_INDEX, SLOT_PAGES,
};
use absd_kernel::xhci_slots::{self as slots, Handle as SlotHandle, SLOTS};

const EP0: u8 = 1;
const SLOT_STATE_ADDRESSED: u32 = 2;

/// Polls before each wait for the next timer tick.
const SPIN_LIMIT: u32 = 10_000;
/// Timer ticks (~1 ms) for each bounded wait.
const READY_TICKS: u64 = 2_000;
const HALT_TICKS: u64 = 200;
const COMMAND_TICKS: u64 = 500;
const IRQ_WAIT_TICKS: u64 = 20;
const TRANSFER_TICKS: u64 = 1_000;
const PORT_RESET_TICKS: u64 = 500;
/// After setting PORTSC.PP: the bit must read back set, then power is
/// given this long to become good (USB 2 hub-style 20 ms).
const PORT_POWER_TICKS: u64 = 20;
const HOTPLUG_TICKS: u64 = 30_000;
/// From the OS-semaphore request until firmware must have released the
/// controller (Linux's quirk waits 1 s too, then forces it; this driver
/// uses a separate verified takeover policy for the installer).
const HANDOFF_TICKS: u64 = 1_000;
/// Qualification only: how long the controller is left running for the
/// host's observer to pause the guest and read its structures.
const OBSERVE_TICKS: u64 = 3_000;
/// Events one wait may consume before the controller is judged to be
/// flooding the ring.
const EVENT_BUDGET: u32 = 64;
/// No-op commands per round: enough to wrap the command ring (15 usable
/// TRBs) and the event ring (16) at least twice.
const NOOPS: u32 = 40;
/// Device descriptor reads per enumeration after the first: three TRBs
/// each on a seven-TRB ring, so the transfer ring wraps, with some
/// transfers crossing its Link TRB.
const REREADS: u32 = 6;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
// #188 U1 and slice 3: every injected kind is qualification-only;
// MaskedVector also serves the fault-qualification USB keyboard.
pub enum Fault {
    None,
    MaskedVector,
    #[cfg(feature = "test-init")]
    InterruptStorm,
    #[cfg(feature = "test-init")]
    LateMsi,
    /// Pretend BAR0 decodes only 64 bytes.
    #[cfg(feature = "test-init")]
    BarBounds,
    /// Never set Run/Stop, then wait for the controller to run.
    #[cfg(feature = "test-init")]
    RunTimeout,
    /// Submit a no-op command without ringing the doorbell.
    #[cfg(feature = "test-init")]
    CommandTimeout,
    /// Substitute a Command Completion event for a TRB never submitted.
    #[cfg(feature = "test-init")]
    ForeignEvent,
    /// Substitute a TRB whose type is not an event.
    #[cfg(feature = "test-init")]
    MalformedEvent,
    /// Address a device slot that was never enabled.
    #[cfg(feature = "test-init")]
    BadSlot,
    /// Substitute a Command Completion for the previous, already completed
    /// command (a stale or duplicate completion).
    #[cfg(feature = "test-init")]
    StaleEvent,
    /// Ask for a 64-byte device descriptor, which the device answers with
    /// 18: a real short data stage, which must be refused by name.
    #[cfg(feature = "test-init")]
    ShortRead,
    /// In round 1 only, the scratchpad page halfway through the array fails
    /// its DMA check: preparation must be rolled back before the controller
    /// sees any of it.
    #[cfg(feature = "test-init")]
    ScratchpadAlloc,
    /// While the controller runs with scratchpads installed, ask the pool
    /// to reclaim them: the pool must refuse.
    #[cfg(feature = "test-init")]
    EarlyReclaim,
}

impl Fault {
    /// #188 slice 3: a masked MSI-X vector is requested only by the qualification
    /// builds; constant false in production.
    const fn masked(self) -> bool {
        cfg!(any(feature = "test-init", feature = "fault-qualification"))
            && matches!(self, Self::MaskedVector)
    }

    #[cfg(not(any(feature = "test-init", feature = "fault-qualification")))]
    pub fn parse(_name: &[u8]) -> Option<Self> {
        None
    }

    #[cfg(any(feature = "test-init", feature = "fault-qualification"))]
    pub fn parse(name: &[u8]) -> Option<Self> {
        Some(match name {
            #[cfg(any(feature = "test-init", feature = "fault-qualification"))]
            b"masked-vector" => Self::MaskedVector,
            #[cfg(feature = "test-init")]
            b"interrupt-storm" => Self::InterruptStorm,
            #[cfg(feature = "test-init")]
            b"late-msi" => Self::LateMsi,
            #[cfg(feature = "test-init")]
            b"bar-bounds" => Self::BarBounds,
            #[cfg(feature = "test-init")]
            b"run-timeout" => Self::RunTimeout,
            #[cfg(feature = "test-init")]
            b"command-timeout" => Self::CommandTimeout,
            #[cfg(feature = "test-init")]
            b"foreign-event" => Self::ForeignEvent,
            #[cfg(feature = "test-init")]
            b"malformed-event" => Self::MalformedEvent,
            #[cfg(feature = "test-init")]
            b"bad-slot" => Self::BadSlot,
            #[cfg(feature = "test-init")]
            b"stale-event" => Self::StaleEvent,
            #[cfg(feature = "test-init")]
            b"short-read" => Self::ShortRead,
            #[cfg(feature = "test-init")]
            b"scratchpad-alloc" => Self::ScratchpadAlloc,
            #[cfg(feature = "test-init")]
            b"early-reclaim" => Self::EarlyReclaim,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub controller: Result<Option<pci::Function>, pci_selection::Error>,
    pub interrupts: bool,
    pub rounds: u32,
    pub fault: Fault,
    /// Wait for the enumerated device to be detached and a device to be
    /// attached again, and enumerate that one (driven by the host harness).
    pub hotplug: bool,
    /// Qualification only: a modeled firmware owning the controller through
    /// a USB Legacy Support capability spliced into the list at read time.
    #[cfg(feature = "test-init")]
    pub firmware: Option<Behaviour>,
    /// Qualification only: Max Scratchpad Buffers substituted into
    /// HCSPARAMS2 as it is read.
    #[cfg(feature = "test-init")]
    pub scratchpads: Option<u32>,
    /// Qualification only: a PAGESIZE value substituted as it is read.
    #[cfg(feature = "test-init")]
    pub pagesize: Option<u32>,
    /// Qualification only: after Run/Stop, announce the controller's
    /// structures and keep it running for `OBSERVE_TICKS` so the host can
    /// read them from guest memory and the device.
    pub observe: bool,
}

/// #188 U1b: capability-value substitutions are test-init only; production
/// always reads the controller's own values.
impl Plan {
    fn scratchpad_substitute(&self) -> Option<u32> {
        #[cfg(feature = "test-init")]
        {
            self.scratchpads
        }
        #[cfg(not(feature = "test-init"))]
        {
            None
        }
    }
    fn pagesize_substitute(&self) -> Option<u32> {
        #[cfg(feature = "test-init")]
        {
            self.pagesize
        }
        #[cfg(not(feature = "test-init"))]
        {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Claim(pci::ClaimError),
    Bar(pci::BarError),
    Map {
        error: mmio::MapError,
        bar: u64,
    },
    Layout(LayoutError),
    /// PAGESIZE lacks 4 KiB pages.
    PageSize(u32),
    /// Scratchpads are required and PAGESIZE offers more than one size.
    PageSizes(u32),
    /// The extended capability list could not be walked safely.
    Capabilities(WalkError),
    /// The USB Legacy Support handoff did not give ABSD the controller.
    Handoff(HandoffError),
    Quiesce(quiesce::Unresolved),
    /// The DMA seam refused bus mastering.
    Dma(crate::dma::Refused),
    /// The binding planner does not bind this controller in this boot
    /// (`bind::refusal` printed why); nothing was claimed or touched.
    Binding,
    /// The scratchpad pool cannot provide what the controller asks for.
    Scratchpads(PoolError),
    DmaSetBudget,
    DmaSetAllocation,
    /// A DMA page failed its address check.
    Address(AddressError),
    /// A Supported Protocol capability defines its own speed IDs (PSIC);
    /// only the default speed IDs are understood.
    ProtocolSpeeds {
        major: u8,
    },
    /// A Supported Protocol capability names no port, or ports past
    /// MaxPorts.
    PortRange {
        first: u8,
        count: u8,
    },
    /// With Port Power Control, this port's power did not come on.
    PortPower(u8),
    /// A `dma-contain` boot could not give the controller its domain
    /// (lane xhci-contain-20261203): it never reaches memory.
    Contain(&'static str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XhciError {
    Absent,
    Selection(pci_selection::Error),
    Keyboard(absd_kernel::usb_keyboard::Error),
    Interrupt(xhci_irq::Error),
    Refused(Refusal),
    Timeout(&'static str),
    /// USBSTS reported Host System Error or Host Controller Error.
    ControllerError(u32),
    /// A command completed with this code (`kind` is its TRB type).
    Command {
        kind: u32,
        code: u8,
    },
    /// A control transfer completed with this code.
    Transfer {
        code: u8,
    },
    Malformed(Malformed),
    Unexpected(Event),
    EventStorm,
    /// An earlier error left the controller in an unknown state.
    Failed,
    SlotId(u8),
    SlotLimit {
        configured: u8,
        readback: u8,
    },
    StaleSlot(u8),
    TransferRoute(Event),
    SlotRetirement(u8),
    ControlSetup,
    UnsupportedSpeed(u8),
    PortNotEnabled(u32),
    /// The device's slot did not reach the Addressed state.
    NotAddressed(u32),
    Descriptor(DescriptorError),
    /// A repeated read returned a different descriptor.
    DescriptorChanged,
    /// The data stage moved fewer bytes than asked for.
    Short {
        expected: u16,
        got: u32,
    },
    /// The legacy semaphores stopped showing ABSD as owner after the
    /// handoff: firmware may be using the controller again.
    OwnershipLost(HandoffError),
}

#[repr(C, align(4096))]
struct Page([u8; 4096]);

#[derive(Clone, Copy)]
#[repr(usize)]
enum DmaPage {
    Dcbaa,
    CommandRing,
    InputContext,
    ScratchpadArray,
}

static DMA_BUDGET: SetBudget = SetBudget::new();
const DRIVER_PAGES: usize = DmaPage::ScratchpadArray as usize + 1;
const _: () = assert!(DRIVER_PAGES + events::DMA_PAGES == CONTROLLER_PAGES);
const _: () = assert!(size_of::<SlotPages>() == SLOT_PAGES * size_of::<Page>());
const _: () = assert!(size_of::<Page>() as u64 == scratch::PAGE_BYTES);
const SET_PAGES: usize = FIXED + scratch::POOL_PAGES;
const _: () = assert!(
    INSTALLER_CONTROLLERS <= scratch::DMA_SETS && SET_PAGES == absd_kernel::xhci_grant::MAX_PAGES
);
const SET_BYTES: u64 = SET_PAGES as u64 * scratch::PAGE_BYTES;
// The initial set can be granted to a contained controller. That grant
// admits only pages inside the kernel image. Its enforced successors
// reconstruct in this same set behind the confirmed block.
static mut INITIAL_DMA_SET: [[Page; SET_PAGES]; INSTALLER_CONTROLLERS] =
    [const { [const { Page([0; 4096]) }; SET_PAGES] }; INSTALLER_CONTROLLERS];

/// A monotonically numbered reservation backed by the initial static set
/// or a permanent kernel allocation. Switching sets never frees frames.
#[derive(Clone, Copy)]
struct DmaSet {
    id: Set,
    base: u64,
}

impl DmaSet {
    fn index(self) -> usize {
        self.id.index()
    }

    fn range(self) -> (u64, u64) {
        (self.base, (self.base + SET_BYTES).min(IDENTITY_LIMIT))
    }
}

fn dma_page(set: DmaSet, which: DmaPage) -> *mut Page {
    (set.base + which as u64 * scratch::PAGE_BYTES) as *mut Page
}

#[repr(C)]
struct SlotPages {
    output: Page,
    ep0: Page,
    data: Page,
    endpoint_ring: Page,
    endpoint_buffer: Page,
    endpoint_buffer_1: Page,
    endpoint_buffer_2: Page,
    endpoint_buffer_3: Page,
}

struct SlotPointers {
    output: *mut Page,
    ep0: *mut Page,
    data: *mut Page,
    endpoint_ring: *mut Page,
    endpoint_buffer: *mut Page,
    endpoint_buffer_1: *mut Page,
    endpoint_buffer_2: *mut Page,
    endpoint_buffer_3: *mut Page,
}

impl SlotPointers {
    fn of(set: DmaSet, id: u8) -> Self {
        assert!((1..=SLOTS as u8).contains(&id));
        // The complete reservation contains SLOTS disjoint repr(C) records
        // between the controller and scratch pages. Form raw pointers only.
        // Access still requires a live handle or reset/retirement proof.
        let index = CONTROLLER_PAGES + usize::from(id - 1) * SLOT_PAGES;
        let slot = (set.base + index as u64 * scratch::PAGE_BYTES) as *mut SlotPages;
        unsafe {
            Self {
                output: core::ptr::addr_of_mut!((*slot).output),
                ep0: core::ptr::addr_of_mut!((*slot).ep0),
                data: core::ptr::addr_of_mut!((*slot).data),
                endpoint_ring: core::ptr::addr_of_mut!((*slot).endpoint_ring),
                endpoint_buffer: core::ptr::addr_of_mut!((*slot).endpoint_buffer),
                endpoint_buffer_1: core::ptr::addr_of_mut!((*slot).endpoint_buffer_1),
                endpoint_buffer_2: core::ptr::addr_of_mut!((*slot).endpoint_buffer_2),
                endpoint_buffer_3: core::ptr::addr_of_mut!((*slot).endpoint_buffer_3),
            }
        }
    }

    fn payload(&self, index: usize) -> u64 {
        let (buffer, offset) = absd_kernel::xhci_iso::payload(index);
        let buffers = [
            self.endpoint_buffer,
            self.endpoint_buffer_1,
            self.endpoint_buffer_2,
            self.endpoint_buffer_3,
        ];
        page(buffers[buffer]) + offset as u64
    }

    fn pages(self) -> [*mut Page; absd_kernel::xhci_grant::SLOT_PAGES] {
        [
            self.output,
            self.ep0,
            self.data,
            self.endpoint_ring,
            self.endpoint_buffer,
            self.endpoint_buffer_1,
            self.endpoint_buffer_2,
            self.endpoint_buffer_3,
        ]
    }
}

fn page(which: *mut Page) -> u64 {
    which as u64
}

/// A driver page: this module's by pointer, or one of `events`' by opaque
/// handle (no address of the event ring or its segment table leaves it).
#[derive(Clone, Copy)]
enum DriverPage {
    Own(*mut Page),
    Events(events::SetPage),
}

impl DriverPage {
    fn clear(self) {
        match self {
            Self::Own(which) => zero(which),
            Self::Events(which) => which.clear(),
        }
    }

    /// The physical address the IOMMU grant maps (identity).
    fn grant_address(self) -> u64 {
        match self {
            Self::Own(which) => page(which),
            Self::Events(which) => which.grant_address(),
        }
    }

    fn check(
        self,
        index: u32,
        owned: (u64, u64),
        addresses_64: bool,
    ) -> Result<(), scratch::AddressError> {
        match self {
            Self::Own(which) => {
                scratch::check_page(index, page(which), 4096, 4096, owned, addresses_64)
            }
            Self::Events(which) => which.check(index, owned, addresses_64),
        }
    }
}

/// Controller-wide pages followed by the pages of each build-time slot.
fn pages(set: DmaSet) -> impl Iterator<Item = DriverPage> {
    let controller: [DriverPage; CONTROLLER_PAGES] = [
        DriverPage::Own(dma_page(set, DmaPage::Dcbaa)),
        DriverPage::Own(dma_page(set, DmaPage::CommandRing)),
        DriverPage::Events(events::RING.in_set(set)),
        DriverPage::Events(events::SEGMENT_TABLE.in_set(set)),
        DriverPage::Own(dma_page(set, DmaPage::InputContext)),
        DriverPage::Own(dma_page(set, DmaPage::ScratchpadArray)),
    ];
    controller.into_iter().chain(
        (1..=SLOTS as u8)
            .flat_map(move |id| SlotPointers::of(set, id).pages().map(DriverPage::Own)),
    )
}

fn scratchpad(set: DmaSet, index: usize) -> *mut Page {
    assert!(index < scratch::POOL_PAGES);
    (set.base + (FIXED + index) as u64 * scratch::PAGE_BYTES) as *mut Page
}

/// The outcome of selecting memory for this generation, before writing it.
enum GenerationMemory {
    Initial,
    Fresh { old: usize, new: usize },
    Reclaimed { set: usize },
}

fn reserve_set(portable: bool) -> Result<DmaSet, XhciError> {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_bsp_device_access();
    let initial = if portable { INSTALLER_CONTROLLERS } else { 1 };
    let (id, base) = DMA_BUDGET
        .reserve(|id| {
            if id.index() < initial {
                return Some(
                    core::ptr::addr_of_mut!(INITIAL_DMA_SET)
                        .cast::<[Page; SET_PAGES]>()
                        .wrapping_add(id.index()) as u64,
                );
            }
            // Boot qualification and the BSP keyboard pump enter here with
            // no live allocator borrow. The kernel lock serializes allocator
            // access once APs are admitted.
            unsafe { crate::vm::frames() }
                .allocate_contiguous_below(SET_PAGES, FrameOwner::Kernel, IDENTITY_LIMIT)
                .map(Frame::start_address)
        })
        .map_err(|error| match error {
            SetError::Budget => {
                serial::write(
                    "XHCI DMA REFUSED reason=dma-retained-budget-exhausted remaining=0\n",
                );
                XhciError::Refused(Refusal::DmaSetBudget)
            }
            SetError::Allocation => {
                serial::write("XHCI DMA REFUSED reason=dma-set-allocation-failed\n");
                XhciError::Refused(Refusal::DmaSetAllocation)
            }
        })?;
    if id.index() >= initial {
        // The run is fresh and identity-mapped. Initialise all its pages
        // before any device address is published.
        for address in (base..base + SET_BYTES).step_by(scratch::PAGE_BYTES as usize) {
            unsafe { crate::vm::zero_frame(Frame(address)) };
        }
    }
    let set = DmaSet { id, base };
    let _ = writeln!(
        serial::Serial,
        "XHCI DMA SET id={} base={:#x} pages={SET_PAGES}",
        set.index(),
        set.base
    );
    Ok(set)
}

fn word(which: *mut Page, byte: u64) -> *mut u32 {
    assert!(byte.is_multiple_of(4) && byte < 4096);
    (page(which) + byte) as *mut u32
}

fn zero(which: *mut Page) {
    for byte in (0..4096).step_by(4) {
        unsafe { core::ptr::write_volatile(word(which, byte), 0) };
    }
}

/// Writes a TRB: the three parameter/status words, then (ordered after
/// them) the control word that carries the cycle bit.
fn write_trb(ring: *mut Page, index: usize, trb: [u32; 4]) {
    let base = index as u64 * rules::TRB_BYTES;
    for (at, value) in trb.iter().take(3).enumerate() {
        unsafe { core::ptr::write_volatile(word(ring, base + 4 * at as u64), *value) };
    }
    fence(Ordering::SeqCst);
    unsafe { core::ptr::write_volatile(word(ring, base + 12), trb[3]) };
}

fn with_cycle(control: u32, cycle: bool) -> u32 {
    (control & !rules::TRB_CYCLE) | u32::from(cycle)
}

fn link_trb(ring: *mut Page, cycle: bool) -> [u32; 4] {
    let base = page(ring);
    [
        base as u32,
        (base >> 32) as u32,
        0,
        with_cycle(
            rules::control(rules::TRB_LINK) | rules::LINK_TOGGLE_CYCLE,
            cycle,
        ),
    ]
}

#[path = "xhci_clock.rs"]
mod clock;
pub use clock::{
    calibrate_installer, describe_clock, installer_clock_ready, set_hz as use_pit_calibration,
};

/// The calibrated millisecond clock, when this boot has one.
pub(crate) fn milliseconds() -> Option<u64> {
    clock::milliseconds()
}

pub(crate) fn ticks() -> u64 {
    clock::milliseconds().unwrap_or_else(|| crate::timer_ticks.load(Ordering::Relaxed))
}

pub(crate) fn installer_idle() {
    // A gated PIT cannot wake HLT. Keep the BSP interruptible between polls.
    crate::kernel_lock::poll_installer_usb(clock::wait);
}

/// Bring-up runs before the kernel lock is active, on the BSP. A failed
/// clock wait cannot count as a successful delay or quiet interval.
fn wait_tick() -> Result<(), XhciError> {
    if installer_clock_ready() {
        return crate::kernel_lock::poll_installer_usb(clock::wait)
            .then_some(())
            .ok_or(XhciError::Timeout("TSC stalled"));
    }
    if crate::kernel_lock::active() {
        return crate::kernel_lock::poll_for_tick(crate::kernel_lock::WaitSite::InstallerUsb)
            .then_some(())
            .ok_or(XhciError::Timeout("clock stalled"));
    }
    if crate::device_wait::tick() {
        Ok(())
    } else {
        crate::device_wait::report_stall();
        Err(XhciError::Timeout("clock stalled"))
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Ports {
    usb2: Option<(u8, u8)>,
    usb3: Option<(u8, u8)>,
    custom: [u64; 4],
    standard: [[u64; 4]; 4],
    usb2_ports: [u64; 4],
    super_ports: [u64; 4],
}

/// Qualification only: the firmware model and where its capability sits.
#[derive(Clone, Copy, Debug)]
#[cfg(feature = "test-init")]
struct Model {
    firmware: Firmware,
    /// BAR offset of the modeled USBLEGSUP (a second, duplicate capability
    /// follows 16 bytes later for `Behaviour::Duplicate`).
    offset: u64,
    /// Whether the walk has been pointed at the model.
    spliced: bool,
}

#[cfg(feature = "test-init")]
impl Model {
    fn duplicate(&self) -> bool {
        self.firmware.behaviour == Behaviour::Duplicate
    }
}

/// Who answers for the controller after a refusal or failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Custody {
    /// ABSD owned it: halted (bounded) and taken off the bus.
    Released,
    /// ABSD never established ownership (firmware kept it, or its state
    /// could not be established): left exactly as found.
    Preserved(&'static str),
    /// Ownership was established then lost; leave current device state
    /// alone. This is not preservation of its original firmware state.
    Abandoned,
}

// One retained hub per occupied parent slot.
// Keep its EP0 producer across scans of unrelated root ports.
#[derive(Clone, Copy)]
struct LiveHub {
    root: u8,
    slot: u8,
    hub: absd_kernel::usb_hub::Hub,
    ep0: Producer,
    addressed: u16,
}

struct Controller {
    /// Portable console owns its own slot bank. Independent of permission
    /// for the protected installer to intervene in firmware handoff.
    polled_console: bool,
    bank: usize,
    function: pci::Function,
    /// BAR0's physical base, for reports.
    bar: u64,
    registers: u64,
    layout: Layout,
    interrupt: Option<xhci_interrupt::Route>,
    extended_reads: Cell<(u64, u64)>,
    ports: Ports,
    /// The USB Legacy Support capability (real or modeled), if any.
    legacy: Option<u64>,
    /// Qualification only (interior mutability: register reads advance it).
    #[cfg(feature = "test-init")]
    model: Cell<Option<Model>>,
    /// Max Scratchpad Buffers, and the pool that provides them.
    scratchpads: u32,
    pool: Pool,
    /// The only set this controller can address through the driver.
    dma_set: Option<DmaSet>,
    dma_used: bool,
    /// Latched before the first IOMMU grant, before any ring is installed.
    dma_granted: bool,
    recovery_blocked: bool,
    recovery_reclaim: Option<absd_kernel::stop_authority::Reclaim>,
    /// Qualification only: PAGESIZE substituted as read.
    pagesize: Option<u32>,
    /// Whether this round has armed the controller (bus mastering enabled,
    /// DMA structures about to be programmed); from then on a failure is
    /// not contained.
    armed_this_round: bool,
    round: u32,
    observe: bool,
    command: Producer,
    events: events::EventRing,
    slots: slots::Table,
    ep0: [Producer; SLOTS],
    portable_ep0: Producer,
    routes: [absd_kernel::usb_hub::Route; SLOTS],
    route: Route,
    active_slot: u8,
    addressed: rules::AddressedPorts,
    hubs: [Option<LiveHub>; 8],
    occupied: u16,
    failed: bool,
    /// Qualification only: the next event the controller writes is read as
    /// this TRB instead (its cycle bit kept), standing in for a controller
    /// that wrote a wrong event at that position.
    #[cfg(feature = "test-init")]
    substitute: Option<[u32; 4]>,
    #[cfg(feature = "test-init")]
    fault: Fault,
    /// The residual a Short Packet event reported for the data stage of the
    /// control transfer in flight.
    short: Option<u32>,
    /// The bus address of the last command TRB that completed.
    last_command: u64,
    commands: u64,
    transfers: u64,
    port_events: u64,
}

/// One credited look at the event ring.
enum Next {
    Event(Event),
    Empty,
    /// A valid TRB awaits interrupt credit within IRQ_WAIT_TICKS.
    Uncredited,
}

impl Controller {
    fn record_extended(&self, offset: u64, bytes: u64) {
        let (start, end) = self.extended_reads.get();
        self.extended_reads.set((
            if end == 0 { offset } else { start.min(offset) },
            end.max(offset + bytes),
        ));
    }
    fn read32(&self, offset: u64) -> u32 {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.layout.bar_bytes);
        assert!(
            !events::ring_register(self, offset),
            "xHCI event-ring register read outside the event ring"
        );
        if probe_fenced_at(self.bank) {
            return u32::MAX;
        }
        if let Some(value) = self.model_read(offset) {
            return value;
        }
        unsafe { core::ptr::read_volatile((self.registers + offset) as *const u32) }
    }

    fn write32(&self, offset: u64, value: u32) {
        assert!(offset.is_multiple_of(4) && offset + 4 <= self.layout.bar_bytes);
        assert!(
            !events::ring_register(self, offset),
            "xHCI event-ring register written outside the event ring"
        );
        if probe_fenced_at(self.bank) || self.model_write(offset, value) {
            return;
        }
        self.changing("mmio write", offset);
        crate::device_mmio::write32(self.function, self.registers + offset, value);
    }

    /// Isolated semaphore byte access. Byte 2 is installer takeover only.
    fn write8(&self, offset: u64, value: u8) {
        assert!(offset < self.layout.bar_bytes);
        #[cfg(feature = "test-init")]
        if let Some(mut model) = self.model.get()
            && let Some(byte) = offset.checked_sub(model.offset)
            && byte < 4
        {
            model.firmware.write_legsup_byte(byte, value, ticks());
            self.model.set(Some(model));
            return;
        }
        if probe_fenced_at(self.bank) {
            return;
        }
        self.changing("mmio byte write", offset);
        crate::device_mmio::write8(self.function, self.registers + offset, value);
    }

    /// Qualification only: the modeled capability's registers.
    #[cfg(not(feature = "test-init"))]
    fn model_read(&self, _offset: u64) -> Option<u32> {
        None
    }

    #[cfg(feature = "test-init")]
    fn model_read(&self, offset: u64) -> Option<u32> {
        let mut model = self.model.get()?;
        let at = offset.checked_sub(model.offset)?;
        let value = match at {
            0 => model.firmware.read_legsup(ticks()) | if model.duplicate() { 4 << 8 } else { 0 },
            4 => model.firmware.read_control(ticks()),
            16 if model.duplicate() => legacy::EXT_LEGACY,
            20 if model.duplicate() => 0,
            _ => return None,
        };
        self.model.set(Some(model));
        Some(value)
    }

    #[cfg(not(feature = "test-init"))]
    fn model_write(&self, _offset: u64, _value: u32) -> bool {
        false
    }

    #[cfg(feature = "test-init")]
    fn model_write(&self, offset: u64, value: u32) -> bool {
        let Some(mut model) = self.model.get() else {
            return false;
        };
        match offset.checked_sub(model.offset) {
            Some(0) => model.firmware.write_legsup(value, ticks()),
            Some(4) => model.firmware.write_control(value, ticks()),
            Some(16 | 20) if model.duplicate() => {}
            _ => return false,
        }
        self.model.set(Some(model));
        true
    }

    /// Every change ABSD makes to the controller (a register write, a PCI
    /// command change) passes here first; the firmware model, when present,
    /// records it as a violation unless the OS owns the controller.
    #[cfg_attr(not(feature = "test-init"), allow(unused_variables))]
    fn changing(&self, what: &'static str, offset: u64) {
        #[cfg(feature = "test-init")]
        if let Some(mut model) = self.model.get() {
            model.firmware.controller_write(what, offset, ticks());
            self.model.set(Some(model));
        }
    }

    fn model_report(&self) -> Option<ModelReport> {
        #[cfg(feature = "test-init")]
        {
            self.model.get().map(|model| model.firmware)
        }
        #[cfg(not(feature = "test-init"))]
        {
            None
        }
    }

    fn bus_master_on(&mut self) -> Result<(), XhciError> {
        self.check_dma_custody()?;
        if self.recovery_blocked {
            if !crate::contain::xhci_recovery_resume(self.function, self.set_id()) {
                return Err(XhciError::Refused(Refusal::Contain(
                    "recovery-republish-unconfirmed",
                )));
            }
            self.recovery_blocked = false;
        }
        self.recovery_reclaim = None;
        self.changing("pci bus master on", 4);
        crate::dma::arm(self.function, &dma_policy::XHCI)
            .map_err(|refused| XhciError::Refused(Refusal::Dma(refused)))?;
        self.dma_used = true;
        Ok(())
    }

    fn bus_master_off(&self) {
        self.changing("pci bus master off", 4);
        pci::disable_dma(self.function);
    }

    /// Masks INTx (memory decoding stays on): only once ABSD owns it.
    fn mask_intx(&self) {
        self.changing("pci intx mask", 4);
        pci::enable_memory(self.function);
    }

    /// Re-checks ownership before a change to the controller.
    fn ownership_holds(&self) -> Result<(), XhciError> {
        let Some(offset) = self.legacy else {
            return Ok(());
        };
        legacy::holds(&mut Legacy {
            controller: self,
            offset,
        })
        .map_err(XhciError::OwnershipLost)
    }

    fn set(&self) -> DmaSet {
        self.dma_set.expect("DMA set reserved during probe")
    }

    fn dma_page(&self, which: DmaPage) -> *mut Page {
        dma_page(self.set(), which)
    }

    fn set_id(&self) -> u64 {
        page(self.dma_page(DmaPage::Dcbaa))
    }

    fn check_dma_pages(&self, set: DmaSet) -> Result<(), XhciError> {
        for (index, which) in pages(set).enumerate() {
            which
                .check(0x100 + index as u32, set.range(), self.layout.addresses_64)
                .map_err(|error| XhciError::Refused(Refusal::Address(error)))?;
        }
        Ok(())
    }

    fn check_dma_custody(&self) -> Result<(), XhciError> {
        if self.dma_granted && crate::contain::unit() != authority::Unit::Holding
            || self.recovery_blocked
                && !crate::contain::xhci_recovery_blocked(self.function, self.set_id())
        {
            return Err(XhciError::Refused(Refusal::Contain(
                "recovery-custody-unconfirmed",
            )));
        }
        Ok(())
    }

    fn recovery_stop(&mut self) -> Result<authority::Stop, authority::Outcome> {
        let stop = crate::contain::xhci_recovery_stop(self.function, self.set_id())?;
        self.recovery_blocked = true;
        Ok(stop)
    }

    /// Selects all pages for a new generation before any of them are
    /// cleared. The keyboard arrives with its halt receipt, if enforced.
    /// The synchronous qualification path obtains its own after reset.
    fn begin_dma_generation(&mut self, recovering: bool) -> Result<GenerationMemory, XhciError> {
        self.check_dma_custody()?;
        if !self.dma_used && !recovering {
            return Ok(GenerationMemory::Initial);
        }
        let old = self.set().index();
        let memory = if self.dma_granted {
            if !self.recovery_blocked {
                let stop = self.recovery_stop().map_err(|_| {
                    XhciError::Refused(Refusal::Contain("recovery-block-unconfirmed"))
                })?;
                let halted = self.halted();
                self.recovery_reclaim = crate::contain::run(stop, self.function, || halted).1;
            }
            self.check_dma_custody()?;
            if pci::bus_master(self.function) {
                return Err(XhciError::Refused(Refusal::Contain(
                    "recovery-bme-not-clear",
                )));
            }
            let id = self.set_id();
            self.pool
                .reclaim(
                    self.recovery_reclaim.take(),
                    pci::requester(self.function),
                    id,
                )
                .map_err(|error| XhciError::Refused(Refusal::Scratchpads(error)))?;
            GenerationMemory::Reclaimed { set: old }
        } else {
            if !self.halted() {
                return Err(XhciError::Timeout("DMA stop unconfirmed"));
            }
            if !recovering {
                let stop = crate::contain::stop(Path::XhciQualify, self.function)
                    .map_err(|_| XhciError::Refused(Refusal::Contain("round-stop-unconfirmed")))?;
                crate::contain::run(stop, self.function, || true);
            }
            if pci::bus_master(self.function) {
                return Err(XhciError::Timeout("DMA stop unconfirmed"));
            }
            self.pool.quarantine();
            let set = reserve_set(self.polled_console)?;
            if recovering {
                crate::sched::account_retained_dma_frames(SET_PAGES);
            }
            self.check_dma_pages(set)?;
            self.dma_set = Some(set);
            self.pool = Pool::new(scratch::POOL_PAGES as u32);
            GenerationMemory::Fresh {
                old,
                new: set.index(),
            }
        };
        self.dma_used = false;
        Ok(memory)
    }

    /// Zeroes the scratchpad pages and builds the array, checking every
    /// page. On any failure the array is cleared and the pool abandoned:
    /// the controller has seen none of it. Called only while the controller
    /// is halted and HCRST-complete (DCBAAP cleared), before this round
    /// arms it; bus mastering may already be on.
    fn prepare_scratchpads(&mut self, page_bytes: u64) -> Result<(), XhciError> {
        let required = self.scratchpads;
        self.check_dma_custody()?;
        self.pool
            .prepare(required)
            .map_err(|error| XhciError::Refused(Refusal::Scratchpads(error)))?;
        assert!(self.pool.writable());
        let array = self.dma_page(DmaPage::ScratchpadArray);
        zero(array);
        let owned = self.set().range();
        let addresses_64 = self.layout.addresses_64;
        let mut built = Ok(());
        for index in 0..required {
            let buffer = scratchpad(self.set(), index as usize);
            #[cfg_attr(not(feature = "test-init"), allow(unused_mut))]
            let mut address = page(buffer);
            #[cfg(feature = "test-init")]
            if self.fault == Fault::ScratchpadAlloc && self.round == 1 && index == required / 2 {
                serial::write("XHCI FAULT INJECTED scratchpad-alloc\n");
                // Stand in for a page that is not ABSD's identity-mapped
                // memory (what a failed allocation would hand back).
                address = owned.1.next_multiple_of(page_bytes);
            }
            if let Err(error) =
                scratch::check_page(index, address, page_bytes, page_bytes, owned, addresses_64)
            {
                built = Err(error);
                break;
            }
            zero(buffer);
            unsafe {
                core::ptr::write_volatile(
                    (page(array) + 8 * u64::from(index)) as *mut u64,
                    address,
                );
            }
        }
        if let Err(error) = built {
            zero(array);
            self.pool.abandon().expect("prepared pool");
            serial::write("XHCI SCRATCHPAD ABANDONED required=");
            serial::decimal(u64::from(required));
            report(" error=", XhciError::Refused(Refusal::Address(error)));
            return Err(XhciError::Refused(Refusal::Address(error)));
        }
        Ok(())
    }

    /// Final stop never returns pages. Keep the scratchpad disposition
    /// visible even when no subsequent round needs a fresh set.
    fn retain_scratchpads(&mut self) {
        if matches!(self.pool.state(), PoolState::Installed { .. }) {
            self.pool.quarantine();
            let stopped = if self.halted() && !pci::bus_master(self.function) {
                "device-reported"
            } else {
                "unconfirmed"
            };
            let _ = writeln!(
                serial::Serial,
                "XHCI SCRATCHPAD RETAINED set={} stop={stopped} remaining={}",
                self.set().index(),
                DMA_BUDGET.remaining()
            );
        }
    }

    /// Low half first: the controller acts on the high half's write.
    fn write64(&self, offset: u64, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }

    fn operational(&self, register: u64) -> u64 {
        self.layout.operational + register
    }

    fn interrupter0(&self, register: u64) -> u64 {
        self.layout.runtime + 0x20 + register
    }

    fn portsc(&self, port: u8) -> u64 {
        assert!(port >= 1 && port <= self.layout.max_ports);
        self.operational(OP_PORTS + 0x10 * u64::from(port - 1))
    }

    fn program_slot_limit(&self) -> Result<(), XhciError> {
        self.ownership_holds()?;
        let configured = if self.polled_console {
            self.slots()
        } else {
            self.slots.limit()
        };
        let register = self.operational(OP_CONFIG);
        self.write32(register, u32::from(configured));
        let readback = self.read32(register) as u8;
        if readback != configured {
            return Err(XhciError::SlotLimit {
                configured,
                readback,
            });
        }
        let _ = writeln!(
            serial::Serial,
            "XHCI SLOT LIMIT hardware={} enabled={configured}",
            self.layout.max_slots
        );
        Ok(())
    }

    fn doorbell(&self, target: u8, value: u32) {
        assert!(target <= self.layout.max_slots);
        fence(Ordering::SeqCst);
        self.write32(self.layout.doorbells + 4 * u64::from(target), value);
    }

    fn status(&self) -> u32 {
        self.read32(self.operational(OP_USBSTS))
    }

    /// HCHalted, with an all-ones read (the function not answering) taken
    /// as not halted.
    fn halted(&self) -> bool {
        quiesce::halted(self.status())
    }

    fn fail<T>(&mut self, error: XhciError) -> Result<T, XhciError> {
        self.failed = true;
        Err(error)
    }

    /// Polls `done` until it holds or `limit` ticks pass.
    fn wait_until(
        &self,
        what: &'static str,
        limit: u64,
        mut done: impl FnMut(&Self) -> bool,
    ) -> Result<(), XhciError> {
        let start = ticks();
        let mut spins = 0u32;
        loop {
            if done(self) {
                return Ok(());
            }
            if spins < SPIN_LIMIT {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            if ticks().wrapping_sub(start) > limit {
                return Err(XhciError::Timeout(what));
            }
            wait_tick()?;
        }
    }

    /// The quiescence sequence's view of this controller.
    fn quiet(&self) -> Quiet<'_> {
        Quiet {
            controller: self,
            legacy: self.legacy.map(|offset| Legacy {
                controller: self,
                offset,
            }),
        }
    }

    /// Clears Run/Stop and waits for HCHalted (`xhci_quiesce::halt`).
    /// Whether it halted.
    fn halt(&mut self) -> bool {
        quiesce::halt(&mut self.quiet(), HALT_TICKS, SPIN_LIMIT).is_ok()
    }

    /// With Port Power Control, ports come out of reset unpowered: power
    /// available port (neutral write-back plus PP), then allow the power-good
    /// delay. Controller qualification requires every PP readback; keyboard
    /// selection may skip unpowered/over-current ports. Without PPC no write
    /// is needed. Never attempt to enable a port while OCA is asserted.
    fn power_ports(&mut self, port_local: bool) -> Result<(), XhciError> {
        if !self.layout.port_power_control {
            return Ok(());
        }
        for port in 1..=self.layout.max_ports {
            self.ownership_holds()?;
            let offset = self.portsc(port);
            let value = self.read32(offset);
            if rules::port_power_on_needed(value, self.layout.port_power_control) {
                self.write32(offset, rules::portsc_neutral(value) | rules::PORTSC_PP);
            }
        }
        if !port_local {
            let powered = self.wait_until("port power", PORT_POWER_TICKS, |c| {
                (1..=c.layout.max_ports)
                    .all(|port| c.read32(c.portsc(port)) & rules::PORTSC_PP != 0)
            });
            if powered.is_err() {
                let port = (1..=self.layout.max_ports)
                    .find(|&port| self.read32(self.portsc(port)) & rules::PORTSC_PP == 0)
                    .unwrap_or(0);
                return Err(XhciError::Refused(Refusal::PortPower(port)));
            }
        }
        let start = ticks();
        while ticks().wrapping_sub(start) <= PORT_POWER_TICKS {
            wait_tick()?;
        }
        Ok(())
    }

    /// Reset while owned, then reserve or reclaim the entire DMA set.
    /// Initialise memory before publishing the controller's pointers.
    fn start(&mut self, fault: Fault) -> Result<(), XhciError> {
        self.start_with_port_policy(fault, false)
    }

    /// Keyboard selection can skip an unavailable root port. Controller
    /// qualification retains its original all-ports-powered requirement.
    fn start_with_port_policy(&mut self, fault: Fault, port_local: bool) -> Result<(), XhciError> {
        self.failed = false;
        self.armed_this_round = false;
        // The quiescence steps (src/xhci_quiesce.rs) the non-binding path
        // also takes; the handoff ran in `probe`.
        self.stage("CNR");
        quiesce::ready(&mut self.quiet(), READY_TICKS, SPIN_LIMIT).map_err(step_error)?;
        self.ownership_holds()?;
        self.stage("halt HCH");
        if !self.halted() && !self.halt() {
            return Err(XhciError::Timeout("halt before reset"));
        }
        self.stage("reset HCRST/CNR");
        self.ownership_holds()?;
        quiesce::reset(&mut self.quiet(), READY_TICKS, SPIN_LIMIT).map_err(step_error)?;
        match self.begin_dma_generation(false)? {
            GenerationMemory::Initial => {}
            GenerationMemory::Fresh { old, new } => {
                let _ = writeln!(
                    serial::Serial,
                    "XHCI DMA RETAINED stop=device-reported old-set={old} pool=fresh set={new} remaining={}",
                    DMA_BUDGET.remaining()
                );
            }
            GenerationMemory::Reclaimed { set } => {
                let _ = writeln!(
                    serial::Serial,
                    "XHCI DMA RECLAIM stop=enforced r3=confirmed set={set}"
                );
            }
        }
        let page_size = match self.pagesize {
            Some(value) => value,
            None => self.read32(self.operational(OP_PAGESIZE)),
        };
        display::update(self.function, |r| {
            r.stage = "page size/scratchpads";
            r.size = page_size;
        });
        serial::write("XHCI PAGESIZE round=");
        serial::decimal(u64::from(self.round));
        serial::write(" value=");
        serial::hex_digits(u64::from(page_size), 8);
        serial::write(if self.pagesize.is_some() {
            " source=substituted\n"
        } else {
            " source=device\n"
        });
        let page_bytes =
            scratch::page_bytes(page_size, self.scratchpads).map_err(|error| match error {
                PageSizeError::No4KiB(value) => XhciError::Refused(Refusal::PageSize(value)),
                PageSizeError::Ambiguous(value) => XhciError::Refused(Refusal::PageSizes(value)),
            })?;
        if self.scratchpads != 0 {
            self.prepare_scratchpads(page_bytes)?;
        }
        for (index, which) in pages(self.set()).enumerate() {
            if index != SCRATCHPAD_ARRAY_INDEX {
                which.clear();
            }
        }
        self.slots.reset_confirmed();
        self.command = Producer::new(COMMAND_RING_TRBS);
        self.events.reset();
        self.ep0 = [Producer::new(TRANSFER_RING_TRBS); SLOTS];
        let command_ring = self.dma_page(DmaPage::CommandRing);
        write_trb(
            command_ring,
            self.command.link_index(),
            link_trb(command_ring, false),
        );

        self.route = Route::default();
        self.active_slot = 0;
        self.addressed = rules::AddressedPorts::default();
        self.hubs = [None; 8];
        self.occupied = 0;
        if self.polled_console {
            self.reset_inputs();
        }
        self.program_slot_limit()?;
        let dcbaa = self.dma_page(DmaPage::Dcbaa);
        let array = page(self.dma_page(DmaPage::ScratchpadArray));
        if self.scratchpads != 0 {
            unsafe { core::ptr::write_volatile(page(dcbaa) as *mut u64, array) };
            fence(Ordering::SeqCst);
        }
        events::write_segment_table(self);
        self.armed_this_round = true;
        self.bus_master_on()?;
        self.power_ports(port_local)?;
        if self.scratchpads != 0 {
            self.pool.install().expect("prepared pool");
            serial::write("XHCI SCRATCHPAD INSTALLED round=");
            serial::decimal(u64::from(self.round));
            serial::write(" count=");
            serial::decimal(u64::from(self.scratchpads));
            serial::write(" page_bytes=");
            serial::decimal(page_bytes);
            serial::write(" array=");
            serial::hex(array);
            serial::write(" dcbaa=");
            serial::hex(page(dcbaa));
            serial::write("\n");
        }
        self.write64(self.operational(OP_DCBAAP), page(dcbaa));
        // Ring Cycle State 1, matching the producer's first cycle.
        self.write64(self.operational(OP_CRCR), page(command_ring) | 1);
        // The probe stays polled; the controller mode arms MSI-X only after
        // all DMA structures exist and ownership has been rechecked.
        self.write32(self.interrupter0(IR_IMAN), 1);
        self.write32(self.interrupter0(IR_IMOD), 0);
        events::program_registers(self);
        self.ownership_holds()?;
        if self.interrupt.is_some() {
            self.changing("msix configure", 0);
            self.interrupt
                .as_mut()
                .unwrap()
                .configure(u64::from(self.round))
                .map_err(XhciError::Interrupt)?;
            self.ownership_holds()?;
            self.changing("msix enable", 0);
            self.interrupt
                .as_mut()
                .unwrap()
                .enable(fault.masked())
                .map_err(XhciError::Interrupt)?;
            self.ownership_holds()?;
            self.write32(self.operational(OP_USBSTS), USBSTS_EINT);
            self.write32(self.interrupter0(IR_IMAN), 3);
            if self.read32(self.interrupter0(IR_IMAN)) & 2 == 0 {
                return self.fail(XhciError::Interrupt(xhci_irq::Error::Readback));
            }
        }
        self.ownership_holds()?;
        #[cfg(feature = "test-init")]
        let run = fault != Fault::RunTimeout;
        #[cfg(not(feature = "test-init"))]
        let run = true;
        if run {
            self.write32(
                self.operational(OP_USBCMD),
                USBCMD_RUN
                    | if self.interrupt.is_some() {
                        USBCMD_INTE
                    } else {
                        0
                    },
            );
        }
        self.wait_until("run", HALT_TICKS, |c| c.status() & USBSTS_HALTED == 0)?;
        if self.polled_console {
            self.command([0, 0, 0, rules::control(rules::TRB_NOOP_COMMAND)], true)?;
        }
        let status = self.status();
        if status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR) != 0 {
            return self.fail(XhciError::ControllerError(status));
        }
        Ok(())
    }

    fn event_available(&self) -> bool {
        events::available(self)
    }

    fn shutdown_interrupts(&mut self) -> Result<bool, XhciError> {
        self.ownership_holds()?;
        self.write32(self.interrupter0(IR_IMAN), 1);
        let interrupt_off = self.read32(self.interrupter0(IR_IMAN)) & 2 == 0;
        let command = self.read32(self.operational(OP_USBCMD));
        self.write32(self.operational(OP_USBCMD), command & !USBCMD_INTE);
        let controller_off = self.read32(self.operational(OP_USBCMD)) & USBCMD_INTE == 0;
        self.ownership_holds()?;
        self.changing("msix disable", 0);
        let transport = self.interrupt.as_mut().unwrap().disable();
        let halted = self.halt();
        self.ownership_holds()?;
        // Through the one stop authority: under enforcement the bit is
        // cleared only after the halt was read back (audit #10).
        let dma_off = crate::contain::fence(Path::XhciShutdown, self.function, halted);
        let _ = self.read32(self.operational(OP_USBSTS));
        let start = ticks();
        let tsc = unsafe { core::arch::x86_64::_rdtsc() };
        while self.interrupt.as_ref().unwrap().pending() {
            if ticks().wrapping_sub(start) > HALT_TICKS
                || unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(tsc) > 1 << 34
            {
                return Err(XhciError::Interrupt(xhci_irq::Error::Drain));
            }
            wait_tick()?;
        }
        if !interrupt_off || !controller_off || !dma_off {
            return Err(XhciError::Interrupt(xhci_irq::Error::Readback));
        }
        transport.map_err(XhciError::Interrupt)?;
        let seen = xhci_interrupt::STATE.snapshot();
        serial::write("XHCI IRQ DRAINED generation=");
        serial::decimal(seen.generation);
        let _ = write!(serial::Serial, " count={}", seen.delivered());
        serial::write(" late=");
        serial::decimal(seen.late);
        serial::write("\n");
        Ok(halted)
    }

    /// Leave a real device MSI pending in IRR while IF is clear. Retirement
    /// then drains that delivery through the retained ISR as a late IRQ.
    #[cfg(feature = "test-init")]
    fn post_late_msi(&mut self) -> Result<(), XhciError> {
        let ring = self.dma_page(DmaPage::CommandRing);
        let slot = self.command.claim();
        write_trb(
            ring,
            slot.index,
            [
                0,
                0,
                0,
                with_cycle(rules::control(rules::TRB_NOOP_COMMAND), slot.cycle),
            ],
        );
        if let Some(cycle) = slot.link {
            write_trb(ring, self.command.link_index(), link_trb(ring, cycle));
        }
        self.ownership_holds()?;
        self.doorbell(0, 0);
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        while !self.interrupt.as_ref().unwrap().pending() {
            if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) > 1 << 32 {
                return Err(XhciError::Interrupt(xhci_irq::Error::Drain));
            }
            core::hint::spin_loop();
        }
        serial::write("XHCI LATE MSI PENDING source=device\n");
        Ok(())
    }

    fn irq_quiet(&self) -> bool {
        let before = xhci_interrupt::STATE.snapshot();
        let start = ticks();
        while ticks().wrapping_sub(start) < 20 {
            if wait_tick().is_err() {
                return false;
            }
        }
        let after = xhci_interrupt::STATE.snapshot();
        let pending = self.interrupt.as_ref().is_some_and(|route| route.pending());
        let quiet = before == after && !pending;
        serial::write(if quiet {
            "XHCI IRQ QUIET generation="
        } else {
            "XHCI IRQ NOT QUIET generation="
        });
        serial::decimal(after.generation);
        serial::write(" late=");
        serial::decimal(after.late);
        serial::write("\n");
        quiet
    }

    /// The credited event consumer; see `events::next`.
    fn next_event(&mut self) -> Result<Next, XhciError> {
        events::next(self)
    }

    /// See `events::route_proven`.
    fn route_proven(&self) -> Result<(), XhciError> {
        events::route_proven(self)
    }

    /// Consumes events until the one answering `wait` arrives. Returns its
    /// completion code and slot ID. Interrupt credit is `next_event`'s: a
    /// valid event at the rescan after a re-arm needs no second edge; any
    /// other uncredited event has a bounded wait and a final rescan.
    fn wait_event(
        &mut self,
        wait: Wait,
        limit: u64,
        what: &'static str,
    ) -> Result<(u8, u8), XhciError> {
        let bounds = self.transfer_bounds(wait);
        let start = ticks();
        let mut spins = 0u32;
        let mut consumed = 0u32;
        #[cfg(feature = "test-init")]
        if let Some(route) = self.interrupt.as_ref()
            && self.fault == Fault::InterruptStorm
        {
            serial::write("XHCI FAULT INJECTED interrupt-storm source=software-entry\n");
            let fence = route.inject_storm();
            let state = |fenced| if fenced { "fenced" } else { "armed" };
            serial::write("XHCI STORM FENCE transport=");
            serial::write(fence.transport);
            serial::write(" before=");
            serial::write(state(fence.before));
            serial::write(" budget=");
            serial::write(state(fence.budget));
            serial::write(" after=");
            serial::write(state(fence.after));
            serial::write("\n");
        }
        loop {
            if self.interrupt.is_some()
                && let Err(error) = xhci_interrupt::STATE.check()
            {
                return self.fail(XhciError::Interrupt(error));
            }
            let next = match self.next_event() {
                Ok(next) => next,
                Err(error @ XhciError::Interrupt(_)) => return self.fail(error),
                Err(error) => return Err(error),
            };
            match next {
                Next::Event(event) => {
                    consumed += 1;
                    if consumed > EVENT_BUDGET {
                        return self.fail(XhciError::EventStorm);
                    }
                    if self.polled_console && self.accept_input(event)? {
                        continue;
                    }
                    match rules::judge(event, wait, bounds) {
                        Verdict::Complete { code, slot, .. } => return Ok((code, slot)),
                        Verdict::PortChange { .. } => self.port_events += 1,
                        Verdict::Short { residual } => self.short = Some(residual),
                        Verdict::Unexpected(event) => {
                            return self.fail(XhciError::Unexpected(event));
                        }
                    }
                    continue;
                }
                // Bounded by the gate's IRQ_WAIT_TICKS, then its final rescan.
                Next::Uncredited => {
                    if let Err(error) = wait_tick() {
                        return self.fail(error);
                    }
                    continue;
                }
                Next::Empty => {}
            }
            let status = self.status();
            if status & (USBSTS_HOST_SYSTEM_ERROR | USBSTS_HOST_CONTROLLER_ERROR) != 0 {
                return self.fail(XhciError::ControllerError(status));
            }
            if spins < SPIN_LIMIT {
                spins += 1;
                core::hint::spin_loop();
                continue;
            }
            if ticks().wrapping_sub(start) > limit {
                return self.fail(XhciError::Timeout(what));
            }
            if let Err(error) = wait_tick() {
                return self.fail(error);
            }
        }
    }

    /// Consumes whatever is already on the event ring while nothing is
    /// outstanding: only port status changes may be there.
    fn drain(&mut self) -> Result<(), XhciError> {
        for _ in 0..EVENT_BUDGET {
            match events::drain_port_change(self)? {
                None => return Ok(()),
                Some(_) => self.port_events += 1,
            }
        }
        self.fail(XhciError::EventStorm)
    }

    /// Submits one command TRB and waits for its completion. Returns the
    /// slot ID the completion names.
    fn command(&mut self, trb: [u32; 4], ring_doorbell: bool) -> Result<u8, XhciError> {
        if self.failed {
            return Err(XhciError::Failed);
        }
        let pointer = self.submit_command(trb, ring_doorbell);
        let (code, slot_id) =
            self.wait_event(Wait::Command { trb: pointer }, COMMAND_TICKS, "command")?;
        self.confirm_command(
            pointer,
            rules::trb_type(trb[3]),
            (trb[3] >> 24) as u8,
            code,
            slot_id,
        )?;
        Ok(slot_id)
    }

    /// Publish one TRB. The caller owns the outstanding command until its
    /// matching completion or the controller's failure path.
    fn submit_command(&mut self, trb: [u32; 4], ring_doorbell: bool) -> u64 {
        let ring = self.dma_page(DmaPage::CommandRing);
        let slot = self.command.claim();
        write_trb(
            ring,
            slot.index,
            [trb[0], trb[1], trb[2], with_cycle(trb[3], slot.cycle)],
        );
        if let Some(cycle) = slot.link {
            write_trb(ring, self.command.link_index(), link_trb(ring, cycle));
        }
        if ring_doorbell {
            self.doorbell(0, 0);
        }
        page(ring) + slot.index as u64 * rules::TRB_BYTES
    }

    fn confirm_command(
        &mut self,
        pointer: u64,
        kind: u32,
        expected_slot: u8,
        code: u8,
        slot: u8,
    ) -> Result<(), XhciError> {
        self.commands += 1;
        self.last_command = pointer;
        // A Configure Endpoint refusal can retire this candidate alone.
        // It must name the same slot before the caller acts on its code.
        if !rules::completion_names_slot(kind, expected_slot, code, slot) {
            return self.fail(XhciError::SlotId(slot));
        }
        if code != rules::COMPLETION_SUCCESS {
            return Err(XhciError::Command { kind, code });
        }
        Ok(())
    }

    fn transfer_bounds(&self, wait: Wait) -> (u64, u64) {
        let Wait::Transfer { slot, .. } = wait else {
            return (0, 0);
        };
        if self.polled_console {
            let base = page(self.portable_pages().ep0) + self.slot_offset();
            return (
                base,
                base + self.portable_ep0.link_index() as u64 * rules::TRB_BYTES,
            );
        }
        let base = page(SlotPointers::of(self.set(), slot).ep0);
        (
            base,
            base + self.ep0[usize::from(slot - 1)].link_index() as u64 * rules::TRB_BYTES,
        )
    }

    fn slot_pages(&self, handle: SlotHandle) -> Result<SlotPointers, XhciError> {
        if self.slots.live(handle) {
            Ok(SlotPointers::of(self.set(), handle.id()))
        } else {
            Err(XhciError::StaleSlot(handle.id()))
        }
    }

    fn claim_slot(&mut self, id: u8) -> Result<SlotHandle, XhciError> {
        match self.slots.claim(id) {
            Some(handle) => Ok(handle),
            None => self.fail(XhciError::SlotId(id)),
        }
    }

    fn enable_endpoint(&mut self, handle: SlotHandle, endpoint: u8) -> Result<(), XhciError> {
        if self.slots.enable_endpoint(handle, endpoint) {
            Ok(())
        } else {
            self.fail(XhciError::StaleSlot(handle.id()))
        }
    }

    fn push_ep0(
        &mut self,
        handle: SlotHandle,
        trb: [u32; 4],
        hold: bool,
    ) -> Result<(u64, u32), XhciError> {
        let ring = self.slot_pages(handle)?.ep0;
        let producer = &mut self.ep0[usize::from(handle.id() - 1)];
        let slot = producer.claim();
        let owned = with_cycle(trb[3], slot.cycle);
        let written = if hold {
            with_cycle(trb[3], !slot.cycle)
        } else {
            owned
        };
        write_trb(ring, slot.index, [trb[0], trb[1], trb[2], written]);
        if let Some(cycle) = slot.link {
            write_trb(ring, producer.link_index(), link_trb(ring, cycle));
        }
        Ok((page(ring) + slot.index as u64 * rules::TRB_BYTES, owned))
    }

    /// One control transfer with an IN data stage of `length` bytes into
    /// the DATA page. A device-local transfer error retires only that slot;
    /// other errors fail the controller because endpoint recovery is absent.
    fn control_in(&mut self, handle: SlotHandle, setup: u64, length: u16) -> Result<(), XhciError> {
        if self.failed {
            return Err(XhciError::Failed);
        }
        let data = self.slot_pages(handle)?.data;
        zero(data);
        let buffer = page(data);
        // The Setup TRB is held (inverted cycle) until the whole transfer is
        // written, then handed over in one store before the doorbell.
        let (first, setup_control) = self.push_ep0(
            handle,
            [
                setup as u32,
                (setup >> 32) as u32,
                8,
                rules::control(rules::TRB_SETUP) | rules::TRB_IDT | rules::SETUP_IN_DATA,
            ],
            true,
        )?;
        let (data_trb, _) = self.push_ep0(
            handle,
            [
                buffer as u32,
                (buffer >> 32) as u32,
                u32::from(length),
                rules::control(rules::TRB_DATA) | rules::DIRECTION_IN | rules::TRB_ISP,
            ],
            false,
        )?;
        // Status stage OUT (direction bit clear) after an IN data stage.
        let (last, _) = self.push_ep0(
            handle,
            [0, 0, 0, rules::control(rules::TRB_STATUS) | rules::TRB_IOC],
            false,
        )?;
        fence(Ordering::SeqCst);
        unsafe { core::ptr::write_volatile((first + 12) as *mut u32, setup_control) };
        self.short = None;
        self.doorbell(handle.id(), u32::from(EP0));
        let wait = Wait::Transfer {
            first,
            data: data_trb,
            last,
            slot: handle.id(),
            endpoint: EP0,
        };
        let (code, _) = self.wait_event(wait, TRANSFER_TICKS, "transfer")?;
        if code != rules::COMPLETION_SUCCESS {
            let error = XhciError::Transfer { code };
            if Self::device_failure(&error) {
                return Err(error);
            }
            return self.fail(error);
        }
        let got = self.short.take().map_or(u32::from(length), |residual| {
            u32::from(length).saturating_sub(residual)
        });
        if got != u32::from(length) {
            // The transfer itself completed; the ring is consistent, so
            // this is a refusal of the data, not a controller failure.
            return Err(XhciError::Short {
                expected: length,
                got,
            });
        }
        self.transfers += 1;
        Ok(())
    }

    fn read_descriptor(&mut self, handle: SlotHandle, length: u16) -> Result<[u8; 18], XhciError> {
        self.control_in(
            handle,
            rules::get_descriptor_setup(rules::DESCRIPTOR_DEVICE, 0, length),
            length,
        )?;
        let mut bytes = [0u8; 18];
        let data = page(self.slot_pages(handle)?.data) as *const u8;
        for (index, byte) in bytes.iter_mut().enumerate().take(usize::from(length)) {
            *byte = unsafe { core::ptr::read_volatile(data.add(index)) };
        }
        Ok(bytes)
    }

    fn context(&self, which: *mut Page, index: u64, dword: u64) -> *mut u32 {
        word(which, index * self.layout.context_bytes + 4 * dword)
    }

    /// Port reset for a USB 2 port; a USB 3 port enables itself when its
    /// link trains, so one already enabled is left alone.
    fn reset_port(&mut self, port: u8) -> Result<u32, XhciError> {
        let offset = self.portsc(port);
        let value = self.read32(offset);
        // Disable Slot retires HC state, not the USB address of the
        // peripheral. Return an already enabled USB2 device to address
        // zero before a fresh installer scan (including a hub rescan).
        let reset = if self.polled_console && self.protocol(port) == "usb2" {
            Some((rules::PORTSC_PR, rules::PORTSC_PRC))
        } else {
            rules::reset_bits(value, self.protocol(port) == "usb3")
        };
        let Some((reset, done)) = reset else {
            return Ok(value);
        };
        self.ownership_holds()?;
        self.write32(
            offset,
            rules::portsc_neutral(value) | (value & done) | reset,
        );
        self.wait_until("port reset", PORT_RESET_TICKS, |c| {
            c.read32(offset) & (done | rules::PORTSC_PR) == done
        })?;
        self.ownership_holds()?;
        let value = self.read32(offset);
        self.observe_port(port, value);
        self.write32(offset, rules::portsc_neutral(value) | done);
        if value & rules::PORTSC_PED == 0 {
            return Err(XhciError::PortNotEnabled(value));
        }
        Ok(value)
    }

    /// Enable Slot, Address Device, and the device descriptor. Leaves the
    /// slot enabled; returns its ID with the descriptor.
    fn enumerate(&mut self, port: u8) -> Result<(SlotHandle, u32, DeviceDescriptor), XhciError> {
        let portsc = self.reset_port(port)?;
        let speed = rules::port_speed(portsc);
        self.address_console(port, speed, absd_kernel::usb_hub::Route::default())
    }

    fn address_console(
        &mut self,
        port: u8,
        speed: u8,
        route: absd_kernel::usb_hub::Route,
    ) -> Result<(SlotHandle, u32, DeviceDescriptor), XhciError> {
        let initial = rules::initial_max_packet(speed).ok_or(XhciError::UnsupportedSpeed(speed))?;
        let slot_id = self.command([0, 0, 0, rules::control(rules::TRB_ENABLE_SLOT)], true)?;
        let handle = self.claim_slot(slot_id)?;
        let addressed = (|| -> Result<(SlotHandle, u32, DeviceDescriptor), XhciError> {
            self.routes[usize::from(slot_id - 1)] = route;
            let pages = self.slot_pages(handle)?;
            let input = self.dma_page(DmaPage::InputContext);
            let output = pages.output;
            let ring = pages.ep0;
            zero(input);
            zero(output);
            zero(ring);
            let producer = &mut self.ep0[usize::from(slot_id - 1)];
            *producer = Producer::new(TRANSFER_RING_TRBS);
            write_trb(ring, producer.link_index(), link_trb(ring, false));
            let ep0 = |max_packet: u16| -> [u32; 5] {
                let dequeue = page(ring) | 1;
                [
                    0,
                    // Max Packet Size, EP Type 4 (control), CErr 3.
                    (u32::from(max_packet) << 16) | (4 << 3) | (3 << 1),
                    dequeue as u32,
                    (dequeue >> 32) as u32,
                    // Average TRB Length.
                    8,
                ]
            };
            unsafe {
                // Input Control Context: add the slot and endpoint zero.
                core::ptr::write_volatile(self.context(input, 0, 1), 0b11);
                for (index, value) in route.context(port, speed, 1).into_iter().enumerate() {
                    core::ptr::write_volatile(self.context(input, 1, index as u64), value);
                }
                for (dword, value) in ep0(initial).iter().enumerate() {
                    core::ptr::write_volatile(self.context(input, 2, dword as u64), *value);
                }
                let entry = page(self.dma_page(DmaPage::Dcbaa)) + 8 * u64::from(slot_id);
                core::ptr::write_volatile(entry as *mut u64, page(output));
            }
            fence(Ordering::SeqCst);
            let address_device = |slot: u8| {
                [
                    page(input) as u32,
                    (page(input) >> 32) as u32,
                    0,
                    rules::control(rules::TRB_ADDRESS_DEVICE) | (u32::from(slot) << 24),
                ]
            };
            self.command(address_device(slot_id), true)?;
            self.enable_endpoint(handle, EP0)?;
            let state = unsafe { core::ptr::read_volatile(self.context(output, 0, 3)) };
            if state >> 27 != SLOT_STATE_ADDRESSED || state & 0xff == 0 {
                return self.fail(XhciError::NotAddressed(state));
            }
            let address = state & 0xff;

            let max_packet = self
                .read_descriptor(handle, 8)
                .and_then(|prefix| rules::max_packet0(&prefix).map_err(XhciError::Descriptor))?;
            if max_packet != initial {
                // Full speed: endpoint zero's real packet size, by Evaluate
                // Context with only endpoint zero's add flag.
                zero(input);
                unsafe {
                    core::ptr::write_volatile(self.context(input, 0, 1), 0b10);
                    for (dword, value) in ep0(max_packet).iter().enumerate().take(2) {
                        core::ptr::write_volatile(self.context(input, 2, dword as u64), *value);
                    }
                }
                fence(Ordering::SeqCst);
                let mut evaluate = address_device(slot_id);
                evaluate[3] =
                    rules::control(rules::TRB_EVALUATE_CONTEXT) | (u32::from(slot_id) << 24);
                self.command(evaluate, true)?;
                serial::write("XHCI EP0 PACKET UPDATED from=");
                serial::decimal(u64::from(initial));
                serial::write(" to=");
                serial::decimal(u64::from(max_packet));
                serial::write("\n");
            }
            #[cfg(feature = "test-init")]
            if self.fault == Fault::ShortRead {
                serial::write("XHCI FAULT INJECTED short-read\n");
                let setup = rules::get_descriptor_setup(rules::DESCRIPTOR_DEVICE, 0, 64);
                match self.control_in(handle, setup, 64) {
                    Err(XhciError::Short { expected, got }) => {
                        serial::write("XHCI SHORT REFUSED expected=");
                        serial::decimal(u64::from(expected));
                        serial::write(" got=");
                        serial::decimal(u64::from(got));
                        serial::write("\n");
                    }
                    Ok(()) => serial::write("XHCI SHORT ACCEPTED\n"),
                    Err(other) => return Err(other),
                }
            }
            let bytes = self.read_descriptor(handle, rules::DEVICE_DESCRIPTOR_BYTES)?;
            let descriptor = rules::device_descriptor(&bytes).map_err(XhciError::Descriptor)?;
            for _ in 0..REREADS {
                if self
                    .read_descriptor(handle, rules::DEVICE_DESCRIPTOR_BYTES)
                    .map_err(|error| {
                        if matches!(error, XhciError::Short { .. }) {
                            XhciError::DescriptorChanged
                        } else {
                            error
                        }
                    })?
                    != bytes
                {
                    return self.fail(XhciError::DescriptorChanged);
                }
            }
            Ok((handle, address, descriptor))
        })();
        match addressed {
            Err(error) if Self::device_failure(&error) => self.reject_descriptor(handle, error),
            result => result,
        }
    }

    fn reject_descriptor<T>(
        &mut self,
        handle: SlotHandle,
        error: XhciError,
    ) -> Result<T, XhciError> {
        if Self::device_failure(&error) {
            self.disable_slot(handle)?;
        }
        Err(error)
    }

    fn idle_ep0_retirement(&self, handle: SlotHandle) -> Result<slots::Retirement, XhciError> {
        let mut retirement = self
            .slots
            .retirement(handle)
            .ok_or(XhciError::StaleSlot(handle.id()))?;
        // Every caller consumed the only EP0 TD's status event before
        // retirement. EP0 is idle with no outstanding transfer events.
        retirement.endpoint_already_stopped(EP0);
        Ok(retirement)
    }

    fn disable_slot(&mut self, handle: SlotHandle) -> Result<(), XhciError> {
        let result = (|| {
            let mut retirement = self.idle_ep0_retirement(handle)?;
            while let Some(command) = retirement.command() {
                self.ownership_holds()?;
                self.command(slot_command(handle, command), true)?;
                retirement.confirm();
            }
            self.finish_retirement(handle, &retirement)
        })();
        if result.is_err() {
            self.quarantine_slots();
        }
        result
    }

    fn finish_retirement(
        &mut self,
        handle: SlotHandle,
        retirement: &slots::Retirement,
    ) -> Result<(), XhciError> {
        self.ownership_holds()?;
        let set = self.set();
        let dcbaa = self.dma_page(DmaPage::Dcbaa);
        if !self.slots.finish(retirement, |effect| match effect {
            slots::Effect::ClearDcbaa(id) => {
                let entry = page(dcbaa) + 8 * u64::from(id);
                unsafe { core::ptr::write_volatile(entry as *mut u64, 0) };
                fence(Ordering::SeqCst);
            }
            slots::Effect::ZeroPages(id) => {
                for which in SlotPointers::of(set, id).pages() {
                    zero(which);
                }
            }
        }) {
            return Err(XhciError::SlotRetirement(handle.id()));
        }
        let _ = writeln!(
            serial::Serial,
            "XHCI SLOT DMA slot={} set={} evidence=DEVICE-REPORTED assumption=DEVICE-TRUST boundary=disable reuse=controller-pool",
            handle.id(),
            set.index()
        );
        Ok(())
    }

    fn quarantine_slots(&mut self) {
        self.failed = true;
        self.pool.quarantine();
        self.slots.quarantine(notify_slot_closed);
    }

    fn fail_slots(&mut self) {
        self.slots.fail(notify_slot_closed);
    }

    /// Every root port: reported, its change bits cleared. The first port
    /// with a device connected.
    fn scan(&mut self, round: u32) -> Option<u8> {
        let mut first = None;
        let mut connected = 0;
        for port in 1..=self.layout.max_ports {
            let offset = self.portsc(port);
            let value = self.read32(offset);
            self.write32(
                offset,
                rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
            );
            if value & rules::PORTSC_CCS == 0 {
                continue;
            }
            connected += 1;
            first.get_or_insert(port);
            serial::write("XHCI PORT round=");
            serial::decimal(u64::from(round));
            serial::write(" port=");
            serial::decimal(u64::from(port));
            serial::write(" connected speed=");
            serial::write(rules::speed_name(rules::port_speed(value)));
            serial::write(" protocol=");
            serial::write(self.protocol(port));
            serial::write(if value & rules::PORTSC_PP != 0 {
                " power=1"
            } else {
                " power=0"
            });
            serial::write("\n");
        }
        serial::write("XHCI PORTS round=");
        serial::decimal(u64::from(round));
        serial::write(" connected=");
        serial::decimal(connected);
        serial::write("\n");
        first
    }

    fn protocol(&self, port: u8) -> &'static str {
        let within = |range: Option<(u8, u8)>| {
            range.is_some_and(|(first, count)| {
                port >= first && u16::from(port) < u16::from(first) + u16::from(count)
            })
        };
        if within(self.ports.usb3)
            || self.ports.super_ports[usize::from(port / 64)] & (1 << (port % 64)) != 0
        {
            "usb3"
        } else if within(self.ports.usb2)
            || self.ports.usb2_ports[usize::from(port / 64)] & (1 << (port % 64)) != 0
        {
            "usb2"
        } else {
            "unknown"
        }
    }

    /// Waits for `port` (or any port, if `None`) to reach `connected`,
    /// consuming port-change events meanwhile.
    fn await_port(&mut self, port: Option<u8>, connected: bool) -> Result<u8, XhciError> {
        let start = ticks();
        loop {
            self.drain()?;
            for candidate in 1..=self.layout.max_ports {
                if port.is_some_and(|port| port != candidate) {
                    continue;
                }
                let offset = self.portsc(candidate);
                let value = self.read32(offset);
                if (value & rules::PORTSC_CCS != 0) == connected {
                    self.write32(
                        offset,
                        rules::portsc_neutral(value) | (value & rules::PORTSC_CHANGES),
                    );
                    return Ok(candidate);
                }
            }
            if ticks().wrapping_sub(start) > HOTPLUG_TICKS {
                return Err(XhciError::Timeout(if connected {
                    "attach"
                } else {
                    "detach"
                }));
            }
            wait_tick()?;
        }
    }

    fn round(&mut self, round: u32, plan: Plan) -> Result<(), XhciError> {
        self.round = round;
        if let Err(error) = self.start(plan.fault) {
            if matches!(self.pool.state(), PoolState::Prepared { .. }) {
                // Abandon only the preparation metadata. In a contain
                // boot the array may already have been granted.
                self.pool.abandon().expect("prepared pool");
                serial::write("XHCI SCRATCHPAD ABANDONED state=prepared\n");
            }
            return Err(error);
        }
        line("XHCI RUNNING round=", round, "");
        if self.observe {
            self.observed(round)?;
        }
        #[cfg(feature = "test-init")]
        if plan.fault == Fault::EarlyReclaim {
            serial::write("XHCI FAULT INJECTED early-reclaim\n");
            let set = self.set_id();
            if self
                .pool
                .reclaim(None, pci::requester(self.function), set)
                .is_ok()
            {
                return self.fail(XhciError::Failed);
            }
            let _ = writeln!(
                serial::Serial,
                "XHCI SCRATCHPAD REUSE REFUSED state=installed halted={} bus_master={}",
                u8::from(self.halted()),
                u8::from(pci::bus_master(self.function))
            );
        }
        let noop = [0, 0, 0, rules::control(rules::TRB_NOOP_COMMAND)];
        #[cfg(feature = "test-init")]
        match plan.fault {
            Fault::CommandTimeout => {
                serial::write("XHCI FAULT INJECTED command-timeout\n");
                self.command(noop, false)?;
            }
            Fault::ForeignEvent => {
                let link = page(self.dma_page(DmaPage::CommandRing))
                    + self.command.link_index() as u64 * rules::TRB_BYTES;
                serial::write("XHCI FAULT INJECTED foreign-event\n");
                self.drain()?;
                self.substitute = Some([
                    link as u32,
                    (link >> 32) as u32,
                    u32::from(rules::COMPLETION_SUCCESS) << 24,
                    rules::control(rules::EVENT_COMMAND_COMPLETION),
                ]);
                self.command(noop, true)?;
            }
            Fault::MalformedEvent => {
                serial::write("XHCI FAULT INJECTED malformed-event\n");
                self.drain()?;
                self.substitute = Some([0, 0, 0, rules::control(rules::TRB_NORMAL)]);
                self.command(noop, true)?;
            }
            _ => {}
        }
        for _ in 0..NOOPS {
            self.command(noop, true)?;
        }
        if let Err(error) = self.route_proven() {
            return self.fail(error);
        }
        serial::write("XHCI COMMAND RING OK round=");
        serial::decimal(u64::from(round));
        serial::write(" noops=");
        serial::decimal(u64::from(NOOPS));
        serial::write(" command_ring_wraps=");
        serial::decimal(self.command.wraps());
        serial::write(" event_ring_wraps=");
        serial::decimal(self.events.wraps());
        serial::write("\n");
        #[cfg(feature = "test-init")]
        if plan.fault == Fault::StaleEvent {
            serial::write("XHCI FAULT INJECTED stale-event\n");
            self.drain()?;
            let stale = self.last_command;
            self.substitute = Some([
                stale as u32,
                (stale >> 32) as u32,
                u32::from(rules::COMPLETION_SUCCESS) << 24,
                rules::control(rules::EVENT_COMMAND_COMPLETION),
            ]);
            self.command(noop, true)?;
        }
        #[cfg(feature = "test-init")]
        if plan.fault == Fault::BadSlot {
            // Address Device for a slot never enabled: the controller's own
            // refusal, which must not disturb what follows.
            let input = page(self.dma_page(DmaPage::InputContext));
            match self.command(
                [
                    input as u32,
                    (input >> 32) as u32,
                    0,
                    rules::control(rules::TRB_ADDRESS_DEVICE)
                        | (u32::from(self.slots.limit() + 1) << 24),
                ],
                true,
            ) {
                Err(XhciError::Command { code, .. }) => {
                    serial::write("XHCI BAD SLOT REFUSED code=");
                    serial::write(rules::completion_name(code));
                    serial::write("(");
                    serial::decimal(u64::from(code));
                    serial::write(")\n");
                }
                Ok(_) => serial::write("XHCI BAD SLOT ACCEPTED\n"),
                Err(other) => return Err(other),
            }
        }
        let Some(port) = self.scan(round) else {
            line("XHCI NO DEVICE round=", round, "");
            return Ok(());
        };
        let (slot_id, _) = self.enumerated(round, port)?;
        if plan.hotplug {
            line("XHCI AWAIT DETACH port=", u32::from(port), "");
            let port = self.await_port(Some(port), false)?;
            line("XHCI DETACHED port=", u32::from(port), "");
            self.disable_slot(slot_id)?;
            line("XHCI AWAIT ATTACH round=", round, "");
            let port = self.await_port(None, true)?;
            line("XHCI ATTACHED port=", u32::from(port), "");
            let (slot_id, _) = self.enumerated(round, port)?;
            self.disable_slot(slot_id)?;
        } else {
            self.disable_slot(slot_id)?;
        }
        Ok(())
    }

    /// Qualification only: names the controller's structures and keeps it
    /// running long enough for the host to pause the guest and read them
    /// (scripts/xhci-observe.py), from the device's own DCBAAP onwards.
    fn observed(&mut self, round: u32) -> Result<(), XhciError> {
        serial::write("XHCI OBSERVE READY round=");
        serial::decimal(u64::from(round));
        serial::write(" bar=");
        serial::hex(self.bar);
        serial::write(" operational=");
        serial::hex(self.layout.operational);
        serial::write(" scratchpads=");
        serial::decimal(u64::from(self.scratchpads));
        serial::write("\n");
        let start = ticks();
        while ticks().wrapping_sub(start) <= OBSERVE_TICKS {
            wait_tick()?;
        }
        line("XHCI OBSERVE DONE round=", round, "");
        Ok(())
    }

    fn enumerated(
        &mut self,
        round: u32,
        port: u8,
    ) -> Result<(SlotHandle, DeviceDescriptor), XhciError> {
        let (slot_id, address, descriptor) = self.enumerate(port)?;
        serial::write("XHCI DEVICE round=");
        serial::decimal(u64::from(round));
        serial::write(" port=");
        serial::decimal(u64::from(port));
        serial::write(" slot=");
        serial::decimal(u64::from(slot_id.id()));
        serial::write(" address=");
        serial::decimal(u64::from(address));
        serial::write(" usb=");
        serial::hex_digits(u64::from(descriptor.usb), 4);
        serial::write(" class=");
        serial::hex_digits(u64::from(descriptor.class), 2);
        serial::write(" vendor=");
        serial::hex_digits(u64::from(descriptor.vendor), 4);
        serial::write(" product=");
        serial::hex_digits(u64::from(descriptor.product), 4);
        serial::write(" max_packet0=");
        serial::decimal(u64::from(descriptor.max_packet0));
        serial::write(" configurations=");
        serial::decimal(u64::from(descriptor.configurations));
        serial::write("\n");
        serial::write("XHCI EP0 OK round=");
        serial::decimal(u64::from(round));
        serial::write(" reads=");
        serial::decimal(u64::from(REREADS) + 2);
        serial::write(" transfer_ring_wraps=");
        serial::decimal(self.ep0[usize::from(slot_id.id() - 1)].wraps());
        serial::write("\n");
        Ok((slot_id, descriptor))
    }
}

fn notify_slot_closed(handle: SlotHandle, consumer: slots::Consumer) {
    match consumer {
        slots::Consumer::Pcm => {
            let _ = writeln!(
                serial::Serial,
                "XHCI SLOT CLOSED slot={} consumer=pcm",
                handle.id()
            );
        }
        slots::Consumer::Pointer => {
            keyboard::pointer_lost();
            let _ = writeln!(
                serial::Serial,
                "XHCI SLOT CLOSED slot={} consumer=pointer",
                handle.id()
            );
        }
        slots::Consumer::Keyboard => {
            crate::syscalls::keyboard::source_live(false);
            let _ = writeln!(
                serial::Serial,
                "XHCI SLOT CLOSED slot={} consumer=keyboard",
                handle.id()
            );
        }
    }
}

fn slot_command(handle: SlotHandle, command: slots::Command) -> [u32; 4] {
    let (kind, endpoint) = match command {
        slots::Command::Stop(endpoint) => (rules::TRB_STOP_ENDPOINT, endpoint),
        // Transfer State Preserve (bit 9) clear: the ring is not restarted.
        slots::Command::Reset(endpoint) => (rules::TRB_RESET_ENDPOINT, endpoint),
        slots::Command::Disable => (rules::TRB_DISABLE_SLOT, 0),
    };
    [
        0,
        0,
        0,
        rules::control(kind) | (u32::from(endpoint) << 16) | (u32::from(handle.id()) << 24),
    ]
}

fn line(prefix: &str, value: u32, suffix: &str) {
    serial::write(prefix);
    serial::decimal(u64::from(value));
    serial::write(suffix);
    serial::write("\n");
}

fn report(prefix: &str, error: XhciError) {
    serial::write(prefix);
    let _ = write!(serial::Serial, "{error:?}");
    serial::write("\n");
}

/// The handoff's view of the legacy registers (real, or the model's).
struct Legacy<'a> {
    controller: &'a Controller,
    offset: u64,
}

impl LegacyAccess for Legacy<'_> {
    fn read_legsup(&mut self) -> u32 {
        let value = self.controller.read32(self.offset);
        display::update(self.controller.function, |r| {
            r.owners.get_or_insert((value, value)).1 = value
        });
        value
    }
    fn request_os(&mut self) {
        self.controller.write8(self.offset + 3, 1);
    }
    fn installer(&self) -> bool {
        protected_installer()
    }
    fn clear_bios(&mut self) {
        let value = self.read_legsup();
        let owners = legacy::LEGSUP_BIOS_OWNED | legacy::LEGSUP_OS_OWNED;
        if !self.installer() || value == u32::MAX || value & owners != owners {
            return;
        }
        display::update(self.controller.function, |r| r.forced = true);
        let byte = (value >> 16) as u8;
        self.controller.write8(self.offset + 2, byte & !1);
    }
    fn withdraw_os(&mut self) {
        self.controller.write8(self.offset + 3, 0);
    }
    fn read_control(&mut self) -> u32 {
        self.controller.read32(self.offset + 4)
    }
    fn write_control(&mut self, value: u32) {
        self.controller.write32(self.offset + 4, value);
    }
    fn now(&mut self) -> u64 {
        ticks()
    }
    fn pause(&mut self) -> bool {
        wait_tick().is_ok()
    }
}

/// The quiescence sequence's view of one controller (src/xhci_quiesce.rs):
/// the same register paths, model checks and clock as the driver's own.
struct Quiet<'a> {
    controller: &'a Controller,
    legacy: Option<Legacy<'a>>,
}

impl quiesce::Registers for Quiet<'_> {
    fn read_usbcmd(&mut self) -> u32 {
        let c = self.controller;
        c.read32(c.operational(OP_USBCMD))
    }
    fn write_usbcmd(&mut self, value: u32) {
        let c = self.controller;
        c.write32(c.operational(OP_USBCMD), value);
    }
    fn read_usbsts(&mut self) -> u32 {
        self.controller.status()
    }
    fn now(&mut self) -> u64 {
        ticks()
    }
    fn pause(&mut self) -> bool {
        wait_tick().is_ok()
    }
    fn legacy(&mut self) -> Option<&mut dyn LegacyAccess> {
        self.legacy.as_mut().map(|l| l as &mut dyn LegacyAccess)
    }
    fn clear_bus_master(&mut self) {
        self.controller.bus_master_off();
    }
    fn bus_master(&mut self) -> bool {
        pci::bus_master(self.controller.function)
    }
}

/// A quiescence step's error as the driver has always named it (a stalled
/// clock is `wait_tick`'s error, which it has already reported).
fn step_error(error: StepError) -> XhciError {
    match error {
        StepError::Timeout(what) => XhciError::Timeout(what),
        StepError::ClockStalled => XhciError::Timeout("clock stalled"),
    }
}

/// The walk's view of the extended capabilities. Every header is reported.
/// With the firmware model, the last device capability's Next pointer is
/// redirected (as read) to the model's capability.
struct Space<'a>(&'a Controller);

impl CapabilitySpace for Space<'_> {
    fn header(&mut self, offset: u64) -> u32 {
        let controller = self.0;
        controller.record_extended(offset, 4);
        #[cfg_attr(not(feature = "test-init"), allow(unused_mut))]
        let mut value = controller.read32(offset);
        #[cfg_attr(not(feature = "test-init"), allow(unused_mut))]
        let mut source = " source=device";
        #[cfg(feature = "test-init")]
        if let Some(mut model) = controller.model.get() {
            let modeled =
                offset == model.offset || (model.duplicate() && offset == model.offset + 16);
            if modeled {
                source = " source=model";
            } else if !model.spliced && offset < model.offset && (value >> 8) & 0xff == 0 {
                let gap = (model.offset - offset) / 4;
                if gap <= 0xff {
                    value |= (gap as u32) << 8;
                    model.spliced = true;
                    controller.model.set(Some(model));
                    source = " source=device next=substituted";
                }
            }
        }
        serial::write("XHCI EXTCAP offset=");
        serial::hex_digits(offset, 4);
        serial::write(" id=");
        serial::decimal(u64::from(value & 0xff));
        serial::write(" header=");
        serial::hex_digits(u64::from(value), 8);
        serial::write(source);
        serial::write("\n");
        value
    }

    fn word(&mut self, offset: u64) -> u32 {
        self.0.record_extended(offset, 4);
        self.0.read32(offset)
    }
}

/// Why `probe` did not return a controller, and what was done about it.
struct Failure {
    error: XhciError,
    /// The claimed function (None: never claimed).
    function: Option<pci::Function>,
    custody: Custody,
    /// USBCMD when the controller was left, if its registers were usable.
    usbcmd: Option<u32>,
    model: Option<ModelReport>,
    /// USBLEGSUP and USBLEGCTLSTS as left, after any withdrawal.
    legacy: Option<(u32, u32)>,
    /// ABSD turned memory decoding on; a preserving refusal turns it off.
    restore_decode: bool,
}

impl Failure {
    fn unclaimed(error: XhciError) -> Self {
        Self {
            error,
            function: None,
            custody: Custody::Preserved("unclaimed"),
            usbcmd: None,
            model: None,
            legacy: None,
            restore_decode: false,
        }
    }
}

fn report_bdf(function: pci::Function) {
    serial::hex_digits(u64::from(function.bus), 2);
    serial::write(":");
    serial::hex_digits(u64::from(function.device), 2);
    serial::write(".");
    serial::hex_digits(u64::from(function.function), 1);
}

/// Sizes and maps a claimed controller's BAR, checks its register layout
/// and walks its extended capabilities: reads only (memory decoding turned
/// on if it was off, BAR sizing restored as found). Shared by the bound
/// driver's `probe` and the deliberate non-binding (`quiesce_unbound`).
/// Returns the controller, what the walk found, and whether ABSD turned
/// memory decoding on.
#[allow(clippy::result_large_err)]
fn open(
    function: pci::Function,
    plan: Plan,
    set: usize,
) -> Result<
    (
        Controller,
        legacy::Capabilities,
        bool,
        Option<pci::Assigned>,
    ),
    Failure,
> {
    // Until ownership is known, a refusal changes nothing (memory decode,
    // if ABSD had to turn it on to read, is turned off again).
    let decode_by_absd = Cell::new(false);
    let preserve = |error, usbcmd, model: Option<ModelReport>| Failure {
        error,
        function: Some(function),
        custody: Custody::Preserved("indeterminate"),
        usbcmd,
        model,
        legacy: None,
        restore_decode: decode_by_absd.get(),
    };
    // An unassigned BAR may be given an address; any refusal below undoes it.
    display::update(function, |r| r.stage = "BAR/map/layout");
    let (bar, assigned) = pci::memory_bar_or_assign(function, 0, "xhci")
        .map_err(|error| preserve(XhciError::Refused(Refusal::Bar(error)), None, None))?;
    display::update(function, |r| {
        r.bar = Some(bar);
        r.registers = None;
    });
    // Sized once: an assigned BAR's size is the assignment's own; a
    // firmware BAR is sized with decode verified off.
    #[cfg_attr(not(feature = "test-init"), allow(unused_mut))]
    let mut bar_bytes = pci::memory_bar_sized(function, 0, assigned.as_ref())
        .map_err(|error| preserve(XhciError::Refused(Refusal::Bar(error)), None, None))?;
    #[cfg(feature = "test-init")]
    if plan.fault == Fault::BarBounds {
        bar_bytes = 0x40;
    }
    // Registers are readable only with memory decoding on. Firmware that
    // drives the controller has it on already; turning it on otherwise
    // changes nothing firmware can be using, and a preserving refusal
    // turns it off again.
    if !pci::memory_enabled(function) {
        pci::enable_memory_decode(function);
        decode_by_absd.set(true);
    }
    let registers = mmio::map(bar, bar_bytes, mmio::Cache::Uncached)
        .map_err(|error| preserve(XhciError::Refused(Refusal::Map { error, bar }), None, None))?;
    let read = |offset: u64| {
        assert!(offset + 4 <= bar_bytes);
        unsafe { core::ptr::read_volatile((registers + offset) as *const u32) }
    };
    let layout = rules::layout(
        read(CAP_CAPLENGTH) as u8,
        read(CAP_HCSPARAMS1),
        read(CAP_HCCPARAMS1),
        read(CAP_DBOFF),
        read(CAP_RTSOFF),
        bar_bytes,
    )
    .map_err(|error| preserve(XhciError::Refused(Refusal::Layout(error)), None, None))?;
    let device_hcsparams2 = read(CAP_HCSPARAMS2);
    let hcsparams2 = match plan.scratchpad_substitute() {
        Some(count) => {
            let count = count.min(scratch::COUNT_LIMIT);
            (device_hcsparams2 & !((0x1f << 21) | (0x1f << 27)))
                | ((count >> 5) << 21)
                | ((count & 0x1f) << 27)
        }
        None => device_hcsparams2,
    };
    #[cfg(feature = "test-init")]
    let model = plan.firmware.map(|behaviour| {
        let offset = layout.operational + OP_MODEL;
        assert!(offset + 24 <= layout.operational + 0x400 && offset + 24 <= bar_bytes);
        Model {
            firmware: Firmware::new(behaviour),
            offset,
            spliced: false,
        }
    });
    let mut controller = Controller {
        polled_console: false,
        bank: set,
        function,
        bar,
        registers,
        layout,
        interrupt: None,
        extended_reads: Cell::new((0, 0)),
        ports: Ports::default(),
        legacy: None,
        #[cfg(feature = "test-init")]
        model: Cell::new(model),
        scratchpads: scratch::count(hcsparams2),
        pool: Pool::new(scratch::POOL_PAGES as u32),
        dma_set: None,
        dma_used: false,
        dma_granted: false,
        recovery_blocked: false,
        recovery_reclaim: None,
        pagesize: plan.pagesize_substitute(),
        armed_this_round: false,
        round: 0,
        observe: plan.observe,
        command: Producer::new(COMMAND_RING_TRBS),
        events: events::EventRing::new(),
        slots: slots::Table::new(layout.max_slots),
        ep0: [Producer::new(TRANSFER_RING_TRBS); SLOTS],
        portable_ep0: Producer::new(TRANSFER_RING_TRBS),
        routes: [absd_kernel::usb_hub::Route::default(); SLOTS],
        route: Route::default(),
        active_slot: 0,
        addressed: rules::AddressedPorts::default(),
        hubs: [None; 8],
        occupied: 0,
        failed: false,
        #[cfg(feature = "test-init")]
        substitute: None,
        #[cfg(feature = "test-init")]
        fault: plan.fault,
        short: None,
        last_command: 0,
        commands: 0,
        transfers: 0,
        port_events: 0,
    };
    let usbcmd = |c: &Controller| c.read32(c.operational(OP_USBCMD));
    let firmware = |c: &Controller| c.model_report();
    serial::write("XHCI FOUND usbcmd=");
    serial::hex_digits(u64::from(usbcmd(&controller)), 8);
    serial::write(" usbsts=");
    serial::hex_digits(u64::from(controller.status()), 8);
    serial::write(" pci_command=");
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write("\n");
    serial::write("XHCI SCRATCHPADS required=");
    serial::decimal(u64::from(controller.scratchpads));
    serial::write(if scratch::restore(hcsparams2) {
        " spr=1"
    } else {
        " spr=0"
    });
    serial::write(" hcsparams2=");
    serial::hex_digits(u64::from(hcsparams2), 8);
    serial::write(" device_hcsparams2=");
    serial::hex_digits(u64::from(device_hcsparams2), 8);
    serial::write(if plan.scratchpad_substitute().is_some() {
        " source=substituted\n"
    } else {
        " source=device\n"
    });

    display::update(function, |r| {
        r.stage = "capabilities";
        r.slots = layout.max_slots;
        r.pads = controller.scratchpads;
        r.ac64 = layout.addresses_64;
    });
    controller.capture_registers();
    let found = legacy::walk_avoiding(
        &mut Space(&controller),
        layout.extended,
        layout.bar_bytes,
        layout.max_ports,
        layout.event_ring_registers(),
    )
    .map_err(|error| {
        preserve(
            XhciError::Refused(Refusal::Capabilities(error)),
            Some(usbcmd(&controller)),
            firmware(&controller),
        )
    })?;
    controller.legacy = found.legacy;
    if let Some(offset) = found.legacy {
        controller.record_extended(offset, 8);
    }
    controller.ports = Ports {
        usb2: found.usb2,
        usb3: found.usb3,
        custom: found.custom,
        standard: found.standard,
        usb2_ports: found.usb2_ports,
        super_ports: found.super_ports,
    };
    Ok((controller, found, decode_by_absd.get(), assigned))
}

/// Finds, claims, sizes and maps the controller, checks its register
/// layout, walks its extended capabilities, settles ownership, and checks
/// its requirements. Until ownership is settled it only reads (BAR sizing
/// aside, restored as found); a refusal then leaves the controller as
/// found. Once ABSD owns it, a refusal halts it (bounded) and takes it off
/// the bus.
// Called once per boot; a larger error value costs nothing that matters here.
#[allow(clippy::result_large_err)]
fn probe(plan: Plan, installer_set: Option<usize>) -> Result<Controller, Failure> {
    // With no `xhci-pci=` word the controller is the one the planner binds
    // (the QEMU development profile, or `dma-uncontained=xhci@BB:DD.F`
    // inside the experimental profile), when it binds one.
    let request = match (plan.controller, crate::bind::bound(dma_policy::XHCI.owner)) {
        (Ok(None), Some(function)) => Ok(Some(function)),
        (request, _) => request,
    };
    let function = pci_selection::select(
        request,
        |visit| pci::each(|function| visit(function, pci::read32(function, 0x08))),
        |function| {
            serial::write("XHCI CANDIDATE bdf=");
            report_bdf(function);
            serial::write("\n");
        },
        |function| {
            serial::write("XHCI SELECTED bdf=");
            report_bdf(function);
            serial::write(if plan.controller == Ok(None) {
                " source=default\n"
            } else {
                " source=explicit\n"
            });
            // A USB word is a bind request: before the claim, and before
            // the legacy handoff takes the controller from firmware, the
            // planner must bind this function. A controller it refuses for
            // lack of MSI-X and MSI fails as the interrupt route would have, left
            // untouched. A reserved MSI encoding (`msi-unusable`) is a
            // binding refusal: the plan keeps no encoding to report.
            if installer_set.is_none() {
                match crate::bind::refusal(dma_policy::XHCI.owner, function) {
                    None => {}
                    Some(absd_kernel::bind_admit::Why::Plan(
                        absd_kernel::bind_plan::Reason::NeedsMsi,
                    )) => return Err(XhciError::Interrupt(xhci_irq::Error::MissingMsi)),
                    Some(_) => return Err(XhciError::Refused(Refusal::Binding)),
                }
            }
            // D1: in a contain boot the operator's own checks come before
            // the claim and the handoff, so a controller it would not take
            // is never taken over (and never needs a stop).
            if !crate::contain::claim_admits(absd_kernel::amdvi::scope::Driver::Xhci, function) {
                return Err(XhciError::Refused(Refusal::Contain("operator refused")));
            }
            pci::claim(function, "xhci")
                .map(|()| function)
                .map_err(|error| XhciError::Refused(Refusal::Claim(error)))
        },
    )
    .map_err(|error| {
        match error {
            pci_selection::Error::Missing(function)
            | pci_selection::Error::WrongClass(function) => {
                serial::write("XHCI SELECTION REFUSED bdf=");
                report_bdf(function);
                serial::write(if matches!(error, pci_selection::Error::Missing(_)) {
                    " reason=missing\n"
                } else {
                    " reason=wrong-class\n"
                });
            }
            _ => {}
        }
        Failure::unclaimed(match error {
            pci_selection::Error::Absent => XhciError::Absent,
            error => XhciError::Selection(error),
        })
    })?
    .map_err(Failure::unclaimed)?;
    serial::write("XHCI CLAIMED pci_command=");
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write("\n");
    let (mut controller, found, decode_by_absd, assigned) =
        open(function, plan, installer_set.unwrap_or(0))?;
    controller.polled_console = installer_set.is_some();
    let preserve = |error, usbcmd, model: Option<ModelReport>| Failure {
        error,
        function: Some(function),
        custody: Custody::Preserved("indeterminate"),
        usbcmd,
        model,
        legacy: None,
        restore_decode: decode_by_absd,
    };
    let usbcmd = |c: &Controller| c.read32(c.operational(OP_USBCMD));
    let firmware = |c: &Controller| c.model_report();
    let layout = controller.layout;
    controller.stage("BIOS handoff");
    match found.legacy {
        None => serial::write("XHCI OWNERSHIP os-default legacy_capability=none\n"),
        Some(offset) => {
            serial::write("XHCI LEGACY offset=");
            serial::hex_digits(offset, 4);
            serial::write(" legsup=");
            serial::hex_digits(u64::from(controller.read32(offset)), 8);
            serial::write(" control=");
            serial::hex_digits(u64::from(controller.read32(offset + 4)), 8);
            serial::write("\n");
            let start = ticks();
            let outcome = quiesce::handoff(
                &mut Legacy {
                    controller: &controller,
                    offset,
                },
                HANDOFF_TICKS,
            );
            match outcome {
                Ok(done) => {
                    serial::write("XHCI OWNERSHIP CONFIRMED requested=");
                    serial::decimal(u64::from(done.requested));
                    serial::write(" waited_ticks=");
                    serial::decimal(done.waited);
                    serial::write(" initial=");
                    serial::hex_digits(u64::from(done.initial), 8);
                    serial::write(" smi_before=");
                    serial::hex_digits(u64::from(done.smi_before), 8);
                    serial::write(" smi_after=");
                    serial::hex_digits(u64::from(done.smi_after), 8);
                    serial::write("\n");
                }
                Err(error) if error.absd_owns() => {
                    return Err(release(
                        &mut controller,
                        XhciError::Refused(Refusal::Handoff(error)),
                    ));
                }
                Err(error) => {
                    controller.capture_registers();
                    serial::write("XHCI OWNERSHIP NOT ESTABLISHED elapsed_ticks=");
                    serial::decimal(ticks().wrapping_sub(start));
                    serial::write("\n");
                    // The handoff has withdrawn any request of ABSD's; what
                    // the semaphores say now decides the custody label.
                    let after = (controller.read32(offset), controller.read32(offset + 4));
                    return Err(Failure {
                        custody: Custody::Preserved(legacy::custody(error, after.0)),
                        legacy: Some(after),
                        ..preserve(
                            XhciError::Refused(Refusal::Handoff(error)),
                            Some(usbcmd(&controller)),
                            firmware(&controller),
                        )
                    });
                }
            }
        }
    }
    // ABSD owns the controller from here on.
    controller.mask_intx();
    controller.stage("capabilities");
    if let Some(content) = found.content
        && !(installer_set.is_some() && matches!(content, ContentRefusal::ProtocolSpeeds { .. }))
    {
        return Err(release(
            &mut controller,
            XhciError::Refused(match content {
                ContentRefusal::PortRange { first, count } => Refusal::PortRange { first, count },
                ContentRefusal::ProtocolSpeeds { major } => Refusal::ProtocolSpeeds { major },
            }),
        ));
    }
    controller.stage("scratchpads");
    if controller.scratchpads > scratch::POOL_PAGES as u32 {
        let error = PoolError::Exhausted {
            required: controller.scratchpads,
            limit: scratch::POOL_PAGES as u32,
        };
        return Err(release(
            &mut controller,
            XhciError::Refused(Refusal::Scratchpads(error)),
        ));
    }
    let set =
        reserve_set(controller.polled_console).map_err(|error| release(&mut controller, error))?;
    controller.dma_set = Some(set);
    controller
        .check_dma_pages(set)
        .map_err(|error| release(&mut controller, error))?;
    if crate::contain::enforced(function) {
        controller.stage("DMA containment");
        contain(&mut controller).map_err(|error| release(&mut controller, error))?;
    }
    if plan.interrupts {
        controller
            .ownership_holds()
            .map_err(|error| release(&mut controller, error))?;
        let route = xhci_interrupt::Route::prepare(
            function,
            controller.registers,
            layout,
            controller.read32(CAP_HCSPARAMS1),
            controller.extended_reads.get(),
        );
        controller.interrupt =
            Some(route.map_err(|error| release(&mut controller, XhciError::Interrupt(error)))?);
    }
    if let Some(assigned) = assigned {
        assigned.keep();
    }
    Ok(controller)
}

/// A refusal of a controller ABSD owns: halted (bounded) and off the bus,
/// only through the one stop authority (`contain::stop` on `xhci-release`).
/// In a contain boot its R2 and R3 complete first (audit #3: before, the
/// release halted after a retire whose R3 was deferred, and lifted the
/// revocation's fence to do so). Refused, or ownership lost: abandoned,
/// nothing written.
fn release(controller: &mut Controller, error: XhciError) -> Failure {
    if controller.slots.quarantined() {
        return abandon_failure(controller, error);
    }
    let function = controller.function;
    if error != XhciError::Absent {
        controller.capture_error(error);
    }
    let decided = crate::contain::stop(Path::XhciRelease, function);
    let Ok(token) = decided else {
        return abandon_failure(controller, error);
    };
    if let Err(lost) = controller.ownership_holds() {
        return abandon_failure(controller, lost);
    }
    let mut lost = None;
    crate::contain::run_owned(token, function, || {
        let halted = controller.halted() || controller.halt();
        match controller.ownership_holds() {
            Ok(()) => Some(halted),
            Err(error) => {
                lost = Some(error);
                None
            }
        }
    });
    if let Some(lost) = lost {
        return abandon_failure(controller, lost);
    }
    contain_abandon(controller);
    Failure {
        error,
        function: Some(controller.function),
        custody: Custody::Released,
        usbcmd: Some(controller.read32(controller.operational(OP_USBCMD))),
        model: controller.model_report(),
        legacy: None,
        restore_decode: false,
    }
}

/// Ownership lost, or the stop authority refused: nothing more is written
/// (the operator's retire is R2 alone: registration dropped, no Bus Master
/// Enable write; audit #10).
fn abandon_failure(controller: &mut Controller, error: XhciError) -> Failure {
    crate::contain::stop_incomplete();
    contain_abandon(controller);
    xhci_interrupt::STATE.retire();
    controller.pool.quarantine();
    Failure {
        error,
        function: Some(controller.function),
        custody: Custody::Abandoned,
        usbcmd: Some(controller.read32(controller.operational(OP_USBCMD))),
        model: controller.model_report(),
        legacy: None,
        restore_decode: false,
    }
}

fn report_abandoned(function: pci::Function, usbcmd: Option<u32>) {
    serial::write("XHCI ABANDONED owner=ownership-lost usbcmd=");
    if let Some(command) = usbcmd {
        serial::hex_digits(u64::from(command), 8);
    } else {
        serial::write("unread");
    }
    serial::write(" pci_command=");
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write(if pci::bus_master(function) {
        " bus_master=1 statics=reserved\n"
    } else {
        " bus_master=0 statics=reserved\n"
    });
}

/// A controller ABSD did not take: its command register and USBCMD as
/// left, which must equal what was found.
fn report_preserved(
    function: pci::Function,
    owner: &str,
    usbcmd: Option<u32>,
    legacy: Option<(u32, u32)>,
) {
    serial::write("XHCI PRESERVED owner=");
    serial::write(owner);
    serial::write(" usbcmd=");
    match usbcmd {
        Some(value) => serial::hex_digits(u64::from(value), 8),
        None => serial::write("unread"),
    }
    serial::write(" pci_command=");
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write(if pci::bus_master(function) {
        " bus_master=1"
    } else {
        " bus_master=0"
    });
    if let Some((legsup, control)) = legacy {
        serial::write(" legsup=");
        serial::hex_digits(u64::from(legsup), 8);
        serial::write(" legctlsts=");
        serial::hex_digits(u64::from(control), 8);
    }
    serial::write("\n");
}

/// Qualification only: what the firmware model saw.
fn report_model(model: Option<ModelReport>) {
    let Some(firmware) = model else {
        return;
    };
    #[cfg(not(feature = "test-init"))]
    match firmware {}
    #[cfg(feature = "test-init")]
    {
        let (legsup, control) = firmware.registers();
        serial::write("XHCI FIRMWARE MODEL behaviour=");
        let _ = write!(serial::Serial, "{:?}", firmware.behaviour);
        serial::write(" violations=");
        serial::decimal(u64::from(firmware.violations));
        serial::write(" legsup=");
        serial::hex_digits(u64::from(legsup), 8);
        serial::write(" control=");
        serial::hex_digits(u64::from(control), 8);
        serial::write(" requests=");
        serial::decimal(u64::from(firmware.requests));
        serial::write(" withdrawals=");
        serial::decimal(u64::from(firmware.withdrawals));
        serial::write("\n");
        if let Some((what, offset)) = firmware.first_violation {
            serial::write("XHCI FIRMWARE MODEL VIOLATION first=");
            serial::write(what);
            serial::write(" offset=");
            serial::hex_digits(offset, 4);
            serial::write("\n");
        }
    }
}

/// Reports the function's command register after the bring-up let go of
/// it: whether it can still master the bus.
fn report_dma(function: pci::Function) {
    serial::write(if pci::bus_master(function) {
        "XHCI DMA ON bus_master=1 command="
    } else {
        "XHCI DMA OFF bus_master=0 command="
    });
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write("\n");
}

/// The `xhci-probe` boot's bring-up: probe, then `plan.rounds` rounds of
/// reset, start, command-ring exercise, port scan and (with a device)
/// enumeration, each ending halted. Reports everything on the serial
/// console and returns; the boot goes on whatever happened.
pub fn qualify(plan: Plan) {
    crate::kernel_lock::assert_bsp_device_access();
    assert!(!crate::kernel_lock::active());
    let mut controller = match probe(plan, None) {
        Ok(controller) => controller,
        Err(failure) => {
            report("XHCI UNAVAILABLE ", failure.error);
            if let Some(function) = failure.function {
                match failure.custody {
                    Custody::Released => report_dma(function),
                    Custody::Abandoned => report_abandoned(function, failure.usbcmd),
                    Custody::Preserved(owner) => {
                        if failure.restore_decode {
                            pci::disable_memory_decode(function);
                            serial::write("XHCI MEMORY DECODE RESTORED off\n");
                        }
                        report_preserved(function, owner, failure.usbcmd, failure.legacy)
                    }
                }
            }
            report_model(failure.model);
            return;
        }
    };
    let function = controller.function;
    let (vendor, device) = pci::ids(function);
    let version = controller.read32(0) >> 16;
    serial::write("XHCI CONTROLLER pci=");
    serial::hex_digits(u64::from(function.bus), 2);
    serial::write(":");
    serial::hex_digits(u64::from(function.device), 2);
    serial::write(".");
    serial::hex_digits(u64::from(function.function), 1);
    serial::write(" vendor=");
    serial::hex_digits(u64::from(vendor), 4);
    serial::write(" device=");
    serial::hex_digits(u64::from(device), 4);
    serial::write(" version=");
    serial::hex_digits(u64::from(version), 4);
    serial::write(" bar_bytes=");
    serial::decimal(controller.layout.bar_bytes);
    serial::write(" slots=");
    serial::decimal(u64::from(controller.layout.max_slots));
    serial::write(" ports=");
    serial::decimal(u64::from(controller.layout.max_ports));
    serial::write(" context_bytes=");
    serial::decimal(controller.layout.context_bytes);
    serial::write(if controller.layout.port_power_control {
        " ppc=1"
    } else {
        " ppc=0"
    });
    serial::write("\n");
    for (name, range) in [
        ("usb2", controller.ports.usb2),
        ("usb3", controller.ports.usb3),
    ] {
        if let Some((first, count)) = range {
            serial::write("XHCI PROTOCOL ");
            serial::write(name);
            serial::write(" ports=");
            serial::decimal(u64::from(first));
            serial::write("-");
            serial::decimal(u64::from(first) + u64::from(count) - 1);
            serial::write("\n");
        }
    }
    // What the controller looked like when the kernel took it over (left
    // running or halted by firmware, or fresh from QEMU's reset).
    serial::write("XHCI HANDOFF usbcmd=");
    serial::hex_digits(
        u64::from(controller.read32(controller.operational(OP_USBCMD))),
        8,
    );
    serial::write(" usbsts=");
    serial::hex_digits(u64::from(controller.status()), 8);
    serial::write(" pci_command=");
    serial::hex_digits(u64::from(pci::command(function)), 4);
    serial::write("\n");
    match pci::claim(function, "xhci-second") {
        Err(pci::ClaimError::Owned(owner)) => {
            serial::write("XHCI SECOND CLAIM REFUSED owner=");
            serial::write(owner);
            serial::write("\n");
        }
        other => {
            serial::write("XHCI SECOND CLAIM NOT REFUSED ");
            let _ = write!(serial::Serial, "{other:?}");
            serial::write("\n");
        }
    }
    for round in 1..=plan.rounds {
        let mut result = controller.round(round, plan);
        #[cfg(feature = "test-init")]
        let late_before = xhci_interrupt::STATE.snapshot().late;
        #[cfg(feature = "test-init")]
        if result.is_ok() && plan.interrupts && plan.fault == Fault::LateMsi {
            result = controller.post_late_msi();
        }
        if controller.slots.quarantined() {
            xhci_interrupt::STATE.retire();
            if let Err(error) = result {
                report("XHCI SLOT QUARANTINED ", error);
            }
            return;
        }
        let halted = if matches!(result, Err(XhciError::OwnershipLost(_))) {
            false
        } else if plan.interrupts {
            match controller.shutdown_interrupts() {
                Ok(halted) => halted,
                Err(error) => {
                    controller.pool.quarantine();
                    result = Err(error);
                    false
                }
            }
        } else {
            controller.halt()
        };
        #[cfg(feature = "test-init")]
        if plan.interrupts
            && plan.fault == Fault::LateMsi
            && result.is_ok()
            && xhci_interrupt::STATE.snapshot().late <= late_before
        {
            result = Err(XhciError::Interrupt(xhci_irq::Error::Drain));
        }
        if let Err(error @ XhciError::OwnershipLost(_)) = result {
            xhci_interrupt::STATE.retire();
            // Firmware has the controller again: ABSD changes nothing more,
            // and pages the controller may have been given stay untouched.
            serial::write("XHCI FAILED round=");
            serial::decimal(u64::from(round));
            report(" error=", error);
            if controller.scratchpads != 0 {
                // Installed pages are never written again this boot; pages
                // the controller was never given stay free.
                controller.pool.quarantine();
                serial::write("XHCI SCRATCHPAD STATE ");
                let _ = write!(serial::Serial, "{:?}", controller.pool.state());
                serial::write("\n");
            }
            // Not a preservation: ABSD may already have reset the controller,
            // enabled bus mastering and pointed DCBAAP, CRCR and ERSTBA at its
            // statics. Firmware owns it again, so ABSD changes nothing, and
            // every xHCI static (rings, contexts, DCBAA, array, pool) stays
            // reserved for this boot.
            serial::write("XHCI ABANDONED owner=firmware-reacquired usbcmd=");
            serial::hex_digits(
                u64::from(controller.read32(controller.operational(OP_USBCMD))),
                8,
            );
            serial::write(" pci_command=");
            serial::hex_digits(u64::from(pci::command(function)), 4);
            serial::write(if pci::bus_master(function) {
                " bus_master=1 statics=reserved\n"
            } else {
                " bus_master=0 statics=reserved\n"
            });
            report_model(controller.model_report());
            return;
        }
        match result {
            Ok(()) => line("XHCI ROUND OK round=", round, ""),
            Err(error) => {
                serial::write("XHCI FAILED round=");
                serial::decimal(u64::from(round));
                report(" error=", error);
            }
        }
        serial::write("XHCI HALTED round=");
        serial::decimal(u64::from(round));
        serial::write(if halted { " halted=yes" } else { " halted=no" });
        serial::write(" commands=");
        serial::decimal(controller.commands);
        serial::write(" transfers=");
        serial::decimal(controller.transfers);
        serial::write(" events=");
        serial::decimal(controller.events.seen());
        serial::write(" port_events=");
        serial::decimal(controller.port_events);
        serial::write("\n");
        // Only a refusal of the controller's requirements made before the
        // round armed it is contained; a timeout (CNR, halt, HCRST) is not.
        let contained = matches!(
            result,
            Err(XhciError::Refused(
                Refusal::PageSize(_)
                    | Refusal::PageSizes(_)
                    | Refusal::Scratchpads(_)
                    | Refusal::Address(_)
            ))
        ) && halted
            && !controller.armed_this_round
            && controller.pool.state() == PoolState::Free;
        if contained && round < plan.rounds {
            // Failed before this round enabled bus mastering or installed
            // anything, and halted: the next round starts from reset.
            line("XHCI ROUND CONTAINED round=", round, "");
            continue;
        }
        if result.is_err() || !halted {
            // Fail closed: no further round touches this controller, and it
            // is taken off the bus (the only stop left if it did not halt).
            serial::write("XHCI STOPPED\n");
            if !plan.interrupts {
                if let Err(lost) = controller.ownership_holds() {
                    report("XHCI FAILED shutdown error=", lost);
                    let _ = abandon_failure(&mut controller, lost);
                    report_abandoned(
                        function,
                        Some(controller.read32(controller.operational(OP_USBCMD))),
                    );
                    report_model(controller.model_report());
                    return;
                }
                let halted = controller.halted();
                crate::contain::fence(Path::XhciQualify, function, halted);
            }
            controller.retain_scratchpads();
            report_dma(function);
            report_model(controller.model_report());
            if plan.interrupts {
                controller.irq_quiet();
            }
            return;
        }
    }
    if !plan.interrupts {
        line("XHCI DONE rounds=", plan.rounds, "");
    }
    if !plan.interrupts {
        if let Err(lost) = controller.ownership_holds() {
            report("XHCI FAILED shutdown error=", lost);
            let _ = abandon_failure(&mut controller, lost);
            report_abandoned(
                function,
                Some(controller.read32(controller.operational(OP_USBCMD))),
            );
            report_model(controller.model_report());
            return;
        }
        let halted = controller.halted();
        crate::contain::fence(Path::XhciQualify, function, halted);
    }
    controller.retain_scratchpads();
    report_dma(function);
    report_model(controller.model_report());
    if plan.interrupts {
        if controller.irq_quiet() {
            line("XHCI DONE rounds=", plan.rounds, "");
        } else {
            report(
                "XHCI FAILED shutdown error=",
                XhciError::Interrupt(xhci_irq::Error::Drain),
            );
            serial::write("XHCI STOPPED\n");
        }
    }
}

/// Bounds for the deliberate non-binding: the driver's own.
const UNBOUND_PLAN: quiesce::Plan = quiesce::Plan {
    handoff_ticks: HANDOFF_TICKS,
    ready_ticks: READY_TICKS,
    halt_ticks: HALT_TICKS,
    reset_ticks: READY_TICKS,
    spins: SPIN_LIMIT,
    reset: true,
};

/// The deliberate non-binding of `function`, an xHCI controller the kernel
/// will not drive this boot (src/xhci_quiesce.rs): claimed as
/// `xhci-unbound` so no driver takes it later, opened read-only, then
/// firmware handoff, halt, reset and idle confirmation, and Bus Master
/// Enable cleared only if all of that completed. A controller firmware
/// keeps, or whose state could not be established, is left as it is (memory
/// decoding turned off again if ABSD turned it on) and still counts against
/// any DMA isolation claim. Prints one `XHCI UNBOUND` line. BSP only,
/// before the kernel lock is active, like the driver. `None`: the function
/// could not be claimed or opened (also printed).
pub fn quiesce_unbound(
    function: pci::Function,
    #[cfg(feature = "test-init")] firmware: Option<Behaviour>,
) -> Option<quiesce::Unbound> {
    crate::kernel_lock::assert_bsp_device_access();
    assert!(!crate::kernel_lock::active());
    // The line's head is written with its outcome: opening the controller
    // prints its own XHCI lines, which must not land inside this one.
    let head = || {
        serial::write("XHCI UNBOUND bdf=");
        report_bdf(function);
    };
    if let Err(error) = pci::claim(function, "xhci-unbound") {
        head();
        let _ = writeln!(serial::Serial, " outcome=unclaimed reason={error:?}");
        return None;
    }
    let plan = Plan {
        controller: Ok(Some(function)),
        interrupts: false,
        rounds: 1,
        fault: Fault::None,
        hotplug: false,
        #[cfg(feature = "test-init")]
        firmware,
        #[cfg(feature = "test-init")]
        scratchpads: None,
        #[cfg(feature = "test-init")]
        pagesize: None,
        observe: false,
    };
    // A BAR this boot assigned lives until the non-binding is done, then
    // is put back as found (it is never kept for an unbound controller).
    let (mut controller, found, decode_by_absd, _assigned) = match open(function, plan, 0) {
        Ok(opened) => opened,
        Err(failure) => {
            if failure.restore_decode {
                pci::disable_memory_decode(function);
            }
            head();
            let _ = writeln!(
                serial::Serial,
                " outcome=unresolved reason={:?} bus_master=left isolation=degraded",
                failure.error
            );
            report_model(failure.model);
            return None;
        }
    };
    controller.legacy = found.legacy;
    controller.stage("firmware halt");
    let done = quiesce::unbound(&mut controller.quiet(), UNBOUND_PLAN);
    controller.capture_registers();
    display::update(function, |r| match done.outcome {
        quiesce::Outcome::FirmwareRetained(e) => {
            r.stage = "BIOS timeout";
            r.error = Some(XhciError::Refused(Refusal::Handoff(e.error)));
        }
        quiesce::Outcome::Unresolved(why) => {
            r.stage = "firmware halt";
            r.error = Some(XhciError::Refused(Refusal::Quiesce(why)));
        }
        _ => r.stage = "admission",
    });
    // The one write after a non-Quiesced verdict: PCI COMMAND memory decode
    // put back as found, when ABSD turned it on to read the registers. No
    // legacy, USBCMD or Bus Master Enable write follows.
    if !done.outcome.quiesced() && decode_by_absd {
        pci::disable_memory_decode(function);
    }
    let reason = match done.outcome {
        quiesce::Outcome::Quiesced(_) => None,
        quiesce::Outcome::FirmwareRetained(retained) => Some(Ok(retained)),
        quiesce::Outcome::Unresolved(why) => Some(Err(why)),
    };
    head();
    let _ = write!(serial::Serial, " outcome={}", done.outcome.word());
    match reason {
        None => {}
        Some(Ok(retained)) => {
            let _ = write!(
                serial::Serial,
                " reason={:?} legsup={:08x}",
                retained.error,
                retained.legsup
            );
        }
        Some(Err(why)) => {
            let _ = write!(serial::Serial, " reason={why:?}");
        }
    }
    let _ = writeln!(
        serial::Serial,
        " bus_master={} pci_command={:04x} isolation={}",
        match done.bus_master {
            quiesce::BusMaster::Cleared => "cleared",
            quiesce::BusMaster::Stuck => "stuck",
            quiesce::BusMaster::WasClear => "was-clear",
            quiesce::BusMaster::Left => "left",
        },
        pci::command(function),
        if done.degrades_isolation() {
            "degraded"
        } else {
            "kept"
        }
    );
    report_model(controller.model_report());
    Some(done)
}

/// The `xhci-quiesce` boot: the deliberate non-binding of the selected
/// controller (`xhci-pci=`, else the first xHCI), reported and left.
pub fn quiesce_selected(
    controller: Result<Option<pci::Function>, pci_selection::Error>,
    #[cfg(feature = "test-init")] firmware: Option<Behaviour>,
) {
    let selected = pci_selection::select(
        controller,
        |visit| pci::each(|function| visit(function, pci::read32(function, 0x08))),
        |_| {},
        |function| function,
    );
    match selected {
        Ok(function) => {
            let _ = quiesce_unbound(
                function,
                #[cfg(feature = "test-init")]
                firmware,
            );
        }
        Err(error) => {
            let _ = writeln!(serial::Serial, "XHCI UNBOUND SELECTION REFUSED {error:?}");
        }
    }
}

/// The exact DMA surface for an IOMMU grant: every driver page and the
/// first `scratchpads` pool pages, which are the ones `prepare_scratchpads`
/// hands the controller (src/xhci_grant.rs). A count past the pool is
/// refused, not shortened (probe has already refused it; review r1).
#[inline(never)]
fn surface(
    set: DmaSet,
    scratchpads: usize,
    portable: bool,
) -> Result<absd_kernel::xhci_grant::Grant, XhciError> {
    let mut fixed = [0; FIXED];
    for (address, which) in fixed.iter_mut().zip(pages(set)) {
        *address = which.grant_address();
    }
    let mut pool = [0u64; scratch::POOL_PAGES];
    for (index, slot) in pool.iter_mut().enumerate() {
        *slot = page(scratchpad(set, index));
    }
    absd_kernel::xhci_grant::surface_for(&fixed, &pool, scratchpads, portable)
        .map_err(|_| XhciError::Refused(Refusal::Contain("grant")))
}

/// Who holds a contained controller, with the probe's saved halt handle
/// (src/xhci_contain.rs). BSP only, like every xHCI and operator path.
static mut PROBE: [absd_kernel::xhci_contain::Probe<Stopper>; INSTALLER_CONTROLLERS] =
    [const { absd_kernel::xhci_contain::Probe::NONE }; INSTALLER_CONTROLLERS];

fn probe_state(set: usize) -> &'static mut absd_kernel::xhci_contain::Probe<Stopper> {
    unsafe { &mut (*core::ptr::addr_of_mut!(PROBE))[set] }
}

/// Whether a revoked controller is still held by the probe: then no
/// register access is made (reads return all-ones, writes are dropped), and
/// the probe's own error paths end the enumeration.
pub(crate) fn probe_fenced() -> bool {
    probe_fenced_at(0)
}

fn probe_fenced_at(set: usize) -> bool {
    !probe_state(set).may_touch()
}

/// A contained controller's halt, by its registers alone.
#[derive(Clone, Copy)]
struct Stopper {
    function: pci::Function,
    registers: u64,
    operational: u64,
    legacy: Option<u64>,
}

impl Stopper {
    fn of(controller: &Controller) -> Stopper {
        Stopper {
            function: controller.function,
            registers: controller.registers,
            operational: controller.layout.operational,
            legacy: controller.legacy,
        }
    }

    fn read(&self, offset: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.registers + offset) as *const u32) }
    }

    /// Ownership as the legacy semaphores read now (no capability: ABSD's).
    fn owned(&self) -> bool {
        self.legacy.is_none_or(|offset| {
            let legsup = self.read(offset);
            legsup != u32::MAX
                && legsup & legacy::LEGSUP_BIOS_OWNED == 0
                && legsup & legacy::LEGSUP_OS_OWNED != 0
        })
    }

    /// Run/Stop cleared and HCHalted awaited (bounded), only while ABSD
    /// owns the controller.
    fn halt(self) -> bool {
        let mut regs = self;
        regs.owned()
            && (quiesce::halted(regs.read(regs.operational + OP_USBSTS))
                || quiesce::halt(&mut regs, HALT_TICKS, SPIN_LIMIT).is_ok())
    }
}

impl absd_kernel::xhci_contain::Halt for Stopper {
    fn halt(&mut self) -> bool {
        Stopper::halt(*self)
    }
}

impl quiesce::Registers for Stopper {
    fn read_usbcmd(&mut self) -> u32 {
        self.read(self.operational + OP_USBCMD)
    }
    fn write_usbcmd(&mut self, value: u32) {
        crate::device_mmio::write32(
            self.function,
            self.registers + self.operational + OP_USBCMD,
            value,
        );
    }
    fn read_usbsts(&mut self) -> u32 {
        self.read(self.operational + OP_USBSTS)
    }
    fn now(&mut self) -> u64 {
        ticks()
    }
    fn pause(&mut self) -> bool {
        wait_tick().is_ok()
    }
    fn legacy(&mut self) -> Option<&mut dyn LegacyAccess> {
        None
    }
    fn clear_bus_master(&mut self) {
        pci::disable_dma(self.function);
    }
    fn bus_master(&mut self) -> bool {
        pci::bus_master(self.function)
    }
}

/// Contained operation in a `dma-contain=xhci@BB:DD.F` boot (lane
/// xhci-contain-20261203). ABSD owns the controller (the handoff is done);
/// before its bus mastering is touched it is halted and the halt read back,
/// then the operator takes it (scope, Bus Master Enable clear with the DTE
/// blocked), the grant is exactly [`surface`], and the domain is published
/// and admitted. From the take on, the operator's R1 and R4 reach the
/// controller through [`PROBE`] (holder and saved halt handle), before the keyboard
/// runtime exists. Every later `bus_master_on` (each round and each keyboard
/// recovery) re-arms through the same registration, and a revoked
/// registration refuses every later arm. Any failure from the take on is
/// handed back by the caller's `release` ([`contain_abandon`]).
fn contain(controller: &mut Controller) -> Result<(), XhciError> {
    use absd_kernel::amdvi::scope::Driver;
    let function = controller.function;
    controller.stage("CNR");
    quiesce::ready(&mut controller.quiet(), READY_TICKS, SPIN_LIMIT).map_err(step_error)?;
    controller.ownership_holds()?;
    controller.stage("halt HCH");
    if !controller.halted() && !controller.halt() {
        return Err(XhciError::Timeout("halt before containment"));
    }
    controller.stage("DMA grant");
    if !crate::contain::take(Driver::Xhci, function) {
        return Err(XhciError::Refused(Refusal::Contain("not taken")));
    }
    probe_state(controller.bank).enabled(Stopper::of(controller));
    let grant = surface(
        controller.set(),
        controller.scratchpads as usize,
        controller.polled_console,
    )?;
    controller.dma_granted = true;
    if !crate::contain::expose(Driver::Xhci, function, grant.pages())
        || !crate::contain::admit(Driver::Xhci, function)
    {
        return Err(XhciError::Refused(Refusal::Contain("not granted")));
    }
    if crate::amdvi_hw::contain::discovered_xhci(function) || crate::contain::on_vtd() {
        let _ = writeln!(
            serial::Serial,
            "XHCI POLLED pages={} scratchpads={}",
            grant.pages().len(),
            controller.scratchpads
        );
    } else {
        let _ = writeln!(
            serial::Serial,
            "XHCI CONTAINED pages={} scratchpads={} vector=d0",
            grant.pages().len(),
            controller.scratchpads
        );
    }
    Ok(())
}

/// A probe that enabled containment failed: the operator target is handed
/// back (dropped while never exposed, retired once exposed) and nothing
/// holds the controller any more. The caller halts it and clears bus
/// mastering as for any refusal.
fn contain_abandon(controller: &Controller) {
    if crate::contain::enforced(controller.function) {
        crate::contain::abandon(absd_kernel::amdvi::scope::Driver::Xhci, controller.function);
        probe_state(controller.bank).released();
    }
}

/// The keyboard runtime takes the controller. True: the operator revoked
/// it while the probe held it, and the runtime starts quarantined.
fn contain_to_runtime(set: usize) -> bool {
    crate::contain::unit_up() && probe_state(set).to_runtime()
}

/// R1 of a contained xHCI's revocation (src/amdvi_hw/contain.rs): the
/// keyboard runtime is quarantined (or, while probing, marked so that it
/// starts quarantined). No register access, and no retirement: R2 is the
/// operator's.
pub fn contain_close(function: pci::Function) {
    use absd_kernel::xhci_contain::Act;
    let Some(set) = crate::amdvi_hw::contain::xhci_slot(function) else {
        return;
    };
    match probe_state(set).close() {
        Act::QuarantineRuntime if portable::owns(set) => portable::contain_close(set),
        Act::QuarantineRuntime => keyboard::contain_close(),
        Act::FenceProbe => serial::write("XHCI CONTAIN CLOSED holder=probe\n"),
        _ => {}
    }
}

/// R4 of the operator's end of the xHCI target (`contain::end`), with what
/// the stop authority decided: only with its token, the controller halted
/// (bounded, only while ABSD owns it) through whoever holds it, then Bus
/// Master Enable through the token once the halt was read back. Refused,
/// nothing is touched. Its pages stay reserved.
pub fn contain_stop(
    function: pci::Function,
    decided: Result<absd_kernel::stop_authority::Stop, absd_kernel::stop_authority::Outcome>,
) {
    use absd_kernel::xhci_contain::Stopped;
    let Ok(token) = decided else {
        return;
    };
    let Some(set) = crate::amdvi_hw::contain::xhci_slot(function) else {
        // The token alone cannot identify the runtime or prove its halt.
        crate::contain::stop_incomplete();
        serial::write("XHCI CONTAIN STOP REFUSED reason=missing-bank pci=");
        report_bdf(function);
        serial::write("\n");
        return;
    };
    let halted = match probe_state(set).stop(&token) {
        Stopped::Runtime if portable::owns(set) => portable::contain_stop(set),
        Stopped::Runtime => keyboard::contain_stop(),
        Stopped::Handle(halted) => {
            let _ = writeln!(
                serial::Serial,
                "XHCI CONTAIN STOPPED holder=probe halted={}",
                if halted { "yes" } else { "no" }
            );
            Some(halted)
        }
        Stopped::Nothing => Some(false),
    };
    let (outcome, _) = crate::contain::run_owned(token, function, || halted);
    if outcome == absd_kernel::stop_authority::Outcome::Stopped
        && crate::amdvi_hw::contain::discovered_xhci(function)
    {
        crate::amdvi_hw::contain::restore_installer_hold(function);
    }
}
