//! The read-only binding plan (docs/GENERIC-X86.md): what the kernel WOULD
//! bind to each enumerated device, under which DMA containment, and what
//! today's boot words do instead. Pure: a data snapshot in, plan entries and
//! text out. Nothing here touches hardware, and nothing reads the plan to
//! bind, claim, reset or write anything; the `survey bind-plan` boot
//! (src/bind_plan_boot.rs) only prints it.
//!
//! Three things are kept apart and never folded into one status:
//! discovered (a function was enumerated), supported (a [`TABLE`] row
//! matches it) and qualified (the row's evidence [`Tier`] for that device).
//! Containment is a reported property of a device and is not permission for
//! any operation: a contained storage controller still needs the operator's
//! authorization of the exact target disk before anything is written.
//!
//! The policy the plan applies (owner direction 2026-12-03):
//! - a driver that performs no DMA may bind automatically;
//! - a DMA driver may bind automatically when its device is contained by an
//!   IOMMU backend this kernel can operate on this machine;
//! - an uncontained DMA-capable device binds only inside the explicit
//!   experimental profile and only when that device is individually selected
//!   ([`Request`], [`Decision::ExperimentalSelected`]); nothing falls back
//!   to uncontained when containment is unavailable or fails, and any such
//!   binding degrades the isolation claim for the whole system;
//! - the virtual development profile, selected by the `dev-vm` word on a
//!   boot that also observes the hypervisor bit, binds the emulated devices
//!   ([`Decision::Development`]): isolation there is the host's, an
//!   environmental assumption, never counted as ABSD containment; the
//!   hypervisor bit alone authorizes nothing;
//! - a containable device ([`Containment::Containable`]) binds only inside a
//!   live domain; the plan never has one, so it never reports a device
//!   contained;
//! - everything else is refused or left without a driver, by name.
//!
//! [`resolve`] is the decision for one function, as data a boot path can act
//! on ([`Binding`]); [`plan`] and the renderer are built on it and add
//! nothing to it.
//!
//! [`TABLE`] is the one place that states, per in-kernel driver, how it
//! matches, whether it does DMA, its `dma_policy` declaration, today's
//! enabling boot word, its evidence tier and its interrupt requirement.

use crate::ahci_command;
use crate::ata_dma;
use crate::device_stop::Sequence;
use crate::dma_policy::{self, Assumption, Declaration, State};
use crate::i219_pci;
use crate::pci_selection::Function;
use crate::rtl8125_pci;
use crate::survey_facts;
use crate::xhci_irq;
use core::fmt::{self, Write};

/// What stands behind a driver's claim for one device. The weakest tier the
/// retained records support is the one stated; see docs/GENERIC-X86.md.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    /// Qualified on representative physical hardware, evidence retained.
    Physical,
    /// A bounded physical observation the tree records: something was seen
    /// to work once, on one machine, within the stated bounds. A record,
    /// not a label (docs/hardware/QUALIFICATION.md): it is not qualification
    /// and is never rendered as one.
    Observed(&'static Observation),
    /// Exercised only on an emulator (QEMU) or in host tests.
    Emulated,
    /// Admitted because it belongs to a family the driver matches (a class
    /// code, a sibling ID). No evidence for this device at all.
    Family,
}

impl Tier {
    pub const fn name(self) -> &'static str {
        match self {
            Tier::Physical => "phys",
            Tier::Observed(_) => "obs",
            Tier::Emulated => "emu",
            Tier::Family => "fam",
        }
    }

    /// The record behind an observation; `-` for every other tier.
    pub const fn record(self) -> &'static str {
        match self {
            Tier::Observed(observation) => observation.record,
            _ => "-",
        }
    }
}

/// What a physical observation covered. `record` is a path in this
/// repository; nothing here identifies a unit (no serial number, MAC or
/// address). The tier is `obs` only on the machine the record describes
/// ([`Machine`], recognised from the record's own facts); on any other
/// machine the same device is `fam`: a bounded observation on one machine
/// is not evidence for another.
#[derive(Debug, Eq, PartialEq)]
pub struct Observation {
    /// The machine record the observation belongs to.
    pub on: Machine,
    /// The class of machine, by its ordinary name.
    pub machine: &'static str,
    /// The repository document that holds the record.
    pub record: &'static str,
    /// What was seen, and the limits the record itself states.
    pub bounds: &'static str,
}

/// docs/hardware/IGNER-CONTAINMENT.md, second paragraph and the claims
/// table row "RTL8125 traffic through a domain".
#[cfg(test)]
pub static IGNER_RTL8125: Observation = Observation {
    on: Machine::Igner,
    machine: "Igner (AMD mini PC, AMD-Vi)",
    record: "docs/hardware/IGNER-CONTAINMENT.md",
    bounds: "2026-11-07, read-only probe image: raw Ethernet frames echoed to a peer \
             that verified them, NIC in its own AMD-Vi domain by the kernel's own \
             line; layer 2 only; DMA containment not claimed; image commit not recorded",
};

/// The same document, first paragraph and the row "AHCI works through its
/// domain". The controller is the one docs/hardware/SATA-AHCI-BLOCK.md
/// names as the physical target.
#[cfg(test)]
pub static IGNER_AHCI: Observation = Observation {
    on: Machine::Igner,
    machine: "Igner (AMD mini PC, AMD-Vi)",
    record: "docs/hardware/IGNER-CONTAINMENT.md",
    bounds: "kernel 636828f, read-only: IDENTIFY and the containment check's one \
             permitted transfer through an AMD-Vi domain; kernel-only, read from \
             photographs, no independent witness; later fixes have not run there",
};

/// The same document, row "Display stays alive with its DMA blocked".
#[cfg(test)]
pub static IGNER_CONSOLE: Observation = Observation {
    on: Machine::Igner,
    machine: "Igner (AMD mini PC, AMD-Vi)",
    record: "docs/hardware/IGNER-CONTAINMENT.md",
    bounds: "static framebuffer console stayed readable with the display's DMA \
             blocked; kernel-only, read from photographs",
};

/// The AMD FCH SATA controller in AHCI mode (docs/hardware/SATA-AHCI-BLOCK.md).
#[cfg(test)]
pub const IGNER_AHCI_ID: (u16, u16) = (0x1022, 0x7901);

/// Historical provenance for explicitly identified observations. Never
/// infer machine identity from a combination of PCI addresses or devices.
/// The freestanding collector has no machine identity source. Its catalog
/// talks about device families and carries no host observation records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Machine {
    #[cfg(test)]
    Igner,
}

#[cfg(test)]
fn observed(observation: &'static Observation, platform: &Platform) -> Tier {
    if platform.machine == Some(observation.on) {
        Tier::Observed(observation)
    } else {
        Tier::Family
    }
}

/// How a row recognises its device.
#[derive(Clone, Copy, Debug)]
pub enum Match {
    /// PCI base class, subclass and, when given, programming interface.
    Class {
        class: u8,
        subclass: u8,
        interface: Option<u8>,
    },
    /// The driver's own identity test.
    Identity(fn(&PciFunction) -> bool),
    /// Not a PCI function: a device the platform describes (firmware
    /// framebuffer, the COM1 UART, an 8042 controller).
    Platform,
    /// A class driver over the controller another row binds.
    Over(&'static str),
}

/// What the driver needs from the interrupt path as written today.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interrupt {
    /// No interrupt.
    None,
    /// Completion is polled; INTx stays masked.
    Polled,
    /// A legacy IRQ through the 8259 pair.
    Legacy8259,
    /// One message: MSI-X when it validates, else MSI, in the driver's own
    /// order (`xhci_irq::transport`). INTx is not supported, so a function
    /// with neither capability is refused.
    MsixOrMsi,
}

impl Interrupt {
    pub const fn name(self) -> &'static str {
        match self {
            Interrupt::None => "none",
            Interrupt::Polled => "polled",
            Interrupt::Legacy8259 => "8259",
            Interrupt::MsixOrMsi => "msix-or-msi",
        }
    }
}

/// Who supplies the driver. Every row is `Native` today. `Hosted` is for a
/// driver supplied by the upstream-driver host instead of the kernel; the
/// decision, containment and tier of a row do not depend on it, so the plan
/// reads the same either way.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provider {
    Native,
    Hosted,
}

impl Provider {
    pub const fn name(self) -> &'static str {
        match self {
            Provider::Native => "native",
            Provider::Hosted => "hosted",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Storage,
    Network,
    Input,
    Console,
    Sound,
}

/// Where today's driver arms bus mastering without an ABSD-programmed
/// domain. A fact about current source, not policy.
#[derive(Clone, Copy, Debug)]
pub enum Bare {
    /// Anywhere the device is found, physical machines included.
    Arms,
    /// Only through a contained binding.
    ContainedOnly,
    /// Only inside the observed KVM/q35 envelope
    /// (`dma_policy::Witness::VmEnvelopeObserved`).
    VmEnvelope,
    /// Only with the CPUID hypervisor bit set.
    Hypervisor,
    /// Nowhere: the row exists to name a refusal the kernel makes for
    /// every function it matches.
    Never(Reason),
}

/// One in-kernel driver.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub driver: &'static str,
    pub provider: Provider,
    pub matches: Match,
    pub role: Role,
    /// False for a diagnostic mode that inspects the device and never
    /// serves it (the AHCI census): it is never a binding candidate.
    pub binds: bool,
    pub dma: bool,
    /// The `dma_policy` declaration the driver arms with; `None` exactly
    /// when `dma` is false.
    pub declaration: Option<&'static Declaration>,
    /// The driver name `dma-contain=<name>@BB:DD.F` accepts, when the driver
    /// has a path that arms only inside a live domain.
    pub contain: Option<&'static str>,
    pub bare: Bare,
    /// The boot word that starts the driver today; `None` when a boot with
    /// no word reaches it.
    pub word: Option<&'static str>,
    /// The build feature the driver additionally needs, if any.
    pub feature: Option<&'static str>,
    /// The emulated identity of a class-matched driver: under an observed
    /// hypervisor such a function belongs to the QEMU development profile
    /// even though the driver's declaration is not a VM assumption.
    pub vm_identity: Option<fn(&PciFunction) -> bool>,
    /// The evidence tier for one matched function on this machine.
    pub tier: fn(&PciFunction, &Platform) -> Tier,
    pub interrupt: Interrupt,
    /// The migration switch (docs/GENERIC-X86.md, "Migration"). True: the
    /// kernel's arming seam (`bind_admit::consult`, called from `dma::admit`)
    /// arms this driver only when the planner says `Bind` for the function.
    /// False: the seam takes the decision it took before the planner
    /// existed and the planner is not asked.
    pub planner_decides: bool,
    /// What an ordinary boot may do about a function of this row that
    /// firmware left bus-mastering and nothing binds (`bind_admit::disposition`).
    pub stop: Stop,
}

/// Whether the kernel can establish that an unbound function of a row is
/// quiescent before it touches the function's bus mastering. Owner ruling
/// 2026-12-03: "Nothing is cleared on recognition alone": only
/// [`Stop::Sequence`] leads to a write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stop {
    /// No device-specific stop sequence the kernel can run on a function
    /// it does not bind: left untouched, unresolved.
    None,
    /// The driver's stop sequence (`device_stop`), which checks firmware
    /// ownership first and confirms idle; only then is Bus Master Enable
    /// cleared.
    Sequence(Sequence),
    /// A sequence another lane supplies. Until it lands, unresolved. (The
    /// xHCI handoff-and-halt was one; in the compose the xhci row names
    /// `Stop::Sequence(Sequence::XhciHandoffHalt)`, run by src/bind.rs
    /// `Masters::stop` through `xhci::quiesce_unbound`.)
    Pending(Sequence),
    /// Firmware configured the function for itself (RAID mode): never ours
    /// to stop.
    FirmwareOwned(&'static str),
}

/// The stop rule for `function`: the first row that matches it and names
/// one, diagnostic rows included (the AHCI census shares the AHCI
/// sequence).
pub fn stop_sequence(function: &PciFunction, table: &'static [Row]) -> Stop {
    // Review R2-S1: an Intel RST controller in RAID mode presenting as
    // 01.06.01 is firmware's, as the AHCI drivers treat it; nothing is
    // written to it. Mutant: it is stopped as a plain AHCI controller.
    if ahci_command::RST_RAID_IDS.contains(&(function.vendor, function.device))
        && !cfg!(absd_mutant_bind_rst_raid_stopped)
    {
        return Stop::FirmwareOwned("raid-mode");
    }
    table
        .iter()
        .filter(|row| row_matches(row, function))
        .map(|row| row.stop)
        .find(|stop| *stop != Stop::None)
        .unwrap_or(Stop::None)
}

fn emulated(_: &PciFunction, _: &Platform) -> Tier {
    Tier::Emulated
}

fn family(_: &PciFunction, _: &Platform) -> Tier {
    Tier::Family
}

fn qemu_nvme(function: &PciFunction) -> bool {
    (function.vendor, function.device) == QEMU_NVME
}

/// QEMU's two xHCI models: `qemu-xhci` by its own ID, and `nec-usb-xhci`,
/// which carries a physical part's ID and is told from that part by QEMU's
/// default subsystem ID, as the emulated AHCI controller is
/// (`ahci_command::EMULATED_CONTROLLER`).
fn qemu_xhci(function: &PciFunction) -> bool {
    (function.vendor, function.device) == QEMU_XHCI
        || (function.vendor, function.device, function.subsystem)
            == (QEMU_NEC_XHCI.0, QEMU_NEC_XHCI.1, QEMU_SUBSYSTEM)
}

/// A class-matched driver: the emulated models the gates boot are
/// `Emulated`; every other member of the class is admitted by family only.
fn nvme_tier(function: &PciFunction, _: &Platform) -> Tier {
    if qemu_nvme(function) {
        Tier::Emulated
    } else {
        Tier::Family
    }
}

fn xhci_tier(function: &PciFunction, _: &Platform) -> Tier {
    if qemu_xhci(function) {
        Tier::Emulated
    } else {
        Tier::Family
    }
}

/// AHCI distinguishes the emulated controller from the rest of the class.
fn ahci_tier(function: &PciFunction, _platform: &Platform) -> Tier {
    if ahci_emulated(function) {
        return Tier::Emulated;
    }
    #[cfg(test)]
    if (function.vendor, function.device) == IGNER_AHCI_ID {
        return observed(&IGNER_AHCI, _platform);
    }
    Tier::Family
}

fn rtl8125_tier(_: &PciFunction, _platform: &Platform) -> Tier {
    #[cfg(test)]
    {
        observed(&IGNER_RTL8125, _platform)
    }
    #[cfg(not(test))]
    {
        Tier::Family
    }
}

fn fbcon_tier(_: &PciFunction, _platform: &Platform) -> Tier {
    #[cfg(test)]
    {
        observed(&IGNER_CONSOLE, _platform)
    }
    #[cfg(not(test))]
    {
        Tier::Family
    }
}

/// QEMU's `nvme` and `qemu-xhci` models, the only members of their classes
/// the QEMU gates boot (scripts/survey-gate.sh, scripts/xhci-controller-test.py).
pub const QEMU_NVME: (u16, u16) = (0x1b36, 0x0010);
pub const QEMU_XHCI: (u16, u16) = (0x1b36, 0x000d);
/// `nec-usb-xhci`, which scripts/xhci-controller-test.py,
/// scripts/usb-keyboard-test.py and scripts/xhci-test.sh also boot.
pub const QEMU_NEC_XHCI: (u16, u16) = (0x1033, 0x0194);
/// The subsystem vendor and ID QEMU gives a model that sets none
/// (PCI 0x2c = 1af4:1100).
pub const QEMU_SUBSYSTEM: u32 = 0x1100_1af4;
/// virtio-blk (modern and transitional) and virtio-sound, as
/// src/virtio_blk_pci.rs and src/virtio_sound.rs match them. Those files are
/// in the kernel binary; a test here fails if either stops naming these IDs.
pub const AMD_FCH_AHCI_ID: (u16, u16) = (0x1022, 0x7901);

pub const VIRTIO_VENDOR: u16 = 0x1af4;
pub const VIRTIO_BLK_DEVICES: [u16; 2] = [0x1042, 0x1001];
pub const VIRTIO_SOUND_DEVICE: u16 = 0x1059;

/// Family overrides are mutually exclusive, even on a single-CPU boot.
pub fn requested_network_backend(
    selected: impl Fn(&[u8]) -> bool,
) -> Result<Option<crate::nic_link::Backend>, &'static str> {
    use crate::nic_link::Backend;
    match (
        selected(b"net-82540"),
        selected(b"net-i219"),
        selected(b"net-rtl8125"),
    ) {
        (false, false, false) => Ok(None),
        (true, false, false) => Ok(Some(Backend::Legacy)),
        (false, true, false) => Ok(Some(Backend::I219)),
        (false, false, true) => Ok(Some(Backend::Rtl8125)),
        _ => Err("conflicting native NIC backends"),
    }
}

/// Choose a driver, never a DMA grant. Explicit family requests retain
/// their own planner and named-target checks. Without one require exactly
/// one supported Ethernet function, even across different driver families.
pub fn network_backend(
    functions: &[PciFunction],
    selected: impl Fn(&[u8]) -> bool,
) -> Result<crate::nic_link::Backend, &'static str> {
    if let Some(backend) = requested_network_backend(selected)? {
        return Ok(backend);
    }
    unique_network(functions).map(|(backend, _)| backend)
}

/// Return the function as well as the family so a direct binding can
/// name the very same device discovery would use.
pub(crate) fn unique_network(
    functions: &[PciFunction],
) -> Result<(crate::nic_link::Backend, &PciFunction), &'static str> {
    let mut candidates = functions
        .iter()
        .filter_map(|f| Some((ethernet_backend(f)?, f)));
    let first = candidates.next().ok_or_else(|| {
        if functions.iter().any(|f| f.class >> 8 == 0x0200) {
            "unsupported Ethernet controller"
        } else {
            "Absent"
        }
    })?;
    if candidates.next().is_some() {
        return Err("multiple supported Ethernet controllers, select a NIC explicitly");
    }
    Ok(first)
}

/// The driver family of a supported Ethernet function.
pub fn ethernet_backend(f: &PciFunction) -> Option<crate::nic_link::Backend> {
    use crate::nic_link::Backend;
    if e1000_identity(f) {
        Some(Backend::Legacy)
    } else if i219_identity(f) {
        Some(Backend::I219)
    } else if rtl8125_identity(f) {
        Some(Backend::Rtl8125)
    } else {
        None
    }
}

fn e1000_identity(function: &PciFunction) -> bool {
    if function.class >> 8 != 0x0200 {
        return false;
    }
    (function.vendor, function.device) == survey_facts::E1000_IDS
}

/// The I219 driver's own admission, asked only about identity: every other
/// register reads as zero, so any refusal but `Identity` means the ID is
/// one the driver admits. Kept as a call so a wider ID set in that driver
/// widens this row with it.
fn i219_identity(function: &PciFunction) -> bool {
    if function.class >> 8 != 0x0200 {
        return false;
    }
    let id = u32::from(function.device) << 16 | u32::from(function.vendor);
    !matches!(
        i219_pci::admit(|offset| if offset == 0 { id } else { 0 }),
        Err(i219_pci::Refusal::Identity)
    )
}

/// The driver's own status for the ID (lane/bind-plan-fix-20261203's rule,
/// with lane/intel-eth-nvm-20261203's family table). Neither is physical
/// evidence: the ID the register sequences were written for has host tests
/// against a fake register file (`emu`); every other member is admitted
/// because the reference driver gives it the same MAC type (`fam`).
fn i219_tier(function: &PciFunction, _: &Platform) -> Tier {
    match i219_pci::status(function.vendor, function.device) {
        Some(i219_pci::Status::UnqualifiedTarget) => Tier::Emulated,
        Some(i219_pci::Status::UnqualifiedFamily) | None => Tier::Family,
    }
}

fn rtl8125_identity(function: &PciFunction) -> bool {
    if function.class >> 8 != 0x0200 {
        return false;
    }
    (function.vendor, function.device) == (rtl8125_pci::VENDOR, rtl8125_pci::DEVICE)
}

/// The PIIX3 bus-master IDE function, by the driver's own rule with timing
/// and BAR values it accepts (those are judged at probe, not here).
fn piix3_identity(function: &PciFunction) -> bool {
    let id = u32::from(function.device) << 16 | u32::from(function.vendor);
    ata_dma::controller(id, function.class << 8, 0x8000, 0xc001).is_some()
}

fn virtio_blk_identity(function: &PciFunction) -> bool {
    function.vendor == VIRTIO_VENDOR && VIRTIO_BLK_DEVICES.contains(&function.device)
}

/// QEMU's intel-hda controller, including its default PCI subsystem.
pub(crate) fn qemu_hda_identity(vendor: u16, device: u16, subsystem: u32) -> bool {
    (vendor, device, subsystem) == (0x8086, 0x2668, QEMU_SUBSYSTEM)
}

fn qemu_hda(function: &PciFunction) -> bool {
    qemu_hda_identity(function.vendor, function.device, function.subsystem)
}

fn hda_tier(function: &PciFunction, _: &Platform) -> Tier {
    if qemu_hda(function) {
        Tier::Emulated
    } else {
        Tier::Family
    }
}

fn virtio_sound_identity(function: &PciFunction) -> bool {
    (function.vendor, function.device) == (VIRTIO_VENDOR, VIRTIO_SOUND_DEVICE)
}

fn ahci_emulated(function: &PciFunction) -> bool {
    ahci_command::emulated_controller(function.vendor, function.device, function.subsystem)
}

/// Whether the emulated identity of `function` rests on QEMU's default
/// subsystem ID rather than its vendor and device IDs: `nec-usb-xhci` and
/// QEMU's ICH9 AHCI carry a physical part's IDs. A recognition an operator
/// or a passed-through part can produce either way; the plan labels it an
/// assumption.
pub fn subsystem_identity(function: &PciFunction) -> bool {
    function.subsystem == QEMU_SUBSYSTEM
        && (qemu_xhci(function) && (function.vendor, function.device) == QEMU_NEC_XHCI
            || ahci_emulated(function)
            || qemu_hda(function))
}

/// The driver name of the i8042 keyboard's platform row. [`plan`] reports
/// PS/2 input from the table: the row and the FADT's 8042 flag together
/// are the input path.
pub const PS2_DRIVER: &str = "ps2-keyboard";

/// Every in-kernel driver, in match-precedence order: a function two rows
/// match takes the first binding row.
pub const TABLE: &[Row] = &[
    Row {
        driver: "fbcon",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Platform,
        role: Role::Console,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: None,
        feature: None,
        tier: fbcon_tier,
        interrupt: Interrupt::None,
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: "serial",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Platform,
        role: Role::Console,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: None,
        feature: None,
        tier: emulated,
        interrupt: Interrupt::Legacy8259,
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: "nvme",
        provider: Provider::Native,
        vm_identity: Some(qemu_nvme),
        matches: Match::Class {
            class: 0x01,
            subclass: 0x08,
            interface: Some(0x02),
        },
        role: Role::Storage,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::NVME),
        // Contained under AMD-Vi (lane nvme-contain-20261203): a boot with
        // no storage word binds it inside a domain. `Bare::Arms` keeps the
        // explicit experimental selection only where no contained path is
        // operable (`decide`); where one is, it binds contained or not at
        // all.
        contain: Some("nvme"),
        bare: Bare::Arms,
        word: None,
        feature: None,
        tier: nvme_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::NvmeDisable),
    },
    Row {
        driver: "ahci",
        provider: Provider::Native,
        vm_identity: Some(ahci_emulated),
        matches: Match::Class {
            class: 0x01,
            subclass: 0x06,
            interface: Some(0x01),
        },
        role: Role::Storage,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::AHCI_BLOCK),
        contain: Some("ahci"),
        // Owner ruling 2026-12-04 (P2): the same policy as the NVMe. Inside
        // a domain where a backend is operable; the emulated controller
        // under `dev-vm` (`vm_identity`); otherwise only by the explicit
        // experimental route with the exact function selected. The route
        // rests on the driver's own physical admission (the class match
        // here, RAID and non-AHCI refusals at probe), never on an emulated
        // identity (Codex binding-planner review, item 3).
        bare: Bare::Arms,
        word: Some("ahci-disk="),
        feature: None,
        tier: ahci_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::AhciPortStop),
    },
    // A SATA controller in RAID mode. No driver: `ahci` and `ahci-census`
    // both refuse the class at probe (src/ahci.rs, src/ahci_block.rs), and
    // this row makes the plan say so instead of `drv=none`. `dma: false`
    // is the row's own: no driver of this name arms anything.
    Row {
        driver: "ahci-raid",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Class {
            class: 0x01,
            subclass: 0x04,
            interface: None,
        },
        role: Role::Storage,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Never(Reason::RaidMode),
        word: None,
        feature: None,
        tier: family,
        interrupt: Interrupt::None,
        planner_decides: true,
        stop: Stop::FirmwareOwned("raid-mode"),
    },
    Row {
        driver: "ahci-census",
        provider: Provider::Native,
        vm_identity: Some(ahci_emulated),
        matches: Match::Class {
            class: 0x01,
            subclass: 0x06,
            interface: Some(0x01),
        },
        role: Role::Storage,
        binds: false,
        dma: true,
        declaration: Some(&dma_policy::AHCI),
        contain: None,
        bare: Bare::Arms,
        word: Some("ahci-census"),
        feature: None,
        tier: ahci_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::AhciPortStop),
    },
    Row {
        driver: "ata-bmide",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(piix3_identity),
        role: Role::Storage,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::ATA_BMIDE),
        contain: None,
        bare: Bare::Hypervisor,
        word: None,
        feature: None,
        tier: emulated,
        // Completion raises IRQ14 (src/ata.rs).
        interrupt: Interrupt::Legacy8259,
        planner_decides: true,
        stop: Stop::None,
    },
    // The legacy ATA ports without DMA (`ata-legacy`, src/block.rs): PIO
    // through the compatibility ports of an IDE-class function. It performs
    // no DMA, so the policy binds it automatically; the word starts it.
    Row {
        driver: "ata-pio",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Class {
            class: 0x01,
            subclass: 0x01,
            interface: None,
        },
        role: Role::Storage,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: Some(ATA_LEGACY_WORD),
        feature: None,
        tier: family,
        interrupt: Interrupt::None,
        planner_decides: true,
        stop: Stop::None,
    },
    Row {
        driver: "virtio-blk",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(virtio_blk_identity),
        role: Role::Storage,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::VIRTIO_BLK),
        contain: None,
        bare: Bare::VmEnvelope,
        word: Some("virtio-blk="),
        feature: None,
        tier: emulated,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::None,
    },
    Row {
        driver: "e1000",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(e1000_identity),
        role: Role::Network,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::E1000),
        contain: None,
        bare: Bare::Arms,
        word: Some("net"),
        feature: None,
        tier: emulated,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::E1000RxTxOff),
    },
    Row {
        driver: "i219",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(i219_identity),
        role: Role::Network,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::I219),
        contain: None,
        bare: Bare::Arms,
        word: Some("net-i219"),
        feature: None,
        // Host tests only: QEMU has no I219 model and no I219 has run it.
        tier: i219_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::I219Drain),
    },
    // The `i219-init` qualification entry (src/main.rs): identity, MAC and
    // PHY reset, link, and no DMA ring. A diagnostic that serves nothing;
    // it binds wherever the device is, by the no-DMA rule, and the driver
    // refuses a device firmware still owns.
    Row {
        driver: "i219-init",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(i219_identity),
        role: Role::Network,
        binds: false,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: Some("i219-init"),
        feature: None,
        tier: emulated,
        interrupt: Interrupt::None,
        planner_decides: true,
        stop: Stop::None,
    },
    Row {
        driver: "rtl8125",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(rtl8125_identity),
        role: Role::Network,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::RTL8125),
        contain: Some("rtl8125"),
        bare: Bare::VmEnvelope,
        word: Some("net-rtl8125"),
        feature: None,
        tier: rtl8125_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::Sequence(Sequence::Rtl8125Stop),
    },
    // The RTL8125 bring-up modes that start no DMA (`rtl8125-probe`,
    // `rtl8125-phy`, `rtl8125-linkdiag`, src/rtl8125_device.rs): identity,
    // chip and PHY registers, the bus-master fence on. A diagnostic that
    // serves nothing; it binds wherever the device is, by the no-DMA rule.
    Row {
        driver: "rtl8125-diag",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(rtl8125_identity),
        role: Role::Network,
        binds: false,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: Some("rtl8125-probe"),
        feature: None,
        tier: rtl8125_tier,
        interrupt: Interrupt::None,
        planner_decides: true,
        stop: Stop::None,
    },
    Row {
        driver: "xhci",
        provider: Provider::Native,
        vm_identity: Some(qemu_xhci),
        matches: Match::Class {
            class: 0x0c,
            subclass: 0x03,
            interface: Some(0x30),
        },
        role: Role::Input,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::XHCI),
        contain: None,
        bare: Bare::Arms,
        word: Some("usb-keyboard"),
        feature: None,
        tier: xhci_tier,
        interrupt: Interrupt::MsixOrMsi,
        planner_decides: true,
        // xhci-contain's `xhci::quiesce_unbound`, wired in the compose
        // (bind-migrate H30).
        stop: Stop::Sequence(Sequence::XhciHandoffHalt),
    },
    Row {
        driver: "usb-keyboard",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Over("xhci"),
        role: Role::Input,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: Some("usb-keyboard"),
        feature: None,
        tier: emulated,
        interrupt: Interrupt::None,
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: PS2_DRIVER,
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Platform,
        role: Role::Input,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: Some("ps2-keyboard"),
        feature: None,
        // Host tests only (docs/PS2-KEYBOARD.md); no recorded run. The
        // driver is lane/ps2-keyboard's; this branch carries only the row
        // (lane/bind-plan-fix-20261203) so the two compose.
        tier: emulated,
        // IRQ1 through the 8259 pair (src/ps2_keyboard.rs).
        interrupt: Interrupt::Legacy8259,
        // No PCI function and no DMA: nothing for the planner to decide.
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: "hda",
        provider: Provider::Native,
        vm_identity: Some(qemu_hda),
        matches: Match::Class {
            class: 0x04,
            subclass: 0x03,
            interface: Some(0),
        },
        role: Role::Sound,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::HDA),
        contain: Some("hda"),
        bare: Bare::ContainedOnly,
        word: Some("hda-enable"),
        feature: None,
        tier: hda_tier,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::None,
    },
    Row {
        driver: "virtio-sound",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Identity(virtio_sound_identity),
        role: Role::Sound,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::VIRTIO_SOUND),
        contain: None,
        bare: Bare::Hypervisor,
        word: None,
        feature: None,
        tier: emulated,
        interrupt: Interrupt::Polled,
        planner_decides: true,
        stop: Stop::None,
    },
];

/// Whether the capability list was walked, and what it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Caps {
    /// Not walked (not a type-0 header) or the walk was refused as
    /// malformed. Never read as "the capability is absent".
    Unread,
    Read {
        msi: bool,
        msix: bool,
        /// MSI Message Control's Multiple Message Capable encoding (bits
        /// 3:1; 0 when there is no MSI capability). The xHCI driver's MSI
        /// validation refuses the reserved encodings 6 and 7
        /// (`xhci_irq::msi_capable`), so the plan does too.
        msi_capable: u8,
    },
}

/// One enumerated PCI function, as configuration reads describe it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciFunction {
    pub at: Function,
    pub vendor: u16,
    pub device: u16,
    /// Base class, subclass, programming interface (24 bits).
    pub class: u32,
    /// The header-type byte, multi-function bit included.
    pub header: u8,
    /// Subsystem vendor and ID (offset 2Ch); zero for other header types.
    pub subsystem: u32,
    /// Bus Master Enable was set when the kernel first looked: firmware or
    /// an earlier stage left it (`dma::snapshot_inherited`'s reading).
    pub bus_master_as_found: bool,
    pub caps: Caps,
    /// What the containment operator's read-only checks said about this
    /// function (Codex review of bind-plan, item 2): a parsed IVRS alone
    /// never makes a function containable.
    pub contain: ContainCheck,
}

/// The containment operator's read-only verdict on one function, asked
/// before anything is enabled (`contain::containable` in the kernel: the
/// parsed IVRS unit, the function's identity, header, express shape, path,
/// peers and siblings, and the unit's device-table admission). What it
/// cannot judge without enabling or mapping (the extended capabilities
/// through ECAM, the unit's registers, the grant) is judged again when the
/// operator takes the function, and a refusal there leaves it unbound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainCheck {
    /// Not asked: no operator for this machine or this function.
    Unchecked,
    /// The operator could establish a domain for this function.
    Containable,
    /// The operator refuses it, in its own word.
    Refused(&'static str),
}

impl PciFunction {
    pub const EMPTY: PciFunction = PciFunction {
        at: Function {
            bus: 0,
            device: 0,
            function: 0,
        },
        vendor: 0,
        device: 0,
        class: 0,
        header: 0,
        subsystem: 0,
        bus_master_as_found: false,
        caps: Caps::Unread,
        contain: ContainCheck::Unchecked,
    };
}

fn row_matches(row: &Row, function: &PciFunction) -> bool {
    match row.matches {
        Match::Class {
            class,
            subclass,
            interface,
        } => {
            function.class >> 16 == u32::from(class)
                && (function.class >> 8) & 0xff == u32::from(subclass)
                && interface.is_none_or(|interface| function.class & 0xff == u32::from(interface))
        }
        Match::Identity(test) => test(function),
        Match::Platform | Match::Over(_) => false,
    }
}

/// Whether `row` recognises `function` (by class, identity), whether or not
/// it binds it.
pub fn matches(row: &Row, function: &PciFunction) -> bool {
    row_matches(row, function)
}

/// The first binding row that matches: table order is the precedence.
pub fn supporting_row(table: &'static [Row], function: &PciFunction) -> Option<&'static Row> {
    table
        .iter()
        .find(|row| row.binds && row_matches(row, function))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Firmware {
    Bios,
    Efi,
}

/// How far the ACPI read got.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Acpi {
    /// The root table validated; table facts below are meaningful.
    Read,
    /// The loader passed no RSDP.
    NoRsdp,
    /// The RSDP or root table was refused.
    Refused,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ivrs {
    Absent,
    /// Listed and accepted by `ivrs::parse`, the parser a `dma-contain` boot
    /// uses. The unit itself is not touched by the plan.
    Valid,
    /// Listed and refused.
    Invalid,
}

/// Platform facts, all from reads the kernel already performs elsewhere.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Platform {
    pub firmware: Firmware,
    /// CPUID.1:ECX bit 31.
    pub hypervisor: bool,
    pub framebuffer: bool,
    /// A UART answers at COM1 (its line status does not read 0xff).
    pub serial: bool,
    pub acpi: Acpi,
    pub ivrs: Ivrs,
    /// A table with the signature `DMAR` is listed. Presence only.
    pub dmar: bool,
    pub dmar_valid: bool,
    /// A table with the signature `HPET` is listed. Presence only.
    pub hpet: bool,
    /// FADT IAPC_BOOT_ARCH bit 1 (an 8042 controller exists), when the FADT
    /// is new enough to carry the field.
    pub i8042: Option<bool>,
    /// Validated revision-one FADT without a boot architecture field.
    pub legacy_fadt: bool,
    /// Enabled processors and I/O APICs the MADT lists.
    pub cpus: Option<u16>,
    pub ioapics: Option<u8>,
    /// The machine record the enumerated functions match ([`machine`]).
    pub machine: Option<Machine>,
}

impl Platform {
    /// Permission to try a bounded handshake, never evidence of a device.
    pub fn legacy_keyboard_probe(&self) -> bool {
        self.firmware == Firmware::Bios
            && self.acpi == Acpi::Read
            && self.legacy_fadt
            && self.i8042.is_none()
    }
}

/// The machine as enumerated. `functions` may hold fewer than `seen` when
/// the collector's storage was smaller than the machine.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    pub functions: &'a [PciFunction],
    pub seen: usize,
    pub platform: Platform,
    pub request: Request<'a>,
}

/// One uncontained DMA device the operator named, by driver and address.
#[derive(Clone, Copy, Debug)]
pub struct Selected<'a> {
    pub driver: &'a str,
    pub at: Function,
}

/// What the operator asked for beyond the defaults. The experimental
/// profile and its per-device selection are the only route by which an
/// uncontained DMA device binds: both are needed, for each device.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The explicit experimental profile was asked for.
    pub experimental: bool,
    /// The virtual development profile was asked for (`dev-vm`).
    pub dev_vm: bool,
    /// The devices individually selected inside it.
    pub selected: &'a [Selected<'a>],
    /// The line's disk (`disk_select`, resolved once by
    /// `bind_admit::parse`): beside another disk the boot leaves the NVMe
    /// out of its automatic targets, and the plan says so.
    pub disk: crate::disk_select::Disk,
}

/// The boot words for [`Request`], parsed by `bind_admit::parse`: the
/// profile word, and one selection `dma-uncontained=<driver>@BB:DD.F` (or a
/// comma-separated list) per device.
pub const PROFILE_WORD: &str = "dma-experimental";
pub const SELECT_WORD: &str = "dma-uncontained=";
/// The virtual development profile (owner ruling 2026-12-03): explicitly
/// selected, and in force only with the CPUID hypervisor bit as well.
/// Neither alone binds anything.
pub const DEV_VM_WORD: &str = "dev-vm";
/// The legacy ATA ports without DMA.
pub const ATA_LEGACY_WORD: &str = "ata-legacy";

impl Request<'_> {
    pub const NONE: Request<'static> = Request {
        experimental: false,
        dev_vm: false,
        selected: &[],
        disk: crate::disk_select::Disk::Default,
    };

    /// `dev-vm` and nothing else.
    pub const DEV_VM: Request<'static> = Request {
        dev_vm: true,
        ..Request::NONE
    };

    /// Whether this driver at this address may bind uncontained.
    pub fn selects(&self, driver: &str, at: Function) -> bool {
        (self.experimental || cfg!(absd_mutant_bind_selection_without_profile))
            && self.selected.iter().any(|selected| {
                selected.driver == driver
                    && (selected.at.bus, selected.at.device, selected.at.function)
                        == (at.bus, at.device, at.function)
            })
    }
}

/// The IOMMU table found and whether this kernel has a backend it can
/// operate for it on this boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    /// ACPI lists no remapping table (or ACPI was not read).
    NoTable,
    /// A table is listed and this kernel has no backend for it.
    Absent { table: &'static str },
    /// A table is listed, a backend exists, and it cannot be used here.
    Unusable {
        table: &'static str,
        reason: &'static str,
    },
    /// A backend the kernel can operate. The plan did not operate it.
    Operable {
        table: &'static str,
        name: &'static str,
    },
}

/// The one place that says which remapping tables have a backend. A VT-d
/// backend changes the `dmar` arm and nothing else in this module.
pub fn backend(platform: &Platform) -> Backend {
    if platform.acpi != Acpi::Read {
        return Backend::NoTable;
    }
    match (platform.ivrs, platform.dmar) {
        (Ivrs::Valid, _) => Backend::Operable {
            table: "ivrs",
            name: "amd-vi",
        },
        (Ivrs::Invalid, _) => Backend::Unusable {
            table: "ivrs",
            reason: "ivrs-refused",
        },
        (Ivrs::Absent, true) => Backend::Absent { table: "dmar" },
        (Ivrs::Absent, false) => Backend::NoTable,
    }
}

/// HDA uses the planner on VT-d. The other VT-d targets still use their
/// existing explicit operator path.
pub(crate) fn backend_for(row: &Row, platform: &Platform) -> Backend {
    if row.contain != Some("hda") || !platform.dmar || platform.acpi != Acpi::Read {
        return backend(platform);
    }
    match (platform.ivrs, platform.dmar_valid) {
        (Ivrs::Absent, true) => Backend::Operable {
            table: "dmar",
            name: "vt-d",
        },
        (Ivrs::Absent, false) => Backend::Unusable {
            table: "dmar",
            reason: "dmar-refused",
        },
        _ => Backend::Unusable {
            table: "dmar",
            reason: "ivrs-and-dmar",
        },
    }
}

/// What the policy could put around a function's DMA. None of these is
/// containment: a function is contained only while the seam holds a live
/// domain for it (`bind_admit::consult`'s `live_domain`), which the plan
/// never has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Containment {
    /// The driver performs no DMA, or no driver matches.
    NotApplicable,
    /// The driver has a domain path and the named backend is operable here:
    /// the function could be contained once the operator establishes a
    /// domain for it. Rendered `would:<backend>`; never counted contained.
    Containable(&'static str),
    /// The virtual development profile is in force and the device is one
    /// it covers. Isolation is the host's, an environmental assumption:
    /// nothing ABSD programs confines the device and nothing verifies the
    /// host does.
    HostMediated,
    Uncontained,
}

impl fmt::Display for Containment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Containment::NotApplicable => f.write_str("n/a"),
            Containment::Containable(name) => write!(f, "would:{name}"),
            Containment::HostMediated => f.write_str("assumed"),
            Containment::Uncontained => f.write_str("none"),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    /// The driver needs MSI-X or MSI and the function has neither.
    NeedsMsi,
    /// No MSI-X, and the MSI capability fails the driver's configuration
    /// check (a reserved Multiple Message Capable encoding).
    MsiUnusable,
    /// The driver needs a capability the walk could not establish.
    CapabilitiesUnread,
    /// The driver arms only inside a domain and this machine lists no
    /// remapping table the kernel could use.
    NeedsContainment,
    /// The driver arms only inside a domain; a remapping table is listed
    /// and this kernel has no backend for it.
    BackendAbsent,
    /// The driver arms only inside a domain, the backend is operable, and
    /// its operator refuses this function (identity, scope, path, unit) or
    /// was not asked ([`ContainCheck`]).
    NotContainable,
    /// The driver exists only for an emulated device and no hypervisor was
    /// observed.
    VmOnly,
    /// A SATA controller firmware configured in RAID mode (class 01.04):
    /// the AHCI drivers refuse it, and the firmware setting has to change.
    RaidMode,
    /// Uncontained, and the operator did not select this device inside the
    /// experimental profile. Only in a [`Binding`]; the plan's decision for
    /// it is [`Decision::ExperimentalUncontained`].
    NotSelected,
}

impl Reason {
    pub const fn name(self) -> &'static str {
        match self {
            Reason::NeedsMsi => "needs-msi",
            Reason::MsiUnusable => "msi-unusable",
            Reason::CapabilitiesUnread => "caps-unread",
            Reason::NeedsContainment => "needs-containment",
            Reason::BackendAbsent => "backend-absent",
            Reason::NotContainable => "not-containable",
            Reason::VmOnly => "vm-only",
            Reason::RaidMode => "raid-mode",
            Reason::NotSelected => "not-selected",
        }
    }
}

/// What the policy would decide. Closed: every planned function gets
/// exactly one of these.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Would bind automatically: no DMA, or contained.
    Auto,
    /// DMA-capable and uncontained, and not selected: does not bind. It
    /// could bind only inside the experimental profile, individually
    /// selected.
    ExperimentalUncontained,
    /// The same device, selected inside the experimental profile: binds
    /// uncontained, and the system's isolation claim is degraded.
    ExperimentalSelected,
    /// Binds under the QEMU development profile: host-mediated isolation,
    /// never counted as contained.
    Development,
    NoDriver,
    Refused(Reason),
    /// A bridge: summarized, never planned.
    NotADevice,
}

/// What today's kernel does with today's boot words. A fact about current
/// behaviour, reported beside the policy and never as the policy's route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Today {
    /// No driver matches.
    Nothing,
    /// A boot with no word reaches the driver.
    Default,
    /// The named boot word starts the driver.
    Word(&'static str),
    /// The named word starts it inside a domain when `dma-contain=` names
    /// the function.
    ContainWord(&'static str),
    /// The named word starts the driver and an ordinary boot contains the
    /// function automatically (no `dma-contain=` needed).
    AutoContained(&'static str),
    /// A boot with no word starts the driver and contains the function
    /// automatically (the NVMe, lane nvme-contain-20261203).
    DefaultContained,
    /// Contained by default, but this line names another disk, so the
    /// automatic path leaves it out and nothing binds it (Kimi r1b item 1).
    NotTheDisk,
    /// The driver refuses this function whatever word is given.
    Refuses,
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub function: PciFunction,
    pub label: &'static str,
    /// The supporting row, if any: "supported".
    pub row: Option<&'static Row>,
    /// The row's evidence for this function: "qualified".
    pub tier: Option<Tier>,
    pub containment: Containment,
    pub decision: Decision,
    /// The decision as a boot path would act on it.
    pub binding: Binding,
    pub today: Today,
    /// The policy's decision and today's behaviour disagree.
    pub differs: bool,
    /// The diagnostic row (one that never serves the device: the AHCI
    /// census, `i219-init`) that also matches, and its binding.
    pub also: Option<(&'static Row, Binding)>,
}

/// Under what a driver binds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Under {
    /// The driver performs no DMA.
    NoDma,
    /// Inside a domain of the named backend.
    Contained(&'static str),
    /// The QEMU development profile: the host mediates.
    HostMediated,
    /// Uncontained, selected inside the experimental profile.
    ExperimentalSelected,
    /// Exact polled controller discovered for the compatibility console.
    TrustedKeyboard,
    /// Discovered portable storage without a DMA remapper.
    TrustedStorage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Left {
    NoDriver,
    Bridge,
}

/// The decision for one function in the form a boot path consumes: bind
/// this driver under this, refuse it for this reason, or leave the function
/// alone. Every [`Decision`] maps to exactly one of these ([`binding`]).
#[derive(Clone, Copy, Debug)]
pub enum Binding {
    Bind {
        driver: &'static Row,
        under: Under,
    },
    Refuse {
        driver: &'static Row,
        reason: Reason,
    },
    Leave(Left),
}

impl Binding {
    pub const fn name(&self) -> &'static str {
        match self {
            Binding::Bind { .. } => "bind",
            Binding::Refuse { .. } => "refuse",
            Binding::Leave(_) => "leave",
        }
    }
}

/// Everything decided about one function.
#[derive(Clone, Copy, Debug)]
pub struct Resolved {
    pub row: Option<&'static Row>,
    pub tier: Option<Tier>,
    pub containment: Containment,
    pub decision: Decision,
    pub binding: Binding,
    pub today: Today,
}

impl Entry {
    pub const EMPTY: Entry = Entry {
        function: PciFunction::EMPTY,
        label: "",
        row: None,
        tier: None,
        containment: Containment::NotApplicable,
        decision: Decision::NoDriver,
        binding: Binding::Leave(Left::NoDriver),
        today: Today::Nothing,
        differs: false,
        also: None,
    };

    pub fn driver(&self) -> &'static str {
        self.row.map_or("none", |row| row.driver)
    }
}

/// A short name for a class code, for the screen.
pub fn class_label(class: u32) -> &'static str {
    match (class >> 16, (class >> 8) & 0xff, class & 0xff) {
        (0x01, 0x08, 0x02) => "nvme",
        (0x01, 0x06, _) => "sata",
        (0x01, 0x04, _) => "raid",
        (0x01, 0x01, _) => "ide",
        (0x01, _, _) => "stor",
        (0x02, 0x00, _) => "net",
        // "Other network controller": where Wi-Fi cards usually sit.
        (0x02, 0x80, _) => "wlan",
        (0x02, _, _) => "net",
        (0x03, _, _) => "disp",
        (0x04, 0x03, _) => "audio",
        (0x04, _, _) => "media",
        (0x05, _, _) => "mem",
        (0x06, _, _) => "brdg",
        (0x07, _, _) => "comm",
        (0x08, _, _) => "sys",
        (0x09, _, _) => "input",
        (0x0c, 0x03, 0x30) => "usb",
        (0x0c, 0x03, 0x20) => "ehci",
        (0x0c, 0x03, 0x10) => "ohci",
        (0x0c, 0x03, 0x00) => "uhci",
        (0x0c, 0x03, _) => "usb?",
        (0x0c, 0x05, _) => "smbus",
        (0x0c, _, _) => "sbus",
        (0x0d, _, _) => "wless",
        (0x10, _, _) => "crypt",
        (0x11, _, _) => "dsp",
        (0xff, _, _) => "vend",
        _ => "other",
    }
}

/// The driver's own transport order decides (`xhci_irq::transport`). The
/// plan reads no BAR, so it cannot run `xhci_irq::validate` against the
/// controller's register layout: MSI-X that is present is taken as passing.
/// That matters only for a function with MSI-X that fails validation and no
/// MSI, which the driver then refuses at probe.
fn interrupt_refusal(row: &Row, function: &PciFunction) -> Option<Reason> {
    if row.interrupt != Interrupt::MsixOrMsi {
        return None;
    }
    let Caps::Read {
        msi,
        msix,
        msi_capable,
    } = function.caps
    else {
        return Some(Reason::CapabilitiesUnread);
    };
    // MSI counts only when the driver's own validation would accept it.
    // Where plan and driver still differ: the driver also checks the
    // MSI-X table and PBA BARs and HCSPARAMS1's interrupter count, which
    // need BAR reads the plan does not make (docs/GENERIC-X86.md).
    // Named as lane/bind-plan-fix-20261203 (920b9412) names it.
    match xhci_irq::transport(msix.then_some(Ok(())), msi.then_some(())) {
        Err(_) => Some(Reason::NeedsMsi),
        Ok(xhci_irq::Transport::Msix(())) => None,
        Ok(xhci_irq::Transport::Msi { .. }) => {
            xhci_irq::msi_capable(u32::from(msi_capable) << xhci_irq::MSI_CAPABLE_SHIFT)
                .err()
                .map(|_| Reason::MsiUnusable)
        }
    }
}

/// Whether the virtual development profile is in force for this boot. The
/// one place that decides it. Owner ruling 2026-12-03: "The hypervisor bit
/// establishes neither QEMU identity nor DMA isolation." "The hypervisor
/// bit must not silently authorize otherwise prohibited DMA." The profile
/// needs the operator's `dev-vm` word; the hypervisor bit is required as
/// well (a physical machine with the word binds nothing under it), but is
/// never enough. Isolation under the profile is the host's, reported as an
/// environmental assumption and never as containment.
pub fn development_profile(platform: &Platform, request: &Request<'_>) -> bool {
    profile_in_force(platform.hypervisor, request.dev_vm)
}

/// [`development_profile`] from its two inputs, for kernel paths that ask
/// before (or without) the collected facts: the AHCI gates and the
/// VM-envelope witness (review R2-B1).
pub fn profile_in_force(hypervisor: bool, dev_vm: bool) -> bool {
    // Mutant: the hypervisor bit alone puts the boot in the profile.
    hypervisor && (dev_vm || cfg!(absd_mutant_bind_hypervisor_alone))
}

fn vm_trusted(row: &Row) -> bool {
    row.declaration
        .is_some_and(|declaration| declaration.state == State::Assumed(Assumption::VmTrusted))
}

/// The policy's containment and decision for a supported function.
pub fn decide(
    row: &Row,
    function: &PciFunction,
    platform: &Platform,
    backend: Backend,
    request: &Request<'_>,
) -> (Containment, Decision) {
    let containment = if !row.dma {
        Containment::NotApplicable
    } else if let (Some(_), Backend::Operable { name, .. }) = (row.contain, backend)
        // Mutant: a parsed IVRS alone makes the function containable.
        && (function.contain == ContainCheck::Containable
            || cfg!(absd_mutant_bind_contained_unchecked))
    {
        Containment::Containable(name)
    } else if !matches!(row.bare, Bare::ContainedOnly)
        && development_profile(platform, request)
        && (vm_trusted(row) || row.vm_identity.is_some_and(|test| test(function)))
    {
        if cfg!(absd_mutant_bind_dev_counted_contained) {
            Containment::Containable("host")
        } else {
            Containment::HostMediated
        }
    } else {
        Containment::Uncontained
    };
    if let Some(reason) = interrupt_refusal(row, function) {
        return (containment, Decision::Refused(reason));
    }
    // A row that only names a refusal: no profile, selection or domain
    // changes it.
    if let Bare::Never(reason) = row.bare {
        return (containment, Decision::Refused(reason));
    }
    let decision = match containment {
        Containment::NotApplicable | Containment::Containable(_) => Decision::Auto,
        Containment::HostMediated => Decision::Development,
        // No fallback: a driver with a contained path that cannot be used
        // here is refused below, never offered the uncontained route.
        Containment::Uncontained => {
            let arms = match row.bare {
                // A row with a contained path (NVMe, AHCI) keeps the bare
                // route only where no backend could contain it: beside an
                // operable backend whose operator refused the function,
                // never.
                // Mutant: the bare route beside an operable backend.
                Bare::Arms => {
                    row.contain.is_none()
                        || !matches!(backend, Backend::Operable { .. })
                        || cfg!(absd_mutant_bind_nvme_bare_beside_backend)
                }
                Bare::VmEnvelope | Bare::Hypervisor | Bare::ContainedOnly | Bare::Never(_) => false,
            };
            // Mutant: a driver whose contained path is unusable here is
            // offered the uncontained route after all.
            let arms =
                arms || (cfg!(absd_mutant_bind_fallback_uncontained) && row.contain.is_some());
            // Only the exact selection arms; an emulated identity is never a
            // selection (Codex binding-planner review, item 3). Mutant: the
            // profile word with QEMU's identity arms without one.
            let identity_selects = cfg!(absd_mutant_bind_emulated_identity_arms)
                && request.experimental
                && row.vm_identity.is_some_and(|test| test(function));
            if arms && (request.selects(row.driver, function.at) || identity_selects) {
                Decision::ExperimentalSelected
            } else if arms {
                Decision::ExperimentalUncontained
            } else if row.contain.is_none() {
                Decision::Refused(Reason::VmOnly)
            } else if matches!(backend, Backend::Operable { .. })
                && cfg!(absd_mutant_bind_auto_fallback_uncontained)
            {
                // Mutant: automatic binding falls back to uncontained when
                // the operator refuses.
                Decision::ExperimentalUncontained
            } else {
                // Never the uncontained route.
                Decision::Refused(containment_reason(backend))
            }
        }
    };
    (containment, decision)
}

/// Why a driver with a contained path cannot have one here: the backend is
/// operable and its operator refused (or was not asked about) the function,
/// a table is listed with no backend for it, or no remapping table the
/// kernel could use is listed.
pub fn containment_reason(backend: Backend) -> Reason {
    match backend {
        Backend::Operable { .. } => Reason::NotContainable,
        Backend::Absent { .. } => Reason::BackendAbsent,
        Backend::NoTable | Backend::Unusable { .. } => Reason::NeedsContainment,
    }
}

/// What today's kernel does with this function.
pub fn today(
    row: &Row,
    function: &PciFunction,
    platform: &Platform,
    backend: Backend,
    decision: Decision,
    request: &Request<'_>,
) -> Today {
    if interrupt_refusal(row, function).is_some() {
        return Today::Refuses;
    }
    let started = row.word.map_or(Today::Default, Today::Word);
    // A migrated row: the kernel does what the planner decided. Its word
    // (or a boot with none) still reaches the driver, which binds exactly
    // when the decision binds.
    if row.planner_decides {
        return match decision {
            // A contained binding needs a live domain, which an ordinary
            // boot establishes automatically for the planner's targets
            // whose driver its line starts (src/main.rs, automatic_contain).
            Decision::Auto if row.contain.is_some() => match (row.word, backend) {
                (Some(word), Backend::Operable { .. }) => Today::AutoContained(word),
                // The automatic path's own decision (`bind_admit::
                // started_drivers`): beside another named disk the NVMe is
                // not a target, so it stays unbound.
                (None, Backend::Operable { .. })
                    if !request.disk.nvme() && !cfg!(absd_mutant_bind_nvme_plan_ignores_disk) =>
                {
                    Today::NotTheDisk
                }
                (None, Backend::Operable { .. }) => Today::DefaultContained,
                _ => Today::Refuses,
            },
            Decision::Auto | Decision::Development | Decision::ExperimentalSelected => started,
            _ => Today::Refuses,
        };
    }
    if !row.dma {
        return started;
    }
    let uncontained = match row.bare {
        Bare::Arms => true,
        Bare::VmEnvelope | Bare::Hypervisor => platform.hypervisor,
        Bare::ContainedOnly | Bare::Never(_) => false,
    };
    if uncontained {
        return started;
    }
    match (row.contain, row.word, backend) {
        (Some(_), Some(word), Backend::Operable { .. }) => Today::ContainWord(word),
        _ => Today::Refuses,
    }
}

/// The decision as the action a boot path takes.
pub fn binding(row: &'static Row, containment: Containment, decision: Decision) -> Binding {
    let bind = |under| Binding::Bind { driver: row, under };
    let refuse = |reason| Binding::Refuse {
        driver: row,
        reason,
    };
    match (decision, containment) {
        // Binds inside a domain or not at all: the seam arms it only while
        // a live domain holds the function.
        (Decision::Auto, Containment::Containable(name)) => bind(Under::Contained(name)),
        (Decision::Auto, Containment::NotApplicable) => bind(Under::NoDma),
        // `decide` gives `Auto` for nothing else; an uncontained `Auto`
        // would be a defect, and it does not bind.
        (Decision::Auto, _) => refuse(Reason::NeedsContainment),
        (Decision::Development, _) => bind(Under::HostMediated),
        (Decision::ExperimentalSelected, _) => bind(Under::ExperimentalSelected),
        (Decision::ExperimentalUncontained, _) => refuse(Reason::NotSelected),
        (Decision::Refused(reason), _) => refuse(reason),
        (Decision::NoDriver, _) => Binding::Leave(Left::NoDriver),
        (Decision::NotADevice, _) => Binding::Leave(Left::Bridge),
    }
}

/// The whole decision for one function: the supporting row, its evidence,
/// the containment, the policy's decision, the action, and what today's
/// kernel does instead. Pure; this is what a boot path would call.
pub fn resolve(
    function: &PciFunction,
    platform: &Platform,
    request: &Request<'_>,
    table: &'static [Row],
) -> Resolved {
    if is_bridge(function) {
        return Resolved {
            row: None,
            tier: None,
            containment: Containment::NotApplicable,
            decision: Decision::NotADevice,
            binding: Binding::Leave(Left::Bridge),
            today: Today::Nothing,
        };
    }
    let Some(row) = supporting_row(table, function) else {
        return Resolved {
            row: None,
            tier: None,
            containment: Containment::NotApplicable,
            decision: Decision::NoDriver,
            binding: Binding::Leave(Left::NoDriver),
            today: Today::Nothing,
        };
    };
    let backend = backend_for(row, platform);
    let (containment, decision) = decide(row, function, platform, backend, request);
    Resolved {
        row: Some(row),
        tier: Some((row.tier)(function, platform)),
        containment,
        decision,
        binding: binding(row, containment, decision),
        today: today(row, function, platform, backend, decision, request),
    }
}

/// The decision for `function` when the driver of `row` asks to arm it:
/// what the kernel's seam acts on. For the row [`resolve`] chooses this is
/// `resolve`'s binding. A diagnostic row that never binds (the AHCI census)
/// is decided by the same policy over its own row. A row that does not
/// match the function, or that table order gives to another driver, gets
/// `None`: the planner has no binding for that pair.
pub fn resolve_for(
    row: &'static Row,
    function: &PciFunction,
    platform: &Platform,
    request: &Request<'_>,
    table: &'static [Row],
) -> Option<Binding> {
    if is_bridge(function) || !row_matches(row, function) {
        return None;
    }
    if row.binds {
        let resolved = resolve(function, platform, request, table);
        return resolved
            .row
            .is_some_and(|chosen| core::ptr::eq(chosen, row))
            .then_some(resolved.binding);
    }
    let (containment, decision) =
        decide(row, function, platform, backend_for(row, platform), request);
    Some(binding(row, containment, decision))
}

/// A no-DMA row decided on its own for `function`, whichever row table
/// order gives the function to: what a no-DMA path (the legacy ATA ports)
/// asks, since it starts no DMA and so is never the uncontained route of
/// the DMA driver that was chosen. `None` for a DMA row, a bridge or a
/// function the row does not match.
pub fn resolve_no_dma(
    row: &'static Row,
    function: &PciFunction,
    platform: &Platform,
    request: &Request<'_>,
) -> Option<Binding> {
    if row.dma || is_bridge(function) || !row_matches(row, function) {
        return None;
    }
    let (containment, decision) =
        decide(row, function, platform, backend_for(row, platform), request);
    Some(binding(row, containment, decision))
}

/// Who, if anyone, may set a function's Bus Master Enable in this boot:
/// what the firmware-master decision (`bind_admit::disposition`) asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Claimant {
    /// A migrated row binds it: the planner's own answer.
    Binds,
    /// An unmigrated row's old rule may still start its driver here, by
    /// default or by its word.
    MayBind,
    /// Drivers match and none binds it in this boot.
    Declined,
    /// No row matches the function.
    NoDriver,
}

/// The claimant of `function` among every row that matches it, the
/// diagnostic rows included.
pub fn claimant(
    function: &PciFunction,
    platform: &Platform,
    request: &Request<'_>,
    table: &'static [Row],
) -> Claimant {
    let mut found = Claimant::NoDriver;
    for row in table.iter().filter(|row| row_matches(row, function)) {
        if row.planner_decides {
            // A no-DMA binding never sets Bus Master Enable: it claims
            // nothing here.
            if let Some(Binding::Bind { under, .. }) =
                resolve_for(row, function, platform, request, table)
                && under != Under::NoDma
            {
                return Claimant::Binds;
            }
            if found == Claimant::NoDriver {
                found = Claimant::Declined;
            }
            continue;
        }
        let backend = backend_for(row, platform);
        let (_, decision) = decide(row, function, platform, backend, request);
        found = match today(row, function, platform, backend, decision, request) {
            Today::Default | Today::Word(_) => Claimant::MayBind,
            Today::Nothing
            | Today::ContainWord(_)
            | Today::AutoContained(_)
            | Today::DefaultContained
            | Today::NotTheDisk
            | Today::Refuses
                if found == Claimant::MayBind =>
            {
                found
            }
            Today::Nothing
            | Today::ContainWord(_)
            | Today::AutoContained(_)
            | Today::DefaultContained
            | Today::NotTheDisk
            | Today::Refuses => Claimant::Declined,
        };
    }
    found
}

/// Whether `function` is a bridge: never bound, and its bus mastering
/// forwards for the devices behind it.
pub fn bridge(function: &PciFunction) -> bool {
    is_bridge(function)
}

/// The row whose declaration `owner` arms with (`Declaration::owner`).
pub fn row_for_owner(table: &'static [Row], owner: &str) -> Option<&'static Row> {
    table.iter().find(|row| {
        row.declaration
            .is_some_and(|declaration| declaration.owner == owner)
    })
}

fn differs(decision: Decision, today: Today) -> bool {
    match (decision, today) {
        (Decision::Auto, Today::Default) => false,
        (Decision::Auto, _) => true,
        (Decision::ExperimentalUncontained, Today::Refuses) => false,
        (Decision::ExperimentalUncontained, _) => true,
        (Decision::Refused(_), Today::Refuses) => false,
        (Decision::Refused(_), _) => true,
        // Selected and bound uncontained: today agrees unless it refuses.
        (Decision::ExperimentalSelected, Today::Refuses) => true,
        (Decision::ExperimentalSelected, _) => false,
        (Decision::Development | Decision::NoDriver | Decision::NotADevice, _) => false,
    }
}

/// Whether an input path is usable under the policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Path {
    Yes,
    /// Only inside the experimental profile: its controller is uncontained.
    Experimental,
    /// Only under the QEMU development profile.
    Development,
    No(&'static str),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Bridges {
    pub host: usize,
    pub isa: usize,
    pub pci: usize,
    pub other: usize,
}

/// Everything the plan says beyond its per-function entries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub platform: Platform,
    pub backend: Backend,
    /// Functions enumerated on the machine.
    pub seen: usize,
    /// Entries written to the caller's storage.
    pub planned: usize,
    /// Enumerated functions with no entry: beyond the collector's storage
    /// or beyond the plan's.
    pub dropped: usize,
    /// Snapshot rows that repeated an earlier BDF and were ignored.
    pub duplicates: usize,
    pub bridges: Bridges,
    /// Functions found with Bus Master Enable set, bridges included.
    pub bus_master_as_found: usize,
    pub bus_master_bridges: usize,
    /// Of those, the ones no live domain holds: in the plan, all of them.
    pub bus_master_uncontained: usize,
    /// Functions a live domain holds. The plan establishes no domain, so
    /// this is 0 in every plan; it is printed so a reader never takes
    /// `containable` for it.
    pub contained: usize,
    /// Functions an operable backend could contain, once a domain is live.
    pub containable: usize,
    /// Devices bound under the virtual development profile (host-assumed).
    pub host_mediated: usize,
    /// What degrades the isolation claim for the whole system.
    pub isolation: Isolation,
    pub differing: usize,
    pub serial_input: Path,
    pub usb_input: Path,
    pub ps2_input: Path,
    /// Console plus an input path the policy binds automatically.
    pub ram_session: Result<(&'static str, &'static str), &'static str>,
    /// A storage function bound under the virtual development profile: the
    /// only install candidate a plan offers (no domain is live in a plan).
    /// Necessary for offering installation, not sufficient: see [`render`].
    pub install_candidate: Option<(Function, Under)>,
    /// A storage function that could bind contained once a domain is live.
    /// Named, never offered.
    pub containable_storage: Option<Function>,
    /// What an ordinary boot with these words would do about the as-found
    /// masters (`bind_admit::plan_quiesce`); set by the plan boot.
    pub quiesce: Option<QuiescePlan>,
    /// The first selection an ordinary boot would refuse; set by the plan
    /// boot (`bind_admit::check_selections`).
    pub selection_refused: Option<SelectionNote>,
}

/// The firmware-master dispositions an ordinary boot would reach.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuiescePlan {
    /// Would run the driver's stop sequence (and clear only if it confirms).
    pub stop: usize,
    /// Would be left untouched: nobody has established ownership or idle.
    pub unresolved: usize,
    /// Would be left to a driver, as a bridge, or by `dma-quiesce=off`.
    pub left: usize,
}

/// A selection the ordinary boot refuses, for the plan to name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectionNote {
    pub driver: &'static str,
    pub at: Function,
    pub why: crate::bind_admit::SelectionRefusal,
}

/// DMA-capable functions nothing ABSD programs confines, by cause. A
/// function is counted once in `uncontained` however many causes it has.
/// Declining to bind a driver does not remove a function from this: one
/// left bus-mastering before the kernel started is counted whether or not
/// anything binds it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Isolation {
    pub uncontained: usize,
    /// Bound uncontained by selection inside the experimental profile.
    pub selected: usize,
    /// Bound uncontained by today's kernel in a boot with no word.
    pub default_boot: usize,
    /// Found with Bus Master Enable set, not a bridge, in no domain and not
    /// a development-profile device.
    pub firmware_bus_master: usize,
}

impl Isolation {
    pub const fn degraded(&self) -> bool {
        self.uncontained > 0
    }
}

fn usb_input(entries: &[Entry]) -> Path {
    let rank = |path: Path| match path {
        Path::Yes => 3,
        Path::Experimental => 2,
        Path::Development => 1,
        Path::No(_) => 0,
    };
    let mut best = None;
    for entry in entries
        .iter()
        .filter(|entry| entry.row.is_some_and(|row| row.driver == "xhci"))
    {
        let path = match entry.decision {
            Decision::Auto => Path::Yes,
            Decision::ExperimentalUncontained | Decision::ExperimentalSelected => {
                Path::Experimental
            }
            Decision::Development => Path::Development,
            Decision::Refused(reason) => Path::No(reason.name()),
            Decision::NoDriver | Decision::NotADevice => continue,
        };
        if best.is_none_or(|best| rank(path) > rank(best)) {
            best = Some(path);
        }
    }
    best.unwrap_or(Path::No("no-xhci"))
}

fn key(function: &PciFunction) -> u32 {
    u32::from(function.at.bus) << 8
        | u32::from(function.at.device) << 3
        | u32::from(function.at.function)
}

fn is_bridge(function: &PciFunction) -> bool {
    function.class >> 16 == 0x06 || matches!(function.header & 0x7f, 1 | 2)
}

/// Plans `snapshot` against `table` into `out`. Bounded by `out`: functions
/// that do not fit are counted in `dropped`, never written past the end.
/// Entries come out in bus/device/function order whatever order they came
/// in; a repeated BDF keeps its first row.
pub fn plan(snapshot: &Snapshot<'_>, table: &'static [Row], out: &mut [Entry]) -> Summary {
    let platform = snapshot.platform;
    let backend = snapshot
        .functions
        .iter()
        .find_map(|function| {
            let row = supporting_row(table, function)?;
            (row.contain == Some("hda")).then(|| backend_for(row, &platform))
        })
        .unwrap_or_else(|| backend(&platform));
    let mut planned = 0usize;
    let mut dropped = snapshot.seen.saturating_sub(snapshot.functions.len());
    let mut duplicates = 0usize;
    for function in snapshot.functions {
        if out[..planned]
            .iter()
            .any(|entry| key(&entry.function) == key(function))
        {
            duplicates += 1;
            continue;
        }
        if planned == out.len() {
            dropped += 1;
            continue;
        }
        let resolved = resolve(function, &platform, &snapshot.request, table);
        out[planned] = Entry {
            function: *function,
            label: class_label(function.class),
            row: resolved.row,
            tier: resolved.tier,
            containment: resolved.containment,
            decision: resolved.decision,
            binding: resolved.binding,
            today: resolved.today,
            // A migrated row cannot differ: the kernel acts on the decision.
            differs: !resolved.row.is_some_and(|row| row.planner_decides)
                && differs(resolved.decision, resolved.today),
            also: table.iter().filter(|row| !row.binds).find_map(|row| {
                resolve_for(row, function, &platform, &snapshot.request, table)
                    .map(|binding| (row, binding))
            }),
        };
        planned += 1;
    }
    let entries = &mut out[..planned];
    entries.sort_unstable_by_key(|entry| key(&entry.function));
    let entries = &out[..planned];

    let mut bridges = Bridges::default();
    for entry in entries
        .iter()
        .filter(|entry| entry.decision == Decision::NotADevice)
    {
        match (
            entry.function.class >> 16,
            (entry.function.class >> 8) & 0xff,
        ) {
            (0x06, 0x00) => bridges.host += 1,
            (0x06, 0x01) => bridges.isa += 1,
            (0x06, 0x04 | 0x09) => bridges.pci += 1,
            _ => bridges.other += 1,
        }
    }
    let as_found = |entry: &&Entry| entry.function.bus_master_as_found;
    let selected = |entry: &Entry| entry.decision == Decision::ExperimentalSelected;
    let default_boot = |entry: &Entry| {
        entry
            .row
            .is_some_and(|row| row.dma && row.binds && !row.planner_decides)
            && entry.containment == Containment::Uncontained
            && entry.today == Today::Default
    };
    // Containable is not contained: an as-found master with a containable
    // driver is counted until a live domain holds it, which in a plan is
    // never.
    let firmware = |entry: &Entry| {
        entry.function.bus_master_as_found
            && entry.decision != Decision::NotADevice
            && entry.containment != Containment::HostMediated
    };
    let count = |test: &dyn Fn(&Entry) -> bool| entries.iter().filter(|entry| test(entry)).count();
    let isolation = Isolation {
        uncontained: count(&|entry| selected(entry) || default_boot(entry) || firmware(entry)),
        selected: count(&selected),
        default_boot: count(&default_boot),
        firmware_bus_master: count(&firmware),
    };
    let storage = |under: fn(&Entry) -> Option<Under>| {
        entries
            .iter()
            .filter(|entry| entry.row.is_some_and(|row| row.role == Role::Storage))
            .find_map(|entry| under(entry).map(|under| (entry.function.at, under)))
    };
    let serial_input = if platform.serial {
        Path::Yes
    } else {
        Path::No("no-uart")
    };
    let usb_input = usb_input(entries);
    let ps2_row = table
        .iter()
        .any(|row| row.driver == PS2_DRIVER && matches!(row.matches, Match::Platform));
    let ps2_input = match (ps2_row, platform.i8042) {
        (false, _) => Path::No("no-driver"),
        (true, Some(true)) => Path::Yes,
        (true, Some(false)) => Path::No("no-8042"),
        (true, None) => Path::No("8042-unknown"),
    };
    let console = if platform.framebuffer {
        Some("framebuffer")
    } else if platform.serial {
        Some("serial")
    } else {
        None
    };
    let input = [
        ("serial", serial_input),
        ("usb", usb_input),
        ("ps2", ps2_input),
    ]
    .iter()
    .find(|(_, path)| *path == Path::Yes)
    .map(|(name, _)| *name);
    let ram_session = match (console, input) {
        (Some(console), Some(input)) => Ok((console, input)),
        (None, _) => Err("no-console"),
        (Some(_), None) if usb_input == Path::Experimental => Err("input-experimental-only"),
        (Some(_), None) => Err("no-input"),
    };
    Summary {
        platform,
        backend,
        seen: snapshot.seen.max(snapshot.functions.len()),
        planned,
        dropped,
        duplicates,
        bridges,
        bus_master_as_found: entries.iter().filter(as_found).count(),
        bus_master_bridges: entries
            .iter()
            .filter(as_found)
            .filter(|entry| entry.decision == Decision::NotADevice)
            .count(),
        bus_master_uncontained: entries.iter().filter(as_found).count(),
        contained: 0,
        containable: entries
            .iter()
            .filter(|entry| matches!(entry.containment, Containment::Containable(_)))
            .count(),
        host_mediated: entries
            .iter()
            .filter(|entry| entry.decision == Decision::Development)
            .count(),
        isolation,
        differing: entries.iter().filter(|entry| entry.differs).count(),
        serial_input,
        usb_input,
        ps2_input,
        ram_session,
        install_candidate: storage(|entry| match entry.binding {
            Binding::Bind {
                under: Under::HostMediated,
                ..
            } => Some(Under::HostMediated),
            _ => None,
        }),
        containable_storage: storage(|entry| match entry.binding {
            Binding::Bind {
                under: under @ Under::Contained(_),
                ..
            } => Some(under),
            _ => None,
        })
        .map(|(function, _)| function),
        quiesce: None,
        selection_refused: None,
    }
}

/// The first line of every plan. A kernel without this module ignores the
/// `bind-plan` word and prints the old survey, so this line's absence is
/// how a reader tells.
pub const HEADER: &str = "ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written";
/// The line that marks a plan cut short by storage.
pub const TRUNCATED: &str = "PLAN TRUNCATED";
/// Rows the screen needs after the plan: the kernel's three closing lines,
/// the halt notice, and two rows of the console ring (the row the cursor
/// rests on and the one a newline clears ahead of it; scripts/survey-check.py
/// `visible` replays this).
pub const TRAILING_ROWS: usize = 6;
/// Width of one compact no-driver cell: `BB:DD.F VVVV:DDDD label*` and a
/// separating space.
pub const CELL: usize = 25;

struct Bdf(Function);

impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}.{:x}",
            self.0.bus, self.0.device, self.0.function
        )
    }
}

pub struct Policy(Decision);

/// The `policy=` word of a decision, as the plan prints it.
pub fn policy(decision: Decision) -> Policy {
    Policy(decision)
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Decision::Auto => f.write_str("auto"),
            Decision::ExperimentalUncontained => f.write_str("experimental-uncontained"),
            Decision::ExperimentalSelected => f.write_str("experimental-selected"),
            Decision::Development => f.write_str("dev-vm(isolation-assumed)"),
            Decision::NoDriver => f.write_str("no-driver"),
            Decision::Refused(reason) => write!(f, "refused:{}", reason.name()),
            Decision::NotADevice => f.write_str("not-a-device"),
        }
    }
}

struct Also(Option<(&'static Row, Binding)>);

impl fmt::Display for Also {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some((row, binding)) => write!(f, "{}:{}", row.driver, binding.name()),
            None => f.write_str("-"),
        }
    }
}

struct Now(Today);

impl fmt::Display for Now {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Today::Nothing => f.write_str("-"),
            Today::Default => f.write_str("default"),
            Today::Word(word) => write!(f, "word:{word}"),
            Today::ContainWord(word) => write!(f, "word:dma-contain+{word}"),
            Today::AutoContained(word) => write!(f, "word:{word}(contained)"),
            Today::DefaultContained => f.write_str("default(contained)"),
            Today::NotTheDisk => f.write_str("unbound(other-disk)"),
            Today::Refuses => f.write_str("refuses"),
        }
    }
}

struct Input(Path);

impl fmt::Display for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Path::Yes => f.write_str("yes"),
            Path::Experimental => f.write_str("experimental"),
            Path::Development => f.write_str("dev-vm"),
            Path::No(reason) => write!(f, "no({reason})"),
        }
    }
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn bus_master(entry: &Entry) -> &'static str {
    if entry.function.bus_master_as_found {
        "fw"
    } else {
        "-"
    }
}

fn dma(entry: &Entry) -> &'static str {
    match entry.row {
        Some(row) if row.dma => "y",
        Some(_) => "n",
        None => "?",
    }
}

/// The complete per-function record, one long line each, bridges included:
/// the serial-only form (the kernel prints these with the screen muted).
pub fn render_records(entries: &[Entry], out: &mut impl Write) -> fmt::Result {
    for entry in entries {
        let (msi, msix) = match entry.function.caps {
            Caps::Unread => ("?", "?"),
            Caps::Read { msi, msix, .. } => (yes(msi), yes(msix)),
        };
        writeln!(
            out,
            "RECORD PLAN {} {:04x}:{:04x} class={:06x} header={:02x} label={} drv={} prov={} tier={} evidence={} irq={} dma={} cont={} bm={} msi={} msix={} policy={} binding={} today={} differs={} identity={} also={}",
            Bdf(entry.function.at),
            entry.function.vendor,
            entry.function.device,
            entry.function.class,
            entry.function.header,
            entry.label,
            entry.driver(),
            entry.row.map_or("-", |row| row.provider.name()),
            entry.tier.map_or("-", Tier::name),
            entry.tier.map_or("-", Tier::record),
            entry.row.map_or("-", |row| row.interrupt.name()),
            dma(entry),
            entry.containment,
            bus_master(entry),
            msi,
            msix,
            Policy(entry.decision),
            entry.binding.name(),
            Now(entry.today),
            yes(entry.differs),
            if subsystem_identity(&entry.function) {
                "assumed(qemu-subsystem)"
            } else {
                "ids"
            },
            Also(entry.also),
        )?;
    }
    Ok(())
}

/// The text rows a screen offers. `None` to [`render`] means no bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Screen {
    pub columns: usize,
    pub rows: usize,
}

fn platform_lines(summary: &Summary, out: &mut impl Write) -> fmt::Result {
    let platform = &summary.platform;
    writeln!(
        out,
        "PLAN PLATFORM firmware={} hypervisor={} acpi={} cpus={}",
        match platform.firmware {
            Firmware::Efi => "efi",
            Firmware::Bios => "bios",
        },
        yes(platform.hypervisor),
        match platform.acpi {
            Acpi::Read => "read",
            Acpi::NoRsdp => "no-rsdp",
            Acpi::Refused => "refused",
        },
        Count(platform.cpus.map(usize::from)),
    )?;
    match summary.backend {
        Backend::NoTable => write!(out, "PLAN IOMMU table=none backend=n/a")?,
        Backend::Absent { table } => write!(out, "PLAN IOMMU table={table} backend=absent")?,
        Backend::Unusable { table, reason } => {
            write!(out, "PLAN IOMMU table={table} backend=unusable({reason})")?
        }
        Backend::Operable { table, name } => write!(
            out,
            "PLAN IOMMU table={table} backend={name}(table-valid,unit-untouched)"
        )?,
    }
    // Always 0: a plan has no live domain. What would be contained is on
    // each device line (`cont=would:NAME`) and on the install line.
    writeln!(out, " contained={}", summary.contained)?;
    writeln!(
        out,
        "PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet={} ioapic={}",
        if platform.acpi == Acpi::Read {
            yes(platform.hpet)
        } else {
            "?"
        },
        Count(platform.ioapics.map(usize::from)),
    )?;
    write!(
        out,
        "PLAN INPUT serial={} usb={} ps2={}",
        Input(summary.serial_input),
        Input(summary.usb_input),
        Input(summary.ps2_input),
    )?;
    writeln!(
        out,
        " 8042={}",
        match platform.i8042 {
            Some(present) => yes(present),
            None => "?",
        }
    )?;
    writeln!(
        out,
        "PLAN CONSOLE framebuffer={} serial={}",
        yes(platform.framebuffer),
        if platform.serial {
            "yes"
        } else {
            "no(no-uart)"
        },
    )
}

struct Count(Option<usize>);

impl fmt::Display for Count {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(count) => write!(f, "{count}"),
            None => f.write_str("?"),
        }
    }
}

fn summary_rows(summary: &Summary) -> usize {
    let truncated = usize::from(summary.dropped > 0);
    let anomaly =
        usize::from(summary.duplicates > 0) + usize::from(summary.selection_refused.is_some());
    let install = if summary.install_candidate.is_some() {
        2
    } else {
        1
    };
    // Bridges, firmware bus masters, policy-vs-today, isolation, RAM session.
    truncated + anomaly + 5 + install
}

fn summary_lines(summary: &Summary, out: &mut impl Write) -> fmt::Result {
    if summary.dropped > 0 {
        writeln!(
            out,
            "{TRUNCATED} functions-seen={} planned={} not-planned={}",
            summary.seen, summary.planned, summary.dropped
        )?;
    }
    if summary.duplicates > 0 {
        writeln!(
            out,
            "PLAN ANOMALY duplicate-bdf={} (first kept)",
            summary.duplicates
        )?;
    }
    writeln!(
        out,
        "PLAN BRIDGES host={} isa={} pci={} other={} (not devices; not planned)",
        summary.bridges.host, summary.bridges.isa, summary.bridges.pci, summary.bridges.other
    )?;
    if let Some(note) = summary.selection_refused {
        writeln!(
            out,
            "PLAN SELECTION REFUSED {}@{} reason={} (a boot halts)",
            note.driver,
            Bdf(note.at),
            note.why
        )?;
    }
    write!(
        out,
        "PLAN FW-BUS-MASTER as-found={} bridges={}",
        summary.bus_master_as_found, summary.bus_master_bridges
    )?;
    match summary.quiesce {
        Some(plan) => writeln!(
            out,
            " boot: stop={} unresolved={} left={}",
            plan.stop, plan.unresolved, plan.left
        )?,
        None => writeln!(out, " (boot dispositions not computed)")?,
    }
    writeln!(
        out,
        "PLAN POLICY-VS-TODAY differs={} (lines marked DIFFERS)",
        summary.differing
    )?;
    isolation_line(summary, out)?;
    match summary.ram_session {
        Ok((console, input)) => {
            writeln!(out, "PLAN RAM-SESSION yes console={console} input={input}")?
        }
        Err(reason) => writeln!(out, "PLAN RAM-SESSION no reason={reason}")?,
    }
    let authorization =
        "PLAN INSTALL still requires operator authorization of the exact target disk";
    match (summary.install_candidate, summary.containable_storage) {
        (Some((function, _)), _) => {
            writeln!(
                out,
                "PLAN INSTALL candidate storage={} profile=dev-vm isolation=assumed",
                Bdf(function)
            )?;
            writeln!(out, "{authorization}")
        }
        // Containable is not contained: no domain is live in a plan.
        (None, Some(function)) => writeln!(
            out,
            "PLAN INSTALL not-offered reason=no-live-domain containable={}",
            Bdf(function)
        ),
        (None, None) => writeln!(out, "PLAN INSTALL not-offered reason=no-contained-storage"),
    }
}

/// The system-wide isolation line. `DEGRADED` whenever any DMA-capable
/// function is outside every domain for one of the counted causes; the
/// development profile's devices are named as host-mediated, never as
/// contained; and the remaining form is explicitly not a containment claim.
fn isolation_line(summary: &Summary, out: &mut impl Write) -> fmt::Result {
    let isolation = &summary.isolation;
    if isolation.degraded() {
        writeln!(
            out,
            "PLAN ISOLATION DEGRADED uncontained-dma={} sel={} boot={} fw-bm={} host={}",
            isolation.uncontained,
            isolation.selected,
            isolation.default_boot,
            isolation.firmware_bus_master,
            summary.host_mediated,
        )
    } else if summary.host_mediated > 0 {
        writeln!(
            out,
            "PLAN ISOLATION host-assumed={} (dev-vm: an assumption, not ABSD's)",
            summary.host_mediated
        )
    } else {
        writeln!(
            out,
            "PLAN ISOLATION nothing-uncontained-found (not a containment claim)"
        )
    }
}

fn supported_lines(entry: &Entry, out: &mut impl Write) -> fmt::Result {
    writeln!(
        out,
        "PLAN {} {:04x}:{:04x} {:<5} drv={} tier={} dma={} cont={} bm={}",
        Bdf(entry.function.at),
        entry.function.vendor,
        entry.function.device,
        entry.label,
        entry.driver(),
        entry.tier.map_or("-", Tier::name),
        dma(entry),
        entry.containment,
        bus_master(entry),
    )?;
    writeln!(
        out,
        "PLAN   policy={} today={}{}",
        Policy(entry.decision),
        Now(entry.today),
        if entry.differs { " DIFFERS" } else { "" },
    )
}

fn unsupported_line(entry: &Entry, out: &mut impl Write) -> fmt::Result {
    writeln!(
        out,
        "PLAN {} {:04x}:{:04x} {:<5} drv=none bm={} policy=no-driver",
        Bdf(entry.function.at),
        entry.function.vendor,
        entry.function.device,
        entry.label,
        bus_master(entry),
    )
}

/// The plan as the screen shows it: the header, platform lines, one pair of
/// lines per supported device, the unsupported devices, then the summary
/// verdicts last so they are what a photograph of the final screen holds.
/// With a `screen`, the device section is fitted to its rows with no key
/// press: unsupported devices are first packed into cells (those firmware
/// left bus-mastering first, marked `*`), then cut with a count; supported
/// devices are cut last, with a count. The complete list is always in
/// [`render_records`].
pub fn render(
    summary: &Summary,
    entries: &[Entry],
    screen: Option<Screen>,
    out: &mut impl Write,
) -> fmt::Result {
    writeln!(out, "{HEADER}")?;
    platform_lines(summary, out)?;
    let supported = || entries.iter().filter(|entry| entry.row.is_some());
    let unsupported = |fw: bool| {
        entries.iter().filter(move |entry| {
            entry.row.is_none()
                && entry.decision != Decision::NotADevice
                && entry.function.bus_master_as_found == fw
        })
    };
    let supported_count = supported().count();
    let unsupported_count = unsupported(true).count() + unsupported(false).count();
    // Rows left for devices once everything fixed is accounted for.
    let budget = screen.map(|screen| {
        screen
            .rows
            .saturating_sub(6 + summary_rows(summary) + TRAILING_ROWS)
    });
    let fits = |rows: usize| budget.is_none_or(|budget| rows <= budget);
    if fits(2 * supported_count + unsupported_count) {
        for entry in supported() {
            supported_lines(entry, out)?;
        }
        for entry in entries
            .iter()
            .filter(|entry| entry.row.is_none() && entry.decision != Decision::NotADevice)
        {
            unsupported_line(entry, out)?;
        }
        return summary_lines(summary, out);
    }
    // Only a bounded screen can fail to fit.
    let (Some(screen), Some(budget)) = (screen, budget) else {
        return summary_lines(summary, out);
    };
    // Supported devices first; when even they do not fit, one row says so.
    let pairs = if fits(2 * supported_count + usize::from(unsupported_count > 0)) {
        supported_count
    } else {
        (budget.saturating_sub(1 + usize::from(unsupported_count > 0))) / 2
    };
    for entry in supported().take(pairs) {
        supported_lines(entry, out)?;
    }
    let mut used = 2 * pairs;
    if pairs < supported_count {
        writeln!(
            out,
            "PLAN +{} supported devices not shown (serial RECORD PLAN lines)",
            supported_count - pairs
        )?;
        used += 1;
    }
    let per_row = (screen.columns.saturating_sub(11) / CELL).max(1);
    let cell_rows = unsupported_count.div_ceil(per_row);
    let left = budget.saturating_sub(used);
    // Either every cell row fits, or one row is kept for the count.
    let shown = if cell_rows <= left {
        unsupported_count
    } else {
        left.saturating_sub(1) * per_row
    };
    for (index, entry) in unsupported(true)
        .chain(unsupported(false))
        .take(shown)
        .enumerate()
    {
        if index % per_row == 0 {
            out.write_str("PLAN NO-DRV")?;
        }
        write!(
            out,
            " {} {:04x}:{:04x} {}{}",
            Bdf(entry.function.at),
            entry.function.vendor,
            entry.function.device,
            entry.label,
            if entry.function.bus_master_as_found {
                "*"
            } else {
                ""
            },
        )?;
        if (index + 1) % per_row == 0 || index + 1 == shown {
            out.write_str("\n")?;
        }
    }
    if shown < unsupported_count {
        writeln!(
            out,
            "PLAN NO-DRV +{} not shown (serial RECORD PLAN lines; *=bm=fw)",
            unsupported_count - shown
        )?;
    }
    summary_lines(summary, out)
}

#[cfg(test)]
mod tests;
