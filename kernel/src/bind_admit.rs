//! The planner as the source of binding decisions (docs/GENERIC-X86.md,
//! "Migration"): the request words, the question the kernel's one arming
//! seam asks (`dma::admit` in src/dma.rs), and the decision about bus
//! mastering firmware left on. Pure: the kernel collects the facts
//! (src/bind.rs, the collector the read-only plan boot also prints from)
//! and acts on what these functions return.
//!
//! Owner direction 2026-12-03: an uncontained DMA device binds only by
//! "Explicit experimental boot profile, individually selected devices, no
//! automatic fallback, clearly degraded system-wide isolation claims."
//! Installed compatibility boots can supply that exact selection for a
//! trusted NIC after confirming remapper absence (docs/GENERIC-X86.md).

use crate::bind_plan::{
    self, Binding, Claimant, PciFunction, Platform, QuiescePlan, Reason, Request, Row, Selected,
    Stop, Under,
};
use crate::device_stop::{self, Failure, Sequence};
use crate::dma_contain;
use crate::pci_selection::Function;
use core::fmt::{self, Write};

/// Selections one boot line may carry.
pub const MAX_SELECTED: usize = 8;

/// Why the request words refuse the boot. Nothing is ignored: a word this
/// parser recognises by its prefix and cannot use ends the boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WordRefusal {
    /// A word that begins like the profile word and is not it.
    ProfileMalformed,
    /// A word that begins like the selection word without `=`.
    SelectionMalformed,
    Empty,
    /// No DMA driver in the table has this name.
    UnknownDriver,
    Address,
    /// The same driver and address twice.
    Duplicate,
    /// Two drivers selected for one function.
    SameFunction,
    /// The driver has a path that arms inside a domain: it binds contained
    /// or not at all, and is never offered the uncontained route.
    ContainedPath,
    /// A selection without the profile word.
    NeedsProfile,
    TooMany,
    /// A word that begins like a quiesce word and is neither.
    QuiesceMalformed,
    /// `dma-quiesce=` with a value that is not `off` or `resolved`.
    QuiesceValue,
    /// A quiesce word twice.
    QuiesceDuplicate,
    /// A request word is the first word of the line. The first word is the
    /// boot mode: the line would run as an ordinary boot, not as the mode
    /// the words were meant for.
    ModePosition,
    /// `dma-experimental` or `dev-vm` twice.
    ProfileDuplicate,
    /// A word that begins like `dev-vm` and is not it.
    DevVmMalformed,
}

impl WordRefusal {
    pub const fn word(self) -> &'static str {
        match self {
            WordRefusal::ProfileMalformed => "profile-malformed",
            WordRefusal::SelectionMalformed => "selection-malformed",
            WordRefusal::Empty => "empty",
            WordRefusal::UnknownDriver => "unknown-driver",
            WordRefusal::Address => "address",
            WordRefusal::Duplicate => "duplicate-selection",
            WordRefusal::SameFunction => "same-function",
            WordRefusal::ContainedPath => "driver-has-contained-path",
            WordRefusal::NeedsProfile => "needs-dma-experimental",
            WordRefusal::TooMany => "too-many-selections",
            WordRefusal::QuiesceMalformed => "quiesce-malformed",
            WordRefusal::QuiesceValue => "quiesce-value",
            WordRefusal::QuiesceDuplicate => "duplicate-quiesce",
            WordRefusal::ModePosition => "request-word-in-mode-position",
            WordRefusal::ProfileDuplicate => "duplicate-profile-word",
            WordRefusal::DevVmMalformed => "dev-vm-malformed",
        }
    }
}

const NO_SELECTION: Selected<'static> = Selected {
    driver: "",
    at: Function {
        bus: 0,
        device: 0,
        function: 0,
    },
};

/// The request words of one boot line, parsed.
#[derive(Clone, Copy, Debug)]
pub struct Words {
    pub experimental: bool,
    /// Unique boot-local controller, only after a complete negative IOMMU census.
    pub installed_uncontained: Option<Function>,
    /// `dev-vm`: the virtual development profile was asked for.
    pub dev_vm: bool,
    /// The line's disk, resolved once here (`disk_select`) and consumed by
    /// the plan, the explicit and automatic containment paths and the
    /// block probe.
    pub disk: crate::disk_select::Disk,
    selected: [Selected<'static>; MAX_SELECTED],
    count: usize,
    /// Whether an ordinary boot quiesces resolved firmware-left masters.
    pub quiesce: Quiesce,
}

impl Words {
    pub const NONE: Words = Words {
        experimental: false,
        installed_uncontained: None,
        dev_vm: false,
        disk: crate::disk_select::Disk::Default,
        selected: [NO_SELECTION; MAX_SELECTED],
        count: 0,
        quiesce: Quiesce::Resolved,
    };

    /// Resolve the installed disk and ordinary served network requests. Never infer a disk
    /// from enumeration order or replace an explicit selection. `link` is
    /// asked only when several ports qualify. Return the added network
    /// selection for the warning, if any.
    pub fn select_installed<L: Into<PortLink>>(
        &mut self,
        platform: Platform,
        devices: &[PciFunction],
        strict: bool,
        selected: impl Fn(&[u8]) -> bool,
        link: impl Fn(&PciFunction) -> L,
    ) -> Option<(Selected<'static>, Port)> {
        if strict
            || platform.acpi != bind_plan::Acpi::Read
            || platform.ivrs != bind_plan::Ivrs::Absent
            || platform.dmar
            || devices.iter().any(|f| f.class >> 8 == 0x0806)
        {
            return None;
        }
        // Guided storage discovers its root independently. Never turn the
        // default disk kind into a grant for an arbitrary NVMe controller.
        if selected(b"dma-contain=storage") {
            if self.experimental || self.dev_vm || self.count != 0 {
                return None;
            }
            return self.select_network(devices, selected, link);
        }
        let (class, driver, owner) = match self.disk {
            crate::disk_select::Disk::Ahci => {
                (0x010601, "ahci", crate::dma_policy::AHCI_BLOCK.owner)
            }
            crate::disk_select::Disk::Default => (0x010802, "nvme", crate::dma_policy::NVME.owner),
            _ => return None,
        };
        let mut candidates = devices.iter().filter(|f| f.class == class);
        let hba = candidates.next()?;
        if candidates.next().is_some()
            || (driver == "ahci"
                && crate::ahci_command::RST_RAID_IDS.contains(&(hba.vendor, hba.device)))
        {
            return None;
        }
        // Keep explicit DMA profiles and family overrides authoritative.
        // Snapshot this before adding any implicit disk selection.
        let plain =
            !self.experimental && !bind_plan::development_profile(&platform, &self.request());
        let at = hba.at;
        // Use the existing exact per-function grant. There is no new
        // global arm mode. A VM or operator grant can already cover it.
        if !self.request().selects(driver, at) {
            if self
                .selected()
                .iter()
                .any(|s| s.driver == driver || s.at == at)
            {
                return None;
            }
            let row = bind_plan::row_for_owner(bind_plan::TABLE, owner).unwrap();
            if !matches!(
                bind_plan::resolve_for(row, hba, &platform, &self.request(), bind_plan::TABLE),
                Some(Binding::Bind { .. })
            ) {
                if self.count == MAX_SELECTED {
                    return None;
                }
                self.experimental = true;
                self.selected[self.count] = Selected { driver, at };
                self.count += 1;
            }
        }
        self.installed_uncontained = Some(at);

        if !plain {
            return None;
        }
        self.select_network(devices, selected, link)
    }

    // Called only after establishing remapper absence. Use the same
    // per-function selection checked at quiesce, driver claim and DMA arm.
    fn select_network<L: Into<PortLink>>(
        &mut self,
        devices: &[PciFunction],
        selected: impl Fn(&[u8]) -> bool,
        link: impl Fn(&PciFunction) -> L,
    ) -> Option<(Selected<'static>, Port)> {
        if !selected(b"net")
            || !selected(b"fsd")
            || !selected(b"served")
            || bind_plan::requested_network_backend(selected) != Ok(None)
            || self.count == MAX_SELECTED
        {
            return None;
        }
        // Only a port whose driver supports direct operation is a choice.
        let disk = self.installed_uncontained;
        let direct = |f: &&PciFunction| {
            f.class == 0x020000
                && f.header & 0x7f == 0
                && Some(f.at) != disk
                && bind_plan::ethernet_backend(f).is_some()
                && bind_plan::supporting_row(bind_plan::TABLE, f).is_some_and(|row| {
                    matches!(row.bare, bind_plan::Bare::Arms) && row.contain.is_none()
                })
        };
        let (nic, port) = choose_port(devices.iter().filter(direct), |_| true, link)?;
        let grant = Selected {
            driver: bind_plan::supporting_row(bind_plan::TABLE, nic)?.driver,
            at: nic.at,
        };
        self.experimental = true;
        self.selected[self.count] = grant;
        self.count += 1;
        Some((grant, port))
    }

    pub fn selected(&self) -> &[Selected<'static>] {
        &self.selected[..self.count]
    }

    pub fn request(&self) -> Request<'_> {
        Request {
            experimental: self.experimental,
            dev_vm: self.dev_vm,
            selected: self.selected(),
            disk: self.disk,
        }
    }
}

fn same(a: Function, b: Function) -> bool {
    (a.bus, a.device, a.function) == (b.bus, b.device, b.function)
}

/// The legacy ATA word (src/block.rs), read as an option.
pub use crate::bind_plan::{ATA_LEGACY_WORD, DEV_VM_WORD};

/// Whether `word` is one of this policy's request words, or begins like
/// one. They are options: none of them is a boot mode.
pub fn request_word(word: &[u8]) -> bool {
    let quiesce = &QUIESCE_WORD.as_bytes()[..QUIESCE_WORD.len() - 1];
    let select = &bind_plan::SELECT_WORD.as_bytes()[..bind_plan::SELECT_WORD.len() - 1];
    word.starts_with(bind_plan::PROFILE_WORD.as_bytes())
        || word.starts_with(select)
        || word.starts_with(quiesce)
        || word.starts_with(ATA_LEGACY_WORD.as_bytes())
        || word.starts_with(DEV_VM_WORD.as_bytes())
}

/// The first word of a boot line is the boot mode, and options are read
/// from the second word on. A request word there would be ignored as an
/// option and would replace the mode the line was written for (`survey`,
/// `net-probe`, `ahci-census`), so the boot is refused.
pub fn mode_position(first: Option<&[u8]>) -> Result<(), WordRefusal> {
    match first {
        Some(word) if request_word(word) => Err(WordRefusal::ModePosition),
        _ => Ok(()),
    }
}

/// Reads `dma-experimental`, `dev-vm`, the quiesce word and every
/// `dma-uncontained=` word of a boot line, in any position but the first
/// ([`mode_position`]). The value is `driver@BB:DD.F`, or several
/// separated by commas, as `dma-contain=` writes them; the word may also be
/// repeated. The profile word alone is accepted and binds nothing.
pub fn parse<'a>(
    words: impl Iterator<Item = &'a [u8]>,
    table: &'static [Row],
) -> Result<Words, WordRefusal> {
    let profile = bind_plan::PROFILE_WORD.as_bytes();
    let select = bind_plan::SELECT_WORD.as_bytes();
    let stem = &select[..select.len() - 1];
    let mut found = Words::NONE;
    let mut scope = None;
    let mut seen = crate::disk_select::Seen::NONE;
    for word in words {
        if let Some(value) = word.strip_prefix(QUIESCE_WORD.as_bytes()) {
            if scope.is_some() {
                return Err(WordRefusal::QuiesceDuplicate);
            }
            scope = Some(match value {
                b"off" => Quiesce::Off,
                b"resolved" => Quiesce::Resolved,
                _ => return Err(WordRefusal::QuiesceValue),
            });
            continue;
        }
        if word.starts_with(&QUIESCE_WORD.as_bytes()[..QUIESCE_WORD.len() - 1]) {
            return Err(WordRefusal::QuiesceMalformed);
        }
        if word == profile {
            if found.experimental {
                return Err(WordRefusal::ProfileDuplicate);
            }
            found.experimental = true;
            continue;
        }
        if word.starts_with(profile) {
            return Err(WordRefusal::ProfileMalformed);
        }
        if word == DEV_VM_WORD.as_bytes() {
            if found.dev_vm {
                return Err(WordRefusal::ProfileDuplicate);
            }
            found.dev_vm = true;
            continue;
        }
        // Not consumed: the disk words are only noted (`disk_select`).
        seen.note(word);
        if word.starts_with(DEV_VM_WORD.as_bytes()) {
            return Err(WordRefusal::DevVmMalformed);
        }
        let Some(value) = word.strip_prefix(select) else {
            if word.starts_with(stem) {
                return Err(WordRefusal::SelectionMalformed);
            }
            continue;
        };
        if value.is_empty() {
            return Err(WordRefusal::Empty);
        }
        for entry in value.split(|&byte| byte == b',') {
            let at = entry
                .iter()
                .position(|&byte| byte == b'@')
                .ok_or(WordRefusal::UnknownDriver)?;
            let row = table
                .iter()
                .find(|row| row.dma && row.driver.as_bytes() == &entry[..at])
                .ok_or(WordRefusal::UnknownDriver)?;
            // A row with a contained path is never selected uncontained,
            // except one that kept its bare route (`Bare::Arms`: the NVMe
            // and, by the owner's ruling of 2026-12-04, the AHCI), which the
            // planner offers only where no backend is operable.
            if row.contain.is_some() && !matches!(row.bare, bind_plan::Bare::Arms) {
                return Err(WordRefusal::ContainedPath);
            }
            let bdf = dma_contain::address(&entry[at + 1..]).ok_or(WordRefusal::Address)?;
            let function = Function {
                bus: bdf.bus,
                device: bdf.device,
                function: bdf.function,
            };
            for earlier in found.selected() {
                if same(earlier.at, function) {
                    return Err(if earlier.driver == row.driver {
                        WordRefusal::Duplicate
                    } else {
                        WordRefusal::SameFunction
                    });
                }
            }
            if found.count == MAX_SELECTED {
                return Err(WordRefusal::TooMany);
            }
            found.selected[found.count] = Selected {
                driver: row.driver,
                at: function,
            };
            found.count += 1;
        }
    }
    if found.count > 0 && !found.experimental && !cfg!(absd_mutant_bind_selection_without_profile) {
        return Err(WordRefusal::NeedsProfile);
    }
    found.quiesce = scope.unwrap_or(Quiesce::Resolved);
    found.disk = seen.disk();
    Ok(found)
}

// ---- Firmware-left bus mastering --------------------------------------
//
// Owner ruling 2026-12-03: "Conditional, not blanket. Establish safe device
// ownership and quiescence before modifying firmware-left state."
// "Recognizing a supported device is not necessarily sufficient
// justification to alter its current state. Firmware may still own it, and
// clearing bus mastering does not establish that previously issued DMA has
// settled." "Preserve useful operation where possible, but don't advertise
// system-wide DMA isolation while unresolved devices invalidate that
// claim." A function is cleared only after its driver's own stop sequence
// (`device_stop`, named by `Row::stop`) has found firmware not owning it,
// stopped its engines and confirmed them idle; every other firmware-left
// master is unresolved, left untouched, reported, and degrades the
// isolation line.

/// `dma-quiesce=off|resolved`.
pub const QUIESCE_WORD: &str = "dma-quiesce=";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Quiesce {
    /// Nothing is stopped or cleared: the machine as firmware left it.
    Off,
    /// The default: a function whose driver has a stop sequence, and that
    /// nothing binds in this boot, is stopped, confirmed idle and cleared.
    Resolved,
}

impl Quiesce {
    pub const fn name(self) -> &'static str {
        match self {
            Quiesce::Off => "off",
            Quiesce::Resolved => "resolved",
        }
    }
}

/// Why a firmware-left master is left untouched: nobody has established
/// who owns the device or that its DMA has settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unresolved {
    /// The driver has no stop sequence the kernel can run on a device it
    /// does not bind.
    NoStopSequence,
    /// A USB host controller with no stop sequence: firmware legacy
    /// emulation may own it until an ownership handoff no code here
    /// performs. An xHCI (0C0330h) has one (`xhci::quiesce_unbound`); the
    /// older controllers do not.
    UsbHandoff,
    /// The console may scan out of this device.
    Display,
    /// No driver matches: nothing is known about who uses it.
    NoDriver,
    /// Firmware owns it: RAID mode, a BIOS-owned HBA, manageability
    /// firmware on the NIC. Nothing was written.
    FirmwareOwned(&'static str),
    /// The stop sequence did not confirm the device idle. Its engines may
    /// have been asked to stop; Bus Master Enable was not touched.
    StopFailed(&'static str),
    /// Stopped and confirmed idle, written, and Bus Master Enable still
    /// reads set.
    Stuck,
    /// The sequence ran, but its `Ok` is only a read-back of our own
    /// writes (`device_stop::Idle::StoppedUnconfirmed`): engines told to
    /// stop, Bus Master Enable left as found (review R2-S5).
    IdleUnconfirmed(Sequence),
}

impl Unresolved {
    pub const fn name(self) -> &'static str {
        match self {
            Unresolved::NoStopSequence => "no-stop-sequence",
            Unresolved::UsbHandoff => "usb-handoff-pending",
            Unresolved::Display => "display",
            Unresolved::NoDriver => "no-driver",
            Unresolved::FirmwareOwned(_) => "firmware-owned",
            Unresolved::StopFailed(_) => "stop-unconfirmed",
            Unresolved::Stuck => "stuck",
            Unresolved::IdleUnconfirmed(_) => "idle-unconfirmed",
        }
    }
}

/// Why a function that was a bus master as found is left to someone else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Left {
    /// Never touched: its bus mastering forwards for everything behind it.
    Bridge,
    /// `dma-quiesce=off`.
    Off,
    /// The planner binds a DMA driver here in this boot; the driver's probe
    /// owns the device and the bit. Checked again after the drivers
    /// ([`recheck`]).
    DriverBinds,
    /// An unmigrated driver's old rule may still start here.
    DriverMayBind,
}

impl Left {
    pub const fn name(self) -> &'static str {
        match self {
            Left::Bridge => "bridge",
            Left::Off => "quiesce-off",
            Left::DriverBinds => "driver-binds",
            Left::DriverMayBind => "driver-may-bind",
        }
    }
}

/// What the boot does about one function that was a bus master as found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Left(Left),
    Unresolved(Unresolved),
    /// Run the named stop sequence; clear only if it confirms idle.
    Stop(Sequence),
}

impl fmt::Display for Disposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Disposition::Left(left) => write!(f, "left:{}", left.name()),
            Disposition::Unresolved(why) => write!(f, "unresolved:{}", why.name()),
            Disposition::Stop(sequence) => write!(f, "stop:{}", sequence.name()),
        }
    }
}

/// The decision for one as-found master. Nothing here clears a device
/// because it was recognised: only a row whose stop sequence exists reaches
/// [`Disposition::Stop`], and the sequence itself decides whether firmware
/// still owns the device.
pub fn disposition(
    table: &'static [Row],
    facts: &Facts<'_>,
    function: &PciFunction,
    scope: Quiesce,
) -> Disposition {
    if bind_plan::bridge(function) {
        // Mutant (review R2 N-c: the hazard, not a label): a bridge is
        // stopped and cleared as an endpoint would be, cutting off
        // everything behind it.
        if cfg!(absd_mutant_bind_bridge_cleared) {
            return Disposition::Stop(Sequence::NvmeDisable);
        }
        return Disposition::Left(Left::Bridge);
    }
    if scope == Quiesce::Off {
        return Disposition::Left(Left::Off);
    }
    // A function the plan binds contained has no driver until the domain
    // exists, and the domain is entered only after this quiesce (Codex r5,
    // high 3): it is stopped like any unclaimed master, through the
    // sequence whose ownership checks refuse before a write; its driver
    // takes it over inside the domain afterwards.
    let contained = matches!(
        bind_plan::resolve(function, &facts.platform, &facts.request, table).binding,
        Binding::Bind {
            under: Under::Contained(_),
            ..
        }
    );
    // Mutant: a contain target keeps firmware's DMA running into entry.
    if contained && !cfg!(absd_mutant_bind_target_left_running) {
        return unclaimed(table, function);
    }
    match bind_plan::claimant(function, &facts.platform, &facts.request, table) {
        Claimant::Binds => Disposition::Left(Left::DriverBinds),
        Claimant::MayBind => Disposition::Left(Left::DriverMayBind),
        Claimant::Declined | Claimant::NoDriver => unclaimed(table, function),
    }
}

/// The decision for a master no driver holds: its stop sequence, or the
/// reason it stays unresolved.
fn unclaimed(table: &'static [Row], function: &PciFunction) -> Disposition {
    let stop = bind_plan::stop_sequence(function, table);
    if let Stop::Sequence(sequence) = stop {
        return Disposition::Stop(sequence);
    }
    let unresolved = |why| {
        // Mutant: a recognised device with no stop sequence is cleared.
        if cfg!(absd_mutant_bind_clear_unresolved)
            && bind_plan::supporting_row(table, function).is_some()
        {
            Disposition::Stop(Sequence::E1000RxTxOff)
        } else {
            Disposition::Unresolved(why)
        }
    };
    match stop {
        Stop::FirmwareOwned(why) => unresolved(Unresolved::FirmwareOwned(why)),
        // Mutant (review R2 N-c): the USB controller is halted and cleared
        // without the firmware ownership handoff.
        _ if function.class >> 8 == 0x0c03 && cfg!(absd_mutant_bind_usb_cleared) => {
            Disposition::Stop(Sequence::XhciHandoffHalt)
        }
        _ if function.class >> 8 == 0x0c03 => unresolved(Unresolved::UsbHandoff),
        _ if is_display(function.class) => unresolved(Unresolved::Display),
        _ if !table.iter().any(|row| bind_plan::matches(row, function)) => {
            Disposition::Unresolved(Unresolved::NoDriver)
        }
        _ => unresolved(Unresolved::NoStopSequence),
    }
}

/// The device operations the mechanism performs.
pub trait MasterControl {
    /// Everything that can refuse before the first device write (memory
    /// decoding, the BAR, the register window), with no write to the
    /// device. The announcement follows only an `Ok` (review R2 N-h).
    fn ready(&mut self, at: Function, sequence: Sequence) -> Result<(), Failure>;
    /// Runs `sequence` on a function [`MasterControl::ready`] accepted and
    /// confirms the device idle. On `Err` Bus Master Enable is not touched.
    fn stop(&mut self, at: Function, sequence: Sequence) -> Result<(), Failure>;
    /// Clears Bus Master Enable on `at` and nothing else.
    fn clear(&mut self, at: Function);
    /// Whether Bus Master Enable reads set.
    fn enabled(&mut self, at: Function) -> bool;
    /// Puts everything printed so far on every console, the screen
    /// included (a `dma-contain` boot holds the screen back until its
    /// unit is up; Codex bind-migrate r6, finding 6). Called after a stop
    /// is announced and before its first write.
    fn show(&mut self);
    /// Gives up the claim the stop took on `at` ([`hands_over`]), so the
    /// containment operator's driver can claim it; nothing is written to
    /// the device.
    fn hand_over(&mut self, at: Function);
}

/// Whether the quiesce hands `at` over to contain custody after its stop
/// (lane generic-smoke-fixes-20261204, D1). The xHCI's stop
/// (`Sequence::XhciHandoffHalt`, src/xhci.rs `quiesce_unbound`) claims the
/// controller as `xhci-unbound` for the rest of the boot: the deliberate
/// non-binding of a controller nothing will drive. Since Codex r5 high 3 an
/// explicit `dma-contain=` word is entered after this quiesce, so the
/// controller that word names (`named`) is stopped here like every other
/// contain target; it is not left unbound, and its claim passes to the
/// operator's driver, but only once the stop confirmed it idle and Bus
/// Master Enable read back clear. Every other outcome keeps the claim.
pub fn hands_over(outcome: Master, at: Function, named: Option<Function>) -> bool {
    // Mutant: the stop keeps its claim, and the operator's driver can never
    // claim the controller the word names (the defect at cb0c6e15).
    !cfg!(absd_mutant_bind_handover_kept)
        && matches!(outcome, Master::Cleared(Sequence::XhciHandoffHalt))
        && named == Some(at)
}

/// What became of one function that was a bus master as found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Master {
    /// Stopped, confirmed idle, cleared, and read back clear.
    Cleared(Sequence),
    Unresolved(Unresolved),
    Left(Left),
}

/// The count lines' numbers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Quiesced {
    pub cleared: usize,
    pub bridges: usize,
    pub off: usize,
    pub bound: usize,
    pub may_bind: usize,
    pub no_stop: usize,
    pub usb: usize,
    pub display: usize,
    pub no_driver: usize,
    pub firmware_owned: usize,
    pub stop_failed: usize,
    pub stuck: usize,
}

impl Quiesced {
    /// Firmware-left masters nobody owns and nothing quiesced.
    pub fn unresolved(&self) -> usize {
        self.no_stop
            + self.usb
            + self.display
            + self.no_driver
            + self.firmware_owned
            + self.stop_failed
            + self.stuck
    }

    /// Functions other than bridges that can still master the bus because
    /// firmware left them able to.
    pub fn masters_left(&self) -> usize {
        self.unresolved() + self.off + self.bound + self.may_bind
    }

    fn count(&mut self, outcome: Master) {
        *match outcome {
            Master::Cleared(_) => &mut self.cleared,
            Master::Left(Left::Bridge) => &mut self.bridges,
            Master::Left(Left::Off) => &mut self.off,
            Master::Left(Left::DriverBinds) => &mut self.bound,
            Master::Left(Left::DriverMayBind) => &mut self.may_bind,
            Master::Unresolved(Unresolved::NoStopSequence) => &mut self.no_stop,
            Master::Unresolved(Unresolved::UsbHandoff) => &mut self.usb,
            Master::Unresolved(Unresolved::Display) => &mut self.display,
            Master::Unresolved(Unresolved::NoDriver) => &mut self.no_driver,
            Master::Unresolved(Unresolved::FirmwareOwned(_)) => &mut self.firmware_owned,
            Master::Unresolved(Unresolved::StopFailed(_) | Unresolved::IdleUnconfirmed(_)) => {
                &mut self.stop_failed
            }
            Master::Unresolved(Unresolved::Stuck) => &mut self.stuck,
        } += 1;
    }
}

/// Acts on one disposition: the announcement before any device write, the
/// stop sequence, and the clear only after the sequence confirmed idle.
fn act(
    function: &PciFunction,
    disposition: Disposition,
    io: &mut impl MasterControl,
    announce: &mut impl FnMut(&PciFunction, Sequence),
) -> Master {
    match disposition {
        Disposition::Left(left) => Master::Left(left),
        Disposition::Unresolved(why) => Master::Unresolved(why),
        Disposition::Stop(sequence) => {
            let failed = |failure| match failure {
                Failure::FirmwareOwned(why) => Master::Unresolved(Unresolved::FirmwareOwned(why)),
                Failure::Unconfirmed(why) => Master::Unresolved(Unresolved::StopFailed(why)),
            };
            if let Err(failure) = io.ready(function.at, sequence) {
                return failed(failure);
            }
            announce(function, sequence);
            // Mutant: the announcement stays held back from the screen.
            if !cfg!(absd_mutant_bind_screen_held) {
                io.show();
            }
            // Mutant: the stop and the write are skipped and the clear
            // reported.
            if cfg!(absd_mutant_bind_bm_clear_skipped) {
                return Master::Cleared(sequence);
            }
            match io.stop(function.at, sequence) {
                Err(failure) => failed(failure),
                // Mutant: a stop that only read back its own writes clears
                // Bus Master Enable as if the device had reported idle.
                Ok(())
                    if sequence.idle() != device_stop::Idle::DeviceReported
                        && !cfg!(absd_mutant_bind_clear_assumed_idle) =>
                {
                    Master::Unresolved(Unresolved::IdleUnconfirmed(sequence))
                }
                Ok(()) => {
                    io.clear(function.at);
                    if io.enabled(function.at) {
                        Master::Unresolved(Unresolved::Stuck)
                    } else {
                        Master::Cleared(sequence)
                    }
                }
            }
        }
    }
}

/// Walks every planned function that was a bus master as found, before any
/// driver. `announce` is called before anything is written to a device, so
/// the screen names the function a stalled stop sequence was working on.
/// `contain_xhci` is the xHCI an explicit `dma-contain=` word names, whose
/// stop hands it over to contain custody ([`hands_over`]).
pub fn quiesce(
    table: &'static [Row],
    facts: &Facts<'_>,
    scope: Quiesce,
    contain_xhci: Option<Function>,
    io: &mut impl MasterControl,
    mut announce: impl FnMut(&PciFunction, Sequence),
    mut report: impl FnMut(&PciFunction, Master),
) -> Quiesced {
    let mut tally = Quiesced::default();
    for function in facts
        .functions
        .iter()
        .filter(|function| function.bus_master_as_found)
    {
        let outcome = act(
            function,
            disposition(table, facts, function, scope),
            io,
            &mut announce,
        );
        tally.count(outcome);
        report(function, outcome);
        if hands_over(outcome, function.at, contain_xhci) {
            io.hand_over(function.at);
        }
    }
    tally
}

/// After the drivers: a function left to a driver (`driver-binds`,
/// `driver-may-bind`) that no driver claimed and that still bus-masters is
/// decided again as if no driver matched it, so a probe that failed or a
/// word that was absent does not leave it a firmware master for the whole
/// boot. `claimed` is whether a driver took the function.
pub fn recheck(
    table: &'static [Row],
    facts: &Facts<'_>,
    scope: Quiesce,
    io: &mut impl MasterControl,
    claimed: impl Fn(Function) -> bool,
    mut announce: impl FnMut(&PciFunction, Sequence),
    mut report: impl FnMut(&PciFunction, Master),
) -> Quiesced {
    let mut tally = Quiesced::default();
    for function in facts
        .functions
        .iter()
        .filter(|function| function.bus_master_as_found)
    {
        let left = matches!(
            disposition(table, facts, function, scope),
            Disposition::Left(Left::DriverBinds | Left::DriverMayBind)
        );
        if !left || claimed(function.at) || !io.enabled(function.at) {
            continue;
        }
        let outcome = act(function, unclaimed(table, function), io, &mut announce);
        tally.count(outcome);
        report(function, outcome);
    }
    tally
}

/// What an ordinary boot with these facts and words would do about each
/// as-found master, without doing it: the plan boot's account (`report`
/// is called once per as-found master).
pub fn plan_quiesce(
    table: &'static [Row],
    facts: &Facts<'_>,
    scope: Quiesce,
    mut report: impl FnMut(&PciFunction, Disposition),
) -> QuiescePlan {
    let mut plan = QuiescePlan::default();
    for function in facts
        .functions
        .iter()
        .filter(|function| function.bus_master_as_found)
    {
        let disposition = disposition(table, facts, function, scope);
        *match disposition {
            Disposition::Stop(_) => &mut plan.stop,
            Disposition::Unresolved(_) => &mut plan.unresolved,
            Disposition::Left(_) => &mut plan.left,
        } += 1;
        report(function, disposition);
    }
    plan
}

/// The binding refusal behind a stop: the driver the plan refuses this
/// function to, and why (Codex bind-migrate r4, medium 6). `None` when the
/// plan refuses no driver there (a function left to a driver that did not
/// claim it), and for the xHCI an explicit `dma-contain=` word names
/// (`contain_xhci`): that word selects it for contain custody, so no
/// binding refusal stands behind its stop (D1).
pub fn stop_refusal(
    table: &'static [Row],
    facts: &Facts<'_>,
    function: &PciFunction,
    contain_xhci: Option<Function>,
) -> Option<(&'static str, Why)> {
    if contain_xhci == Some(function.at) && !cfg!(absd_mutant_bind_handover_kept) {
        return None;
    }
    match bind_plan::resolve(function, &facts.platform, &facts.request, table).binding {
        Binding::Refuse { driver, reason } => Some((driver.driver, Why::Plan(reason))),
        _ => None,
    }
}

/// The screen lines printed before a stop sequence touches a device: the
/// binding refusal that leaves it unbound, then the stop with the word
/// that leaves it alone.
pub fn quiesce_announce(
    out: &mut impl Write,
    function: &PciFunction,
    sequence: Sequence,
    refusal: Option<(&str, Why)>,
) -> fmt::Result {
    // Mutant: the stop is announced without the refusal behind it.
    if let Some((driver, why)) = refusal
        && !cfg!(absd_mutant_bind_announce_without_refusal)
    {
        writeln!(
            out,
            "{REFUSED} driver={driver} pci={} reason={}",
            Bdf(function.at),
            why.name()
        )?;
    }
    writeln!(
        out,
        "DMA QUIESCE stopping pci={} seq={}",
        Bdf(function.at),
        sequence.name()
    )
}

/// One function's serial record.
pub fn quiesce_record(
    out: &mut impl Write,
    function: &PciFunction,
    outcome: Master,
) -> fmt::Result {
    write!(
        out,
        "RECORD DMA QUIESCE pci={} class={:06x} ",
        Bdf(function.at),
        function.class
    )?;
    match outcome {
        Master::Cleared(sequence) => writeln!(
            out,
            "cleared seq={} idle={} bus_master=0 read-back",
            sequence.name(),
            sequence.idle().name()
        ),
        Master::Unresolved(why @ Unresolved::IdleUnconfirmed(sequence)) => writeln!(
            out,
            "unresolved reason={} seq={} idle={} bus_master=untouched",
            why.name(),
            sequence.name(),
            sequence.idle().name()
        ),
        Master::Unresolved(
            why @ (Unresolved::StopFailed(detail) | Unresolved::FirmwareOwned(detail)),
        ) => {
            writeln!(
                out,
                "unresolved reason={}:{detail} bus_master=untouched",
                why.name()
            )
        }
        Master::Unresolved(why) => {
            writeln!(out, "unresolved reason={} bus_master=untouched", why.name())
        }
        Master::Left(left) => writeln!(out, "left reason={}", left.name()),
    }
}

/// The line for a stopped function whose claim passed to contain custody
/// ([`hands_over`]).
pub fn handover_line(out: &mut impl Write, at: Function) -> fmt::Result {
    writeln!(
        out,
        "DMA QUIESCE HANDOVER pci={} claim=xhci-unbound to=dma-contain",
        Bdf(at)
    )
}

/// The plan boot's record of what an ordinary boot would do.
pub fn plan_record(
    out: &mut impl Write,
    function: &PciFunction,
    disposition: Disposition,
) -> fmt::Result {
    writeln!(
        out,
        "RECORD PLAN QUIESCE pci={} class={:06x} boot-would={disposition}",
        Bdf(function.at),
        function.class
    )
}

/// How isolation is described: an ordinary boot contains nothing it does
/// not hold in a live domain, and the virtual development profile's
/// isolation is an assumption about the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// No profile beyond the defaults.
    Plain,
    /// `dev-vm` with the hypervisor bit.
    DevVm,
}

/// The count lines and the isolation line: what is true of the machine as
/// this boot leaves it. `unplanned` is the functions beyond the planned
/// ones, which were not examined. No line says contained or isolated while
/// an unresolved device remains (owner: "don't advertise system-wide DMA
/// isolation while unresolved devices invalidate that claim"); none says
/// contained at all: nothing here is held in a domain. Each line fits 80
/// columns for counts below 100 per reason.
pub fn isolation_lines(
    out: &mut impl Write,
    scope: Quiesce,
    tally: &Quiesced,
    selected: usize,
    profile: Profile,
    unplanned: usize,
) -> fmt::Result {
    writeln!(
        out,
        "DMA QUIESCE {} cleared={} unresolved={} bound={} may-bind={} br={}",
        scope.name(),
        tally.cleared,
        tally.unresolved(),
        tally.bound,
        tally.may_bind,
        tally.bridges,
    )?;
    if tally.unresolved() > 0 || unplanned > 0 {
        writeln!(
            out,
            "DMA UNRESOLVED nostop={} usb={} disp={} nodrv={} fw={} fail={} stuck={} unex={}",
            tally.no_stop,
            tally.usb,
            tally.display,
            tally.no_driver,
            tally.firmware_owned,
            tally.stop_failed,
            tally.stuck,
            unplanned,
        )?;
    }
    let left = tally.masters_left();
    if left > 0 || selected > 0 || unplanned > 0 {
        writeln!(
            out,
            "DMA ISOLATION DEGRADED masters-left={left} unresolved={} selected={selected} unex={unplanned}",
            tally.unresolved(),
        )
    } else if profile == Profile::DevVm {
        writeln!(
            out,
            "DMA ISOLATION ASSUMED-HOST masters-left=0 (dev-vm; not ABSD containment)"
        )
    } else {
        writeln!(
            out,
            "DMA ISOLATION NO-FIRMWARE-MASTERS-LEFT masters-left=0 (not containment)"
        )
    }
}

/// Whether a boot runs the ordinary collection, its report lines and the
/// quiesce pass. A survey boot is read-only; a `dma-contain` boot and the
/// AMD-Vi experiment boots (`amdvi-enforce-test`, `amdvi-oracle=1`) depend
/// on the as-found state until the unit is enabled and print their own
/// account (src/main.rs says so at `dma::report_inherited`).
pub fn reports_and_quiesces(survey: bool, contain: bool, amdvi: bool) -> bool {
    !survey && !contain && (!amdvi || cfg!(absd_mutant_bind_quiesce_amdvi))
}

/// The machine facts and the request the planner decides from: what the
/// read-only plan boot prints and what the arming seam asks about.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub platform: Platform,
    pub functions: &'a [PciFunction],
    pub request: Request<'a>,
}

impl Facts<'_> {
    pub fn function(&self, at: Function) -> Option<&PciFunction> {
        self.functions.iter().find(|function| same(function.at, at))
    }
}

/// Why a selection cannot be honoured on this machine. Each refuses the
/// boot: a line that asks for a degraded machine and does not describe the
/// machine it is on is not run with part of it ignored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionRefusal {
    /// No function at that address (or beyond the planned functions).
    Absent,
    /// The function is not one the named driver binds (another class or
    /// identity, a bridge, or another driver's by table order).
    DriverMismatch,
    /// The function binds without the selection (contained, no DMA, or the
    /// development profile).
    NotNeeded,
    /// The planner refuses the function whatever is selected.
    Refused(Reason),
}

impl fmt::Display for SelectionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SelectionRefusal::Absent => f.write_str("absent"),
            SelectionRefusal::DriverMismatch => f.write_str("driver-mismatch"),
            SelectionRefusal::NotNeeded => f.write_str("binds-without-selection"),
            SelectionRefusal::Refused(reason) => write!(f, "refused:{}", reason.name()),
        }
    }
}

/// A direct console may narrow the recording profile's xHCI refusal
/// only for lack of selection. Reuse the planner's transport checks.
/// A failed ACPI parse is different from the absence of an RSDP.
pub fn direct_usb(facts: &Facts<'_>, at: Function, fenced: bool, amd_off: bool) -> bool {
    use bind_plan::{Acpi, Ivrs};
    let p = facts.platform;
    if fenced
        || p.dmar
        || p.acpi == Acpi::Refused
        || !match p.ivrs {
            Ivrs::Absent => true,
            Ivrs::Valid => p.acpi == Acpi::Read && amd_off,
            Ivrs::Invalid => false,
        }
        || facts
            .request
            .selected
            .iter()
            .any(|s| s.driver == "xhci" && s.at != at)
    {
        return false;
    }
    matches!(
        consult(
            bind_plan::TABLE,
            Some(facts),
            crate::dma_policy::XHCI.owner,
            at,
            false
        ),
        Gate::Refuse(Why::Plan(Reason::NotSelected)) | Gate::Arm(Under::ExperimentalSelected)
    )
}

/// Without an independent scanout identity or passthrough mapping, a
/// firmware display master may still be reading the console image.
pub fn scanout_master(facts: &Facts<'_>) -> Option<Function> {
    facts
        .functions
        .iter()
        .find(|f| facts.platform.framebuffer && f.bus_master_as_found && is_display(f.class))
        .map(|f| f.at)
}

/// Checks every selection against the machine: each must be exactly what
/// makes its device bind.
pub fn check_selections(
    facts: &Facts<'_>,
    table: &'static [Row],
) -> Result<(), (Selected<'static>, SelectionRefusal)> {
    // Mutant: no selection is checked against the machine.
    if cfg!(absd_mutant_bind_selection_unchecked) {
        return Ok(());
    }
    for selected in facts.request.selected {
        // The parser only stores table names.
        let Some(row) = table.iter().find(|row| row.driver == selected.driver) else {
            continue;
        };
        let chosen = Selected {
            driver: row.driver,
            at: selected.at,
        };
        let refuse = |why| Err((chosen, why));
        let Some(function) = facts.function(selected.at) else {
            return refuse(SelectionRefusal::Absent);
        };
        match bind_plan::resolve_for(row, function, &facts.platform, &facts.request, table) {
            Some(Binding::Bind {
                under: Under::ExperimentalSelected,
                ..
            }) => {}
            Some(Binding::Bind { .. }) => return refuse(SelectionRefusal::NotNeeded),
            Some(Binding::Refuse { reason, .. }) => {
                return refuse(SelectionRefusal::Refused(reason));
            }
            Some(Binding::Leave(_)) | None => return refuse(SelectionRefusal::DriverMismatch),
        }
    }
    Ok(())
}

/// Why the seam refuses an arm the planner governs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Why {
    ConsoleClosed,
    /// The planner's own refusal for this function.
    Plan(Reason),
    /// The facts were not collected yet (or never, in this boot).
    NotCollected,
    /// The function is not among the planned functions.
    FunctionNotPlanned,
    /// The planner gives this function to another driver, or to none.
    NotThisDriver,
    /// The planner binds under containment and no domain is live for the
    /// function: never armed bare instead.
    DomainNotLive,
    /// A `dma-contain` boot: the driver is not the one the containment
    /// operator holds a target for, so it is not started at all.
    NotContainTarget,
}

impl Why {
    pub const fn name(self) -> &'static str {
        match self {
            Why::Plan(reason) => reason.name(),
            Why::ConsoleClosed => "console-arm-closed",
            Why::NotCollected => "plan-not-ready",
            Why::FunctionNotPlanned => "function-not-planned",
            Why::NotThisDriver => "not-this-driver",
            Why::DomainNotLive => "contained-path-not-live",
            Why::NotContainTarget => "not-a-contain-target",
        }
    }
}

/// The seam's answer for one arm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    /// The driver's row is not migrated (or no row holds the declaration):
    /// the planner is not asked and the earlier rule decides alone.
    Today,
    /// The planner binds this driver to this function, under this.
    Arm(Under),
    Refuse(Why),
}

/// What the planner says about `owner` (a `dma_policy::Declaration::owner`)
/// arming the function at `at`. `live_domain` is whether the seam holds a
/// live ABSD domain for that function and owner now.
pub fn consult(
    table: &'static [Row],
    facts: Option<&Facts<'_>>,
    owner: &str,
    at: Function,
    live_domain: bool,
) -> Gate {
    let Some(row) = bind_plan::row_for_owner(table, owner) else {
        return Gate::Today;
    };
    if !row.planner_decides {
        return Gate::Today;
    }
    let Some(facts) = facts else {
        // Mutant: before collection the earlier rule decides (fail open).
        if cfg!(absd_mutant_bind_facts_absent_arms) {
            return Gate::Today;
        }
        return Gate::Refuse(Why::NotCollected);
    };
    let Some(function) = facts.function(at) else {
        return Gate::Refuse(Why::FunctionNotPlanned);
    };
    match bind_plan::resolve_for(row, function, &facts.platform, &facts.request, table) {
        None | Some(Binding::Leave(_)) => Gate::Refuse(Why::NotThisDriver),
        Some(Binding::Refuse { reason, .. }) => {
            if cfg!(absd_mutant_bind_arm_despite_refuse) {
                Gate::Arm(Under::ExperimentalSelected)
            } else {
                Gate::Refuse(Why::Plan(reason))
            }
        }
        // A DMA arm is never a no-DMA binding; and a contained binding arms
        // only inside its live domain. No fallback to a bare arm.
        Some(Binding::Bind {
            under: Under::NoDma,
            ..
        }) => Gate::Refuse(Why::NotThisDriver),
        Some(Binding::Bind {
            under: Under::Contained(_),
            ..
        // Mutant (revision 3): a contained binding arms without its live
        // domain.
        }) if !live_domain
            && !cfg!(absd_mutant_bind_fallback_uncontained)
            && !cfg!(absd_mutant_bind_contained_without_domain) =>
        {
            Gate::Refuse(Why::DomainNotLive)
        }
        Some(Binding::Bind { under, .. }) => Gate::Arm(under),
    }
}

/// The function a diagnostic or no-DMA row (`i219-init`) runs on, by the
/// row's name: the first function the planner binds it to, whatever the
/// form of the binding. `refused` is called for each matching function it
/// does not bind.
pub fn choose_row(
    table: &'static [Row],
    facts: Option<&Facts<'_>>,
    driver: &str,
    mut refused: impl FnMut(Function, Why),
) -> Choice {
    let Some(row) = table.iter().find(|row| row.driver == driver) else {
        return Choice::Today;
    };
    if !row.planner_decides {
        return Choice::Today;
    }
    let Some(facts) = facts else {
        return Choice::Refused;
    };
    let mut any = false;
    for function in facts.functions {
        let binding = bind_plan::resolve_for(row, function, &facts.platform, &facts.request, table)
            .or_else(|| bind_plan::resolve_no_dma(row, function, &facts.platform, &facts.request));
        match binding {
            None | Some(Binding::Leave(_)) => {}
            Some(Binding::Bind { .. }) => return Choice::Bind(function.at),
            Some(Binding::Refuse { reason, .. }) => {
                any = true;
                refused(function.at, Why::Plan(reason));
            }
        }
    }
    if any { Choice::Refused } else { Choice::Absent }
}

/// The function a contained binding is for, in the `dma-contain=` word's
/// form.
fn bdf(at: Function) -> dma_contain::Bdf {
    dma_contain::Bdf {
        bus: at.bus,
        device: at.device,
        function: at.function,
    }
}

/// The driver a contained binding is for, if the operator has a target
/// slot for it.
fn contain_driver(row: &Row) -> Option<ContainDriver> {
    match row.contain {
        Some("ahci") => Some(ContainDriver::Ahci),
        Some("rtl8125") => Some(ContainDriver::Rtl8125),
        Some("nvme") => Some(ContainDriver::Nvme),
        Some("hda") => Some(ContainDriver::Hda),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContainDriver {
    Ahci,
    Rtl8125,
    Nvme,
    Hda,
}

/// Automatic contained binding (owner 2026-12-03: "replace them with
/// useful automatic contained bindings"): the functions an ordinary boot
/// hands the containment operator. Each is a function the planner binds
/// `Under::Contained` (its row has a contained path, the backend is
/// operable and the operator's read-only checks passed:
/// `bind_plan::ContainCheck`), one per driver. A driver with more than
/// one such function gets none (review R3-S2): nothing before the probe
/// says which controller holds the selected disk or which port is the
/// operator's network, so the boot names the candidates
/// ([`contain_candidates`]) instead of guessing. Empty when nothing can be
/// contained; then the boot is ordinary.
pub fn contain_targets(table: &'static [Row], facts: &Facts<'_>) -> dma_contain::Word {
    let mut word = dma_contain::Word::NONE;
    let mut ambiguous = [false; 4];
    for function in facts.functions {
        let resolved = bind_plan::resolve(function, &facts.platform, &facts.request, table);
        let Binding::Bind {
            driver,
            under: bind_plan::Under::Contained(_),
        } = resolved.binding
        else {
            continue;
        };
        let (slot, twice) = match contain_driver(driver) {
            Some(ContainDriver::Ahci) => (&mut word.ahci, &mut ambiguous[0]),
            Some(ContainDriver::Rtl8125) => (&mut word.rtl8125, &mut ambiguous[1]),
            Some(ContainDriver::Nvme) => (&mut word.nvme, &mut ambiguous[2]),
            Some(ContainDriver::Hda) => (&mut word.hda, &mut ambiguous[3]),
            None => continue,
        };
        if slot.is_none() {
            *slot = Some(bdf(function.at));
        } else {
            *twice = true;
        }
    }
    // Mutant: the first candidate in enumeration order is taken anyway.
    if !cfg!(absd_mutant_bind_ambiguous_first) {
        if ambiguous[0] {
            word.ahci = None;
        }
        if ambiguous[1] {
            word.rtl8125 = None;
        }
        if ambiguous[2] {
            word.nvme = None;
        }
        if ambiguous[3] {
            word.hda = None;
        }
    }
    word
}

/// Only a validated root without a remapper description establishes
/// absence. Never fall back after a failed entry or unreadable table.
pub fn direct_storage(platform: Platform, strict: bool) -> bool {
    !strict
        && platform.acpi == bind_plan::Acpi::Read
        && platform.ivrs == bind_plan::Ivrs::Absent
        && !platform.dmar
}

pub fn storage_endpoint(f: &PciFunction, driver: &str) -> bool {
    matches!((driver, f.class), ("ahci", 0x010601) | ("nvme", 0x010802))
        && f.header & 0x7f == 0
        && f.vendor != 0xffff
        && !crate::ahci_command::RST_RAID_IDS.contains(&(f.vendor, f.device))
        && bind_plan::supporting_row(bind_plan::TABLE, f).is_some_and(|r| r.driver == driver)
}

/// A boot-local request, never a grant. AMD-Vi prechecks each candidate.
/// VT-d expands storage requests and checks the complete DMAR plan at
/// entry. Both paths recheck live scope and ownership at take and submission.
pub fn storage_targets(
    facts: &Facts<'_>,
    installed: bool,
    vtd: bool,
    strict: bool,
    sata: &mut [dma_contain::Bdf],
    flash: &mut [dma_contain::Bdf],
) -> (dma_contain::Named, usize, usize) {
    storage_targets_with_hint(facts, installed, vtd, strict, sata, flash, None)
}

/// An installation can remember where to look first. Never grant access
/// on that basis. The function may have moved, disappeared or been reused.
/// Iterate the full census, including refused and excess controllers.
pub fn storage_order(
    functions: &[PciFunction],
    hint: Option<Function>,
) -> impl Iterator<Item = &PciFunction> {
    let preferred = move |f: &&PciFunction| hint.is_some_and(|at| same(f.at, at));
    functions
        .iter()
        .filter(preferred)
        .chain(functions.iter().filter(move |f| !preferred(f)))
}

pub fn storage_targets_with_hint(
    facts: &Facts<'_>,
    installed: bool,
    vtd: bool,
    strict: bool,
    sata: &mut [dma_contain::Bdf],
    flash: &mut [dma_contain::Bdf],
    hint: Option<Function>,
) -> (dma_contain::Named, usize, usize) {
    let mut named = dma_contain::Named {
        word: dma_contain::Word::NONE,
        intel_eth: None,
    };
    let direct = !vtd && direct_storage(facts.platform, strict);
    let candidates = |driver: &str, out: &mut [dma_contain::Bdf]| {
        let priority = hint.filter(|_| installed && matches!(driver, "ahci" | "nvme"));
        if !vtd && !direct {
            return ordered_candidates(bind_plan::TABLE, facts, driver, out, priority);
        }
        let mut count = 0;
        for f in storage_order(facts.functions, priority) {
            let eligible = (!direct || storage_endpoint(f, driver))
                && bind_plan::supporting_row(bind_plan::TABLE, f)
                    .is_some_and(|r| r.driver == driver)
                && !crate::ahci_command::RST_RAID_IDS.contains(&(f.vendor, f.device))
                && (driver != "i219" && driver != "rtl8125" || f.class == 0x020000);
            if eligible {
                if let Some(slot) = out.get_mut(count) {
                    *slot = bdf(f.at);
                }
                count += 1;
            }
        }
        count
    };
    let count = candidates("ahci", sata);
    if count > 0 && !sata.is_empty() {
        named.word.ahci = Some(sata[0]);
    }
    let nvm = candidates("nvme", flash);
    if nvm > 0 && !flash.is_empty() {
        named.word.nvme = Some(flash[0]);
    }
    let mut at = [dma_contain::Bdf::default()];
    if installed && !direct && !named.is_census() {
        let rtl = candidates("rtl8125", &mut at);
        let realtek = (rtl == 1).then_some(at[0]);
        let intel = if vtd { candidates("i219", &mut at) } else { 0 };
        if rtl + intel == 1 {
            named.word.rtl8125 = realtek;
            named.intel_eth = (intel == 1).then_some(at[0]);
        }
    }
    (named, count, nvm)
}

/// The network port an installed boot uses, and what it was chosen from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Port {
    pub at: Function,
    /// Place among the eligible ports in PCI address order, from 1.
    pub number: usize,
    pub of: usize,
    /// Link was seen when the choice was made. False is not "no cable":
    /// the port may not have been readable, and a sole port is not read.
    pub link: bool,
}

/// Boot observation only. An address match grants no device authority.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PortLink {
    Down,
    Up,
    Preferred,
}

impl From<bool> for PortLink {
    fn from(up: bool) -> Self {
        if up { Self::Up } else { Self::Down }
    }
}

/// A unique linked preference wins. Missing, down or ambiguous preferences
/// retain the ordinary link-first, PCI-order fallback.
fn choose_port<'a, L: Into<PortLink>>(
    ports: impl Iterator<Item = &'a PciFunction> + Clone,
    ready: impl Fn(&PciFunction) -> bool,
    link: impl Fn(&PciFunction) -> L,
) -> Option<(&'a PciFunction, Port)> {
    let key = |f: &PciFunction| (f.at.bus, f.at.device, f.at.function);
    let of = ports.clone().count();
    let mut fallback: Option<&PciFunction> = None;
    let mut linked: Option<&PciFunction> = None;
    let mut preferred = None;
    let mut ambiguous = false;
    for f in ports.clone() {
        if !ready(f) {
            continue;
        }
        if fallback.is_none_or(|best| key(f) < key(best)) {
            fallback = Some(f);
        }
        if of > 1 {
            let signal = link(f).into();
            if signal == PortLink::Preferred {
                ambiguous |= preferred.replace(f).is_some();
            }
            if signal != PortLink::Down && linked.is_none_or(|best| key(f) < key(best)) {
                linked = Some(f);
            }
        }
    }
    let f = preferred.filter(|_| !ambiguous).or(linked).or(fallback)?;
    let port = Port {
        at: f.at,
        number: 1 + ports.filter(|other| key(other) < key(f)).count(),
        of,
        link: linked.is_some(),
    };
    Some((f, port))
}

/// A port [`storage_targets`] may name: contained by the planner on AMD-Vi,
/// or of a family the VT-d backend takes.
pub fn storage_port_candidate(facts: &Facts<'_>, vtd: bool, f: &PciFunction) -> bool {
    use crate::nic_link::Backend;
    f.class == 0x020000
        && match bind_plan::ethernet_backend(f) {
            Some(Backend::Rtl8125) if !vtd => matches!(
                bind_plan::resolve(f, &facts.platform, &facts.request, bind_plan::TABLE).binding,
                Binding::Bind {
                    under: Under::Contained(_),
                    ..
                }
            ),
            Some(Backend::Rtl8125 | Backend::I219) => vtd,
            _ => false,
        }
}

/// Choose one of several eligible ports for an installed contained boot and
/// name it in `named`; every other port stays unnamed, so it gets no domain.
/// Asked after the firmware quiesce. `ready` is false for a port that still
/// masters the bus or that the backend would refuse: naming one could cost
/// the boot its storage. A sole port was already named by
/// [`storage_targets`], and only [`release_running_port`] asks about it.
pub fn storage_port<L: Into<PortLink>>(
    facts: &Facts<'_>,
    vtd: bool,
    strict: bool,
    named: &mut dma_contain::Named,
    ready: impl Fn(&PciFunction) -> bool,
    link: impl Fn(&PciFunction) -> L,
) -> Option<Port> {
    if named.is_census()
        || named.word.rtl8125.is_some()
        || named.intel_eth.is_some()
        || (!vtd && direct_storage(facts.platform, strict))
    {
        return None;
    }
    let ports = facts
        .functions
        .iter()
        .filter(|f| storage_port_candidate(facts, vtd, f));
    let (f, port) = choose_port(ports, ready, link)?;
    let at = Some(bdf(f.at));
    match bind_plan::ethernet_backend(f)? {
        crate::nic_link::Backend::I219 => named.intel_eth = at,
        _ => named.word.rtl8125 = at,
    }
    Some(port)
}

/// Take back the name of a network port that still masters the bus after the
/// quiesce. It gets no domain and the unit blocks it like any unrelated
/// master. A disk or USB target that still runs keeps its name, and so
/// still refuses the entry.
pub fn release_running_port(
    named: &mut dma_contain::Named,
    running: impl Fn(Function) -> bool,
) -> bool {
    let mut released = false;
    for port in [&mut named.word.rtl8125, &mut named.intel_eth] {
        released |= port
            .take_if(|at| {
                running(Function {
                    bus: at.bus,
                    device: at.device,
                    function: at.function,
                })
            })
            .is_some();
    }
    released
}

/// Whether `named` names this function, under any driver.
pub fn names_target(named: &dma_contain::Named, at: Function) -> bool {
    named.targets().any(|(_, target)| target == bdf(at))
}

/// Tell the user that firmware left `running` network ports active. `used`
/// says whether another port was chosen.
pub fn running_port_notice(out: &mut impl Write, running: usize, used: bool) -> fmt::Result {
    match (running, used) {
        (0, _) => Ok(()),
        (_, true) => out.write_str(
            "The firmware left another network port running. ABSD will not use that port.\n",
        ),
        (_, false) => out.write_str(
            "The firmware left the network running, so ABSD starts without it. \
             Your disk is not affected. To use the network, turn off network boot \
             (PXE) in the firmware settings and restart.\n",
        ),
    }
}

/// Tell the user which port is in use, when there was a choice.
pub fn port_notice(out: &mut impl Write, port: &Port, mac: [u8; 6]) -> fmt::Result {
    if port.of < 2 {
        return Ok(());
    }
    write!(
        out,
        "ABSD can use {} network ports on this computer, one at a time. It is using ",
        port.of
    )?;
    match port.number {
        1 => out.write_str("the first")?,
        2 => out.write_str("the second")?,
        n => write!(out, "number {n}")?,
    }
    let [a, b, c, d, e, f] = mac;
    write!(
        out,
        " (MAC {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x})"
    )?;
    out.write_str(if port.link {
        ", which has a cable connected.\n"
    } else {
        ". If your network cable is in another port, move it to this one.\n"
    })
}

/// Resolve only a held, family-matched NIC. The legacy 82540 has no
/// protected DMA path. Never fall through to its ordinary first-match probe.
pub fn storage_nic(
    f: &PciFunction,
    named: &dma_contain::Named,
) -> Option<crate::nic_link::Backend> {
    use crate::nic_link::Backend;
    if f.class != 0x020000 {
        return None;
    }
    let at = Some(bdf(f.at));
    match bind_plan::supporting_row(bind_plan::TABLE, f)?.driver {
        "rtl8125" if named.word.rtl8125 == at => Some(Backend::Rtl8125),
        "i219" if named.intel_eth == at => Some(Backend::I219),
        _ => None,
    }
}

pub fn contain_candidate(
    table: &'static [Row],
    facts: &Facts<'_>,
    driver: &str,
    function: &PciFunction,
) -> bool {
    matches!(
        bind_plan::resolve(function, &facts.platform, &facts.request, table).binding,
        Binding::Bind {
            driver: row,
            under: bind_plan::Under::Contained(_),
        } if row.contain == Some(driver)
    )
}

/// The functions the planner would contain for `driver` (`ahci`,
/// `rtl8125`, `nvme`), in enumeration order: the first `out.len()` are written,
/// the count of all is returned.
pub fn contain_candidates(
    table: &'static [Row],
    facts: &Facts<'_>,
    driver: &str,
    out: &mut [dma_contain::Bdf],
) -> usize {
    ordered_candidates(table, facts, driver, out, None)
}

fn ordered_candidates(
    table: &'static [Row],
    facts: &Facts<'_>,
    driver: &str,
    out: &mut [dma_contain::Bdf],
    hint: Option<Function>,
) -> usize {
    let mut count = 0;
    for function in storage_order(facts.functions, hint) {
        if contain_candidate(table, facts, driver, function) {
            if let Some(slot) = out.get_mut(count) {
                *slot = bdf(function.at);
            }
            count += 1;
        }
    }
    count
}

/// Keep only the targets whose driver the boot line starts: AHCI with a
/// disk selection, the RTL8125 with `net-rtl8125` and `net`/`net-probe`,
/// the NVMe whenever no other device is the disk (lane
/// nvme-contain-20261203: `block::probe` reads it then, as 8cac565c read
/// the first NVMe on such a line). The operator is never asked for a
/// function no driver will use.
pub fn started_targets(
    word: dma_contain::Word,
    disk: crate::disk_select::Disk,
    selected: impl Fn(&[u8]) -> bool,
) -> dma_contain::Word {
    let [(_, ahci), (_, net), (_, nvme), (_, hda)] = started_drivers(disk, selected);
    dma_contain::Word {
        // Mutant: a target is kept whatever the line starts.
        ahci: word
            .ahci
            .filter(|_| ahci || cfg!(absd_mutant_bind_auto_unstarted)),
        rtl8125: word.rtl8125.filter(|_| net),
        xhci: None,
        // Mutant: the NVMe is kept beside another disk.
        nvme: word
            .nvme
            .filter(|_| nvme || cfg!(absd_mutant_bind_nvme_auto_unstarted)),
        hda: word.hda.filter(|_| hda),
    }
}

/// The contained drivers and whether the boot line starts each.
pub fn started_drivers(
    disk: crate::disk_select::Disk,
    selected: impl Fn(&[u8]) -> bool,
) -> [(&'static str, bool); 4] {
    let ahci_disk = crate::disk_select::ahci_identity(&selected);
    let net = selected(b"net-rtl8125") && (selected(b"net") || selected(b"net-probe"));
    // The NVMe is the disk unless another device is named as one: the
    // line's one resolved selection.
    let nvme = disk.nvme();
    [
        ("ahci", ahci_disk),
        ("rtl8125", net),
        ("nvme", nvme),
        ("hda", selected(b"hda-enable")),
    ]
}

/// What an ordinary boot with no `dma-contain=` word does about
/// containment (src/main.rs, `automatic_contain`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Automatic {
    /// Enter the operator with these targets.
    Contain(dma_contain::Word),
    /// Nothing to contain: no target, or none the line starts.
    Nothing,
    /// Not entered, and why: the reason and the word on the line that
    /// caused it (review R3-S3: the policy is the owner's; the line names
    /// the word).
    Skipped {
        reason: &'static str,
        word: Option<&'static [u8]>,
    },
}

/// The automatic decision, from the plan and the boot line (`has`: the word
/// is present; `selected`: the word selects something, as
/// `dma_contain::check_options` reads them).
pub fn automatic(
    table: &'static [Row],
    facts: &Facts<'_>,
    has: impl Fn(&[u8]) -> bool,
    selected: impl Fn(&[u8]) -> bool + Copy,
) -> Automatic {
    // Owner ruling 2026-12-04 (P1), mixed profiles: the experimental
    // profile and its selections no longer turn automatic containment off
    // for the boot. A selection makes only its own function an exception
    // ([`exceptions`]); a function the backend can contain stays contained
    // whatever the selection says (`bind_plan::decide` gives it `Auto`), so
    // the word below never holds an exception. Mutant: the old whole-boot
    // skip.
    if cfg!(absd_mutant_bind_profile_skips_automatic)
        && (facts.request.experimental || !facts.request.selected.is_empty())
    {
        return Automatic::Skipped {
            reason: "experimental-profile",
            word: Some(b"dma-experimental"),
        };
    }
    // Both the USB preview and the post-quiesce plan must include the
    // discovered backend. Do not synthesize any explicit DMA permission.
    let rtl = bind_plan::network_backend(facts.functions, selected)
        == Ok(crate::nic_link::Backend::Rtl8125);
    let selected = |name: &[u8]| {
        if name == b"net-rtl8125" {
            rtl
        } else {
            selected(name)
        }
    };
    let word = started_targets(contain_targets(table, facts), facts.request.disk, selected);
    if word.is_census() {
        return Automatic::Nothing;
    }
    match dma_contain::check_options(&word, &has, selected, facts.request.disk) {
        Ok(()) => Automatic::Contain(word),
        Err(refusal) => Automatic::Skipped {
            reason: refusal.word(),
            word: dma_contain::conflicting_word(&has),
        },
    }
}

/// Owner ruling 2026-12-04 (P1): "Explicitly selected experimental devices
/// may run alongside automatically contained devices. System-wide isolation
/// is reported DEGRADED, naming the exceptions." The exceptions are the
/// selections the planner binds uncontained (`ExperimentalSelected`): the
/// exact function, its driver's row, the profile word. A selection of a
/// function the backend contains is not one (it stays contained).
pub fn exceptions<'a>(
    table: &'static [Row],
    facts: &'a Facts<'a>,
) -> impl Iterator<Item = Selected<'a>> + 'a {
    facts
        .request
        .selected
        .iter()
        .copied()
        .filter(move |selected| {
            let Some(row) = table.iter().find(|row| row.driver == selected.driver) else {
                return false;
            };
            facts.function(selected.at).is_some_and(|function| {
                matches!(
                    bind_plan::resolve_for(row, function, &facts.platform, &facts.request, table),
                    Some(Binding::Bind {
                        under: Under::ExperimentalSelected,
                        ..
                    })
                )
            })
        })
}

/// The line naming every exception, after the isolation line. `blocked`:
/// a contain boot, where the operator has no pass-through mapping and the
/// unit blocks every function it was not given, so the exceptions are
/// named but do not run.
pub fn exception_line<'a>(
    out: &mut impl Write,
    exceptions: impl Iterator<Item = Selected<'a>>,
    blocked: bool,
) -> fmt::Result {
    let mut any = false;
    for selected in exceptions {
        if !any {
            out.write_str("DMA ISOLATION DEGRADED exceptions:")?;
            any = true;
        }
        write!(
            out,
            " {}@{:02x}:{:02x}.{:x}",
            selected.driver, selected.at.bus, selected.at.device, selected.at.function
        )?;
    }
    if any {
        out.write_str(if blocked {
            " state=blocked reason=no-pass-through-mapping\n"
        } else {
            " state=uncontained selected=yes\n"
        })?;
    }
    Ok(())
}

/// What keeps a contain boot, automatic or explicit, from entering the
/// operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocker<'a> {
    /// A firmware-left master still mastering after the quiesce.
    Master(&'a PciFunction),
    /// The machine has more functions than the facts hold: a master
    /// beyond them could not be judged (Codex r5, high 3).
    Incomplete { seen: usize },
}

/// Whether the operator may be entered, judged after the conditional
/// quiesce (Codex bind-migrate r4 high 3, r5 high 3). Refused while any
/// as-found master other than a bridge or the display still has Bus
/// Master Enable: the unit's deny-by-default would cut its DMA off with
/// neither its ownership nor its idle established (a USB controller whose
/// stop is not built, a stop firmware refused, a stop that could not be
/// confirmed). Targets are not exempt: the quiesce stops them through the
/// same sequences as any other master, whose ownership checks (BOHC.BOS,
/// pending commands, out-of-band mode) refuse before any write, and a
/// refused target blocks entry. Refused too when the facts could not hold
/// every function (`seen` beyond them). The display is the operator's
/// accepted exception (its census quirk).
pub fn entry_blocker<'a>(
    facts: &Facts<'a>,
    seen: usize,
    verified_unit: Option<Function>,
    still_master: impl Fn(Function) -> bool,
) -> Option<Blocker<'a>> {
    // Mutant: the operator is entered over a running firmware master.
    if cfg!(absd_mutant_bind_auto_over_live_master) {
        return None;
    }
    // Mutant: a function beyond the facts is taken as no master.
    if seen > facts.functions.len() && !cfg!(absd_mutant_bind_entry_facts_partial) {
        return Some(Blocker::Incomplete { seen });
    }
    entry_masters(facts, verified_unit, still_master)
        .next()
        .map(Blocker::Master)
}

/// Live endpoint vetoes, in enumeration order. The AMD-Vi control function
/// is identified by the caller's IVRS and PCI cross-check, never by class
/// alone. Read live BME even if firmware had left it clear at the snapshot.
pub fn entry_masters<'a>(
    facts: &Facts<'a>,
    verified_unit: Option<Function>,
    still_master: impl Fn(Function) -> bool,
) -> impl Iterator<Item = &'a PciFunction> {
    facts.functions.iter().filter(move |function| {
        (function.bus_master_as_found || !cfg!(absd_mutant_bind_entry_as_found_only))
            && vetoes_entry(
                function.class,
                still_master(function.at),
                verified_unit == Some(function.at),
            )
    })
}

/// A display function (base class 03h) from its 24-bit class code: the one
/// classification both backends use for a firmware-left display master.
/// The bind quiesce leaves it unresolved (`Unresolved::Display`), it never
/// vetoes an AMD-Vi entry, and on either backend the unit blocks its DMA
/// with no grant (`display=blocked`; `vtd::select::inherited`).
pub fn is_display(class: u32) -> bool {
    class >> 16 == 0x03
}

/// The unit's last check before IommuEn on an automatic entry (Codex
/// bind-migrate r3 #2): a function from the inherited snapshot vetoes the
/// enable only if it is mastering now. The snapshot accumulates (the
/// kernel-entry list included), so a master the bind quiesce has since
/// stopped and cleared is in it too and must not veto. Bridges, displays
/// and the unit itself never veto. `class` is the 24-bit class code.
/// Mutant: the snapshot alone vetoes, as at bc7d8129, refusing every
/// automatic entry over a quiesced firmware master.
pub fn vetoes_entry(class: u32, live_master: bool, verified_unit: bool) -> bool {
    let base = class >> 16;
    (live_master || cfg!(absd_mutant_bind_veto_as_snapshot))
        && base != 0x06
        && !is_display(class)
        && !(verified_unit && class == 0x080600)
}

/// The final automatic entry gate reads the current configuration of every
/// inherited master. Only the exact IVHD function can get the exception, and
/// its identity must still match at this gate.
pub fn inherited_entry_veto(
    unit: &crate::ivrs::Unit,
    at: Function,
    read: impl Fn(Function, u8) -> u32,
) -> bool {
    let class = read(at, 0x08) >> 8;
    let live_master = read(at, 0x04) & (1 << 2) != 0;
    let verified_unit = at == unit.pci_function() && unit.verified_pci_function(read) == Some(at);
    vetoes_entry(class, live_master, verified_unit)
}

/// Whether a driver may start at all in a `dma-contain` boot (Codex
/// bind-migrate r4, blocking 1). The planner's facts are not collected in
/// such a boot and every arm is refused without a live domain, but a
/// refused arm comes after the claim and the driver's first writes; so
/// the driver is asked before it claims. A DMA driver starts only where
/// its row has a contained path and the operator holds a target for that
/// driver (`target`); no-DMA rows keep their own rules; an owner the table
/// does not know is refused.
pub fn contain_boot_admits(
    table: &'static [Row],
    owner: &str,
    target: impl Fn(&'static str) -> bool,
) -> bool {
    // Mutant: every driver starts as in an ordinary boot.
    if cfg!(absd_mutant_bind_contain_boot_unasked) {
        return true;
    }
    match bind_plan::row_for_owner(table, owner) {
        Some(row) if !row.dma => true,
        // Composition: the xHCI and I219 have a contained path through the
        // word's extended names (P3), not a planner row of their own.
        Some(row) => row
            .contain
            .or_else(|| {
                dma_contain::Name::ALL
                    .into_iter()
                    .map(dma_contain::Name::word)
                    .find(|&word| word == row.driver)
            })
            .is_some_and(target),
        None => false,
    }
}

/// Whether `owner`'s driver may start in a `dma-contain` boot, asked before
/// it claims anything (lane generic-smoke-fixes-20261204, D2). A driver the
/// operator holds a target for starts ([`contain_boot_admits`]). Any other
/// DMA driver is put to the dma seam's own contain gate
/// (`dma_policy::contain_gate`, the registry of live domains) for every
/// function its row matches, still before its claim: `seam_admits` is that
/// gate's answer for one function, and the seam reports its own refusal
/// (`refuse-not-registered`). The driver starts only where the seam would
/// admit one of its functions, which in contain mode it never does for a
/// function the operator was not given. At cb0c6e15 a separate driver-name
/// rule refused such a driver and the seam was never asked (guest case
/// unnamed-devices: `not-a-contain-target`, never `refuse-not-registered`).
pub fn contain_boot_starts(
    table: &'static [Row],
    owner: &str,
    functions: &[PciFunction],
    target: impl Fn(&'static str) -> bool,
    mut seam_admits: impl FnMut(Function) -> bool,
) -> bool {
    if contain_boot_admits(table, owner, target) {
        return true;
    }
    // Mutant: the seam is not asked; the driver-name rule alone refuses
    // (the rule at cb0c6e15).
    if cfg!(absd_mutant_bind_contain_seam_unasked) {
        return false;
    }
    let Some(row) = bind_plan::row_for_owner(table, owner) else {
        return false;
    };
    let mut admitted = false;
    for function in functions
        .iter()
        .filter(|function| bind_plan::matches(row, function))
    {
        // Every function is asked, so each refusal is reported.
        admitted |= seam_admits(function.at);
    }
    admitted
}

/// Whether `owner`'s driver may claim the exact function `at` in a
/// `dma-contain` boot (Codex bind-migrate r5, blocking 1): the driver
/// starts ([`contain_boot_admits`]) and `at` is the very function the
/// operator holds for it. Asked before the claim by every driver, the
/// AHCI probe included; `contain::take` after the claim is no longer the
/// first check.
pub fn contain_claim_admits(
    table: &'static [Row],
    owner: &str,
    target: impl Fn(&'static str) -> Option<Function>,
    at: Function,
) -> bool {
    if !contain_boot_admits(table, owner, |driver| target(driver).is_some()) {
        return false;
    }
    match bind_plan::row_for_owner(table, owner) {
        Some(row) if !row.dma => true,
        Some(row) => {
            let named = row.contain.and_then(&target);
            // Mutant: any function of the started driver may be claimed.
            named == Some(at) || (named.is_some() && cfg!(absd_mutant_bind_contain_claim_any))
        }
        None => false,
    }
}

/// The line for a driver a `dma-contain` boot does not start.
pub fn contain_boot_refusal_line(out: &mut impl Write, driver: &str) -> fmt::Result {
    writeln!(
        out,
        "{REFUSED} driver={driver} reason={} (dma-contain boot)",
        Why::NotContainTarget.name()
    )
}

/// Whether a `dma-contain` boot is contained for the rest of the boot: only
/// while the unit came up. A boot whose unit failed (explicit word or
/// automatic) is ordinary for the firmware masters: the conditional
/// quiesce decides them (owner: "Conditional, not blanket"), and contain
/// mode still refuses every arm, so the named drivers stay unbound.
pub fn contain_holds(active: bool, unit_up: bool) -> bool {
    // Mutant: a failed unit still counts as contained (the quiesce is
    // skipped and firmware masters are left as found).
    active && (unit_up || cfg!(absd_mutant_bind_failed_unit_contained))
}

/// Why an explicit `dma-contain=` word was refused against the plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeyondPlan {
    pub driver: &'static str,
    pub at: dma_contain::Bdf,
    /// What the plan says instead (review R3-S1): `absent`, the plan's
    /// refusal reason (`needs-containment`, `backend-absent`, ...), with
    /// the operator's read-only refusal after `not-containable:` (`path`,
    /// `sibling`, `identity`, ...), or the policy it would bind under.
    pub why: PlanAnswer,
}

/// The plan's answer for a function an explicit word names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanAnswer {
    Absent,
    Plan(bind_plan::Decision, bind_plan::ContainCheck),
    /// Bound contained, but by another driver than the word names.
    OtherDriver(&'static str),
}

impl fmt::Display for PlanAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            PlanAnswer::Absent => f.write_str("absent"),
            PlanAnswer::OtherDriver(driver) => write!(f, "driver:{driver}"),
            PlanAnswer::Plan(
                bind_plan::Decision::Refused(bind_plan::Reason::NotContainable),
                bind_plan::ContainCheck::Refused(word),
            ) => write!(f, "not-containable:{word}"),
            PlanAnswer::Plan(bind_plan::Decision::Refused(reason), _) => f.write_str(reason.name()),
            PlanAnswer::Plan(decision, _) => write!(f, "{}", bind_plan::policy(decision)),
        }
    }
}

/// What a refused `dma-contain=` word reports as the plan's answer (lane
/// generic-smoke-fixes-20261204, D3). The word asks for containment, so
/// where the plan would bind the function some other way, or only inside
/// the experimental profile (`experimental-uncontained`: the bare route of
/// a driver with a contained path, kept where no backend could contain
/// it), the answer is why containment cannot be had
/// (`bind_plan::containment_reason`: `needs-containment` with no usable
/// remapping table, as in guest case ahci-no-iommu). The plan's own
/// refusals are reported as they are.
fn word_decision(resolved: &bind_plan::Resolved, platform: &Platform) -> bind_plan::Decision {
    use bind_plan::Decision;
    match (resolved.decision, resolved.row) {
        (Decision::Refused(_) | Decision::NoDriver | Decision::NotADevice, _) => resolved.decision,
        // Mutant: the policy word is reported (the answer at cb0c6e15).
        _ if cfg!(absd_mutant_bind_word_why_policy) => resolved.decision,
        (_, Some(row)) if row.contain.is_some() => Decision::Refused(
            bind_plan::containment_reason(bind_plan::backend_for(row, platform)),
        ),
        _ => resolved.decision,
    }
}

/// The explicit containment profile (`dma-contain=`) consumes the same
/// decision: every function it names must be one the planner binds
/// contained, by that driver. It selects among them or narrows them (a
/// word that names fewer than [`contain_targets`] would take); it never
/// widens to a function the planner would not contain.
pub fn check_contain_word(
    table: &'static [Row],
    facts: &Facts<'_>,
    word: &dma_contain::Word,
) -> Result<(), BeyondPlan> {
    let named = [
        ("ahci", word.ahci),
        ("rtl8125", word.rtl8125),
        ("nvme", word.nvme),
        ("hda", word.hda),
    ];
    for (driver, at) in named {
        let Some(at) = at else {
            continue;
        };
        let Some(function) = facts
            .functions
            .iter()
            .find(|function| bdf(function.at) == at)
        else {
            if cfg!(absd_mutant_bind_contain_word_widens) {
                continue;
            }
            return Err(BeyondPlan {
                driver,
                at,
                why: PlanAnswer::Absent,
            });
        };
        let resolved = bind_plan::resolve(function, &facts.platform, &facts.request, table);
        let why = match resolved.binding {
            Binding::Bind {
                driver: row,
                under: bind_plan::Under::Contained(_),
            } if row.contain == Some(driver) => continue,
            Binding::Bind {
                driver: row,
                under: bind_plan::Under::Contained(_),
            } => PlanAnswer::OtherDriver(row.driver),
            _ => PlanAnswer::Plan(word_decision(&resolved, &facts.platform), function.contain),
        };
        // Mutant: the explicit word reaches beyond what the planner would
        // contain.
        if !cfg!(absd_mutant_bind_contain_word_widens) {
            return Err(BeyondPlan { driver, at, why });
        }
    }
    Ok(())
}

/// Keep the explicit profile's required targets if its optional audio
/// target is outside the plan. When HDA was the only target, continue with
/// ordinary boot rather than entering a containment census.
pub fn admit_optional_hda(
    table: &'static [Row],
    facts: &Facts<'_>,
    mut named: dma_contain::Named,
) -> (Option<dma_contain::Named>, Option<BeyondPlan>) {
    let Some(at) = named.word.hda else {
        return (Some(named), None);
    };
    let hda = dma_contain::Word {
        hda: Some(at),
        ..dma_contain::Word::NONE
    };
    match check_contain_word(table, facts, &hda) {
        Ok(()) => (Some(named), None),
        Err(refusal) => {
            named.word.hda = None;
            ((!named.is_census()).then_some(named), Some(refusal))
        }
    }
}

/// What a driver's discovery should take, for a migrated row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    /// Not migrated: the driver finds its device as before.
    Today,
    /// The first function, in enumeration order, the planner binds this
    /// driver to.
    Bind(Function),
    /// Functions of this driver exist and the planner binds none of them.
    Refused,
    /// No function of this driver was enumerated.
    Absent,
}

/// The function `owner`'s driver should bind, decided before the driver
/// claims or touches anything. `refused` is called for each matching
/// function the planner does not bind.
pub fn choose(
    table: &'static [Row],
    facts: Option<&Facts<'_>>,
    owner: &str,
    mut refused: impl FnMut(Function, Why),
) -> Choice {
    let Some(row) = bind_plan::row_for_owner(table, owner) else {
        return Choice::Today;
    };
    if !row.planner_decides {
        return Choice::Today;
    }
    let Some(facts) = facts else {
        return Choice::Refused;
    };
    let mut any = false;
    let mut chosen: Option<Function> = None;
    for function in facts.functions {
        let why = match consult(table, Some(facts), owner, function.at, false) {
            Gate::Today => return Choice::Today,
            Gate::Arm(_) => {
                any = true;
                chosen.get_or_insert(function.at);
                continue;
            }
            Gate::Refuse(Why::NotThisDriver) => continue,
            Gate::Refuse(why) => why,
        };
        any = true;
        refused(function.at, why);
    }
    match (chosen, any) {
        (Some(function), _) => Choice::Bind(function),
        (None, true) => Choice::Refused,
        (None, false) => Choice::Absent,
    }
}

pub(crate) struct Bdf(pub(crate) Function);

impl fmt::Display for Bdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}.{:x}",
            self.0.bus, self.0.device, self.0.function
        )
    }
}

/// The first words of every binding refusal the seam prints.
pub const REFUSED: &str = "DMA BIND REFUSED";

/// The first words of the hint line that follows a refusal.
pub const HINT: &str = "DMA BIND HINT";

/// When this refusal is changed by a boot word, its complete grant.
pub(crate) enum Grant {
    Select {
        experimental: bool,
        driver: &'static str,
        at: Function,
    },
    Vm,
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Select {
                experimental,
                driver,
                at,
            } => write!(
                f,
                "{}{}{driver}@{}",
                if experimental {
                    ""
                } else {
                    "dma-experimental "
                },
                bind_plan::SELECT_WORD,
                Bdf(at),
            ),
            Self::Vm => f.write_str(DEV_VM_WORD),
        }
    }
}

pub(crate) fn grant(
    driver: &'static str,
    at: Function,
    why: Why,
    experimental: bool,
) -> Option<Grant> {
    match why {
        Why::Plan(Reason::NotSelected) => Some(Grant::Select {
            experimental,
            driver,
            at,
        }),
        Why::Plan(Reason::VmOnly) => Some(Grant::Vm),
        _ => None,
    }
}

/// One refusal, then, where words or facts would change it, one hint line.
/// The words in a hint go after the boot's mode word (a request word in
/// the first position refuses the boot). `driver` is the table name (what
/// a selection names). Both lines fit 80 columns.
pub fn refusal_line(
    out: &mut impl Write,
    driver: &'static str,
    at: Function,
    why: Why,
    experimental: bool,
) -> fmt::Result {
    writeln!(
        out,
        "{REFUSED} driver={driver} pci={} reason={}",
        Bdf(at),
        why.name()
    )?;
    match (grant(driver, at, why, experimental), why) {
        (Some(grant @ Grant::Select { .. }), _) => writeln!(out, "{HINT} append {grant}"),
        (Some(grant @ Grant::Vm), _) => {
            writeln!(
                out,
                "{HINT} emulated device; binds only with {grant} in a VM"
            )
        }
        (
            None,
            Why::Plan(Reason::NeedsContainment | Reason::BackendAbsent | Reason::NotContainable)
            | Why::DomainNotLive,
        ) => {
            writeln!(out, "{HINT} binds contained only; never uncontained")
        }
        _ => Ok(()),
    }
}

/// The table name of the driver that arms with `owner`.
pub fn driver_name(table: &'static [Row], owner: &'static str) -> &'static str {
    bind_plan::row_for_owner(table, owner).map_or(owner, |row| row.driver)
}

/// The ordinary BSP console owns the recording-profile xHCI gate from
/// candidate selection onwards. Even a boot-line selection cannot rearm a
/// retired requester. One permission per transition to Bus Master Enable.
pub struct ConsoleArm(core::sync::atomic::AtomicU32);

impl ConsoleArm {
    const UNMANAGED: u32 = u32::MAX;
    const CLOSED: u32 = u32::MAX - 1;
    pub const fn unmanaged() -> Self {
        Self(core::sync::atomic::AtomicU32::new(Self::UNMANAGED))
    }

    /// Probe permission is checked before claim, without consuming the arm.
    pub fn probing(&self, id: u16) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire) == u32::from(id)
    }

    pub fn issue(&self, id: u16) {
        self.0
            .store(id.into(), core::sync::atomic::Ordering::Release);
    }

    pub fn revoke(&self) {
        self.0
            .store(Self::CLOSED, core::sync::atomic::Ordering::Release);
    }

    pub fn gate(&self, id: u16, fenced: bool) -> Option<Gate> {
        use core::sync::atomic::Ordering;
        match self
            .0
            .compare_exchange(id.into(), Self::CLOSED, Ordering::AcqRel, Ordering::Acquire)
        {
            Err(Self::UNMANAGED) => None,
            Ok(_) if !fenced => Some(Gate::Arm(Under::TrustedKeyboard)),
            _ => Some(Gate::Refuse(Why::ConsoleClosed)),
        }
    }
}

/// Optional audio may yield to a console. Never discard a disk, NIC,
/// named USB controller or census to avoid blocking display DMA.
pub fn prefer_direct(named: Option<dma_contain::Named>, usb: bool, strict: bool) -> bool {
    usb && !strict
        && named.is_none_or(|n| {
            n.word.xhci.is_none()
                && n.word.hda.is_some()
                && n.word.ahci.is_none()
                && n.word.rtl8125.is_none()
                && n.word.nvme.is_none()
                && n.intel_eth.is_none()
        })
}

#[cfg(test)]
mod tests;
