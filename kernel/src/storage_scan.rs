//! Boot-only inventory. Keep candidate engines stopped, with their original
//! dedicated DMA sets retained. No whole disk is published by the picker.
use crate::{
    ahci_block as sata, block, contain, nvme, pci,
    serial::{self, Serial},
};
use absd_kernel::{
    amdvi::scope::Driver,
    bind_admit, bind_plan,
    dma_contain::{Bdf, Named},
    gpt, native_installer as engine,
    root_binding::{Activation, Inspected, Request},
    storage_fence::Fence,
};
use core::fmt::Write;

const RAID_HELP: &str = "Intel RAID mode may hide some disks. Check backups and other systems before changing SATA or VMD settings.\n";
const FORMAT_HELP: &str =
    "ABSD needs a disk with 512-byte logical sectors and no extra data per sector.\n";
pub const CONTROLLERS: usize = absd_kernel::amdvi::STORAGE_BANKS;
const CAPACITY: usize = CONTROLLERS * (absd_kernel::ahci_command::PORT_SETS + 1);

/// Also checked before publishing the census and exact network selection.
pub fn direct_requested() -> bool {
    requested()
        && !contain::active()
        && !contain::unit_up()
        && !contain::remapper_identity_lost()
        && !crate::dma::enforced()
}

pub fn direct() -> bool {
    direct_requested()
        && crate::bind::facts().is_some_and(|facts| {
            facts.functions.len() == crate::bind::seen()
                && bind_admit::direct_storage(facts.platform, strict())
        })
}

pub fn unverified_port() -> bool {
    requested() && !contain::on_vtd() && crate::amdvi_hw::contain::unverified_port_active()
}

pub fn shared() -> bool {
    requested() && !contain::on_vtd() && crate::amdvi_hw::contain::shared_storage_active()
}

pub fn available() -> bool {
    contain::installer_holds() || direct()
}

pub(crate) fn still_present(f: &bind_plan::PciFunction) -> bool {
    pci::ids(f.at) == (f.vendor, f.device)
        && pci::read32(f.at, 8) >> 8 == f.class
        && (pci::read32(f.at, 12) >> 16) as u8 == f.header
}

pub fn direct_endpoint(at: pci::Function, owner: &str) -> bool {
    direct()
        && crate::bind::facts().is_some_and(|facts| {
            facts.function(at).is_some_and(|f| {
                bind_admit::storage_endpoint(f, owner)
                    && crate::amdvi_hw::contain::registered_storage(at)
                    && still_present(f)
            })
        })
}

/// Direct discovery can use several controllers. Local retirement needs
/// the same complete, one-controller census as serial-selected recovery.
pub fn recovery_path(f: pci::Function, nvme: bool) -> bool {
    let class = if nvme { 0x010802 } else { 0x010601 };
    sata::InstallerPath::for_disk(f, nvme).is_some_and(|path| path.live())
        && (!direct()
            || crate::bind::facts().is_some_and(|facts| {
                !facts.functions.iter().any(|p| p.class >> 8 == 0x0806)
                    && facts.functions.iter().filter(|p| p.class == class).count() == 1
            }))
}

pub fn stop_direct() {
    if direct() {
        nvme::stop_direct();
        sata::stop_direct();
    }
}

pub fn targets(
    facts: &bind_admit::Facts<'_>,
    installed: bool,
    vtd: bool,
    hint: Option<pci::Function>,
) -> Named {
    let mut at = [Bdf::default(); CONTROLLERS];
    let mut flash = [Bdf::default(); CONTROLLERS];
    let (named, n, nvm) = bind_admit::storage_targets_with_hint(
        facts,
        installed,
        vtd,
        strict() || !direct(),
        &mut at,
        &mut flash,
        hint,
    );
    let amd = !vtd && !direct();
    if !vtd && (n > CONTROLLERS || nvm > CONTROLLERS) {
        serial::write(
            "Storage controller limit reached. Disks on excess controllers were not checked for duplicates.\n",
        );
    }
    if !vtd {
        crate::amdvi_hw::contain::register_storage(&at[..n.min(CONTROLLERS)]);
        crate::amdvi_hw::contain::register_flash(&flash[..nvm.min(CONTROLLERS)]);
    }
    if installed && direct() {
        serial::write(
            "No DMA remapper: device isolation unavailable. Storage devices are trusted with memory access.\n",
        );
    }
    for f in facts.functions {
        let driver = bind_plan::supporting_row(bind_plan::TABLE, f).map(|r| r.driver);
        if f.class >> 16 == 1
            && match driver {
                Some("ahci") => {
                    named.word.ahci.is_none()
                        || (vtd && !bind_admit::storage_endpoint(f, "ahci"))
                        || (!vtd
                            && !at[..n.min(CONTROLLERS)].iter().any(|b| {
                                (b.bus, b.device, b.function)
                                    == (f.at.bus, f.at.device, f.at.function)
                            }))
                }
                Some("nvme") => {
                    named.word.nvme.is_none()
                        || (vtd && !bind_admit::storage_endpoint(f, "nvme"))
                        || (!vtd && !contain::flash().contains(&Some(f.at)))
                }
                _ => true,
            }
        {
            let reason = match (driver, f.contain) {
                (Some(owner @ ("ahci" | "nvme")), _)
                    if direct()
                        && (if owner == "ahci" { n } else { nvm }) > CONTROLLERS
                        && bind_admit::storage_endpoint(f, owner) =>
                {
                    "controller-limit"
                }
                (Some("ahci"), bind_plan::ContainCheck::Containable)
                    if amd
                        && n > CONTROLLERS
                        && bind_admit::contain_candidate(bind_plan::TABLE, facts, "ahci", f) =>
                {
                    "controller-limit"
                }
                (Some("nvme" | "ahci"), bind_plan::ContainCheck::Refused(reason)) => reason,
                (Some("nvme"), _)
                    if amd
                        && nvm > CONTROLLERS
                        && bind_admit::contain_candidate(bind_plan::TABLE, facts, "nvme", f) =>
                {
                    "controller-limit"
                }
                (Some("nvme" | "ahci"), _) => "unavailable",
                _ => "unsupported-controller",
            };
            let owner = driver.filter(|name| matches!(*name, "nvme" | "ahci"));
            contain::note_disk_refusal(f.at, owner, format_args!("{reason}"));
            serial::record_only(|| {
                let _ = writeln!(
                    Serial,
                    "STORAGE SKIP pci={:02x}:{:02x}.{} reason={reason}",
                    f.at.bus, f.at.device, f.at.function,
                );
            });
            let _ = writeln!(
                Serial,
                "ABSD cannot use the storage controller at {:02x}:{:02x}.{}.",
                f.at.bus, f.at.device, f.at.function
            );
        }
        if f.class >> 8 == 0x0200
            && installed
            && bind_admit::storage_nic(f, &named).is_none()
            // One of several ports. `choose_port` decides after the quiesce.
            && (named.word.rtl8125.is_some()
                || named.intel_eth.is_some()
                || direct()
                || !bind_admit::storage_port_candidate(facts, vtd, f))
            && !driver.is_some_and(|name| facts.request.selects(name, f.at))
        {
            let _ = writeln!(
                Serial,
                "Network device {:02x}:{:02x}.{} ({}) unavailable for protected boot. Local console remains available.",
                f.at.bus,
                f.at.device,
                f.at.function,
                driver.unwrap_or("unsupported family")
            );
        }
    }
    named
}

/// After the firmware quiesce and before the operator is entered: name one
/// of several eligible network ports. Nothing has a domain yet. A port that
/// still masters the bus is never named, nor read for link: a named target
/// that still runs refuses the whole unit, and with it the disk.
pub fn choose_port(named: &mut Named, vtd: bool, preferred: Option<[u8; 6]>) {
    let Some(facts) = crate::bind::facts() else {
        return;
    };
    bind_admit::release_running_port(named, pci::bus_master);
    let ready = |f: &bind_plan::PciFunction| {
        use absd_kernel::dma_contain::Name;
        let name = match bind_plan::ethernet_backend(f) {
            Some(absd_kernel::nic_link::Backend::I219) => Name::IntelEth,
            _ => Name::Rtl8125,
        };
        still_present(f)
            && !pci::bus_master(f.at)
            && (!vtd || crate::vtd_contain::containable(name, f.at).is_ok())
    };
    if let Some(port) = bind_admit::storage_port(&facts, vtd, strict(), named, ready, |f| {
        crate::bind::port_link(f, preferred)
    }) {
        crate::bind::set_network_port(port);
        let _ = writeln!(
            Serial,
            "NIC PORT pci={:02x}:{:02x}.{} number={} of={} link={}",
            port.at.bus,
            port.at.device,
            port.at.function,
            port.number,
            port.of,
            if port.link { "up" } else { "not-seen" }
        );
    }
    let ports = || {
        facts
            .functions
            .iter()
            .filter(|f| bind_admit::storage_port_candidate(&facts, vtd, f))
    };
    let used = named.word.rtl8125.is_some() || named.intel_eth.is_some();
    let running = ports().filter(|f| pci::bus_master(f.at)).count();
    let _ = bind_admit::running_port_notice(&mut serial::UserText, running, used);
    if !used && running == 0 && ports().next().is_some() {
        let _ = serial::UserText.write_str(
            "No network port could be prepared for protected boot. Local console remains available.\n",
        );
    }
}

/// Only the exact installed grant can route a guided boot to ordinary
/// discovery. Recheck the endpoint before handing off to the driver.
pub fn direct_network() -> bool {
    direct()
        && crate::bind::facts().is_some_and(|facts| {
            let [nic] = facts.request.selected else {
                return false;
            };
            facts.request.selects(nic.driver, nic.at)
                && facts
                    .function(nic.at)
                    .is_some_and(|f| f.class == 0x020000 && still_present(f))
        })
}

/// The operator's actual target must still match the census. Device
/// drivers then validate live PCI identity before claiming the function.
pub fn network() -> Option<absd_kernel::nic_link::Backend> {
    use absd_kernel::dma_contain::{Name, Word};
    if !contain::installer_holds() {
        return None;
    }
    let at = |name| {
        contain::named_target(name).map(|f| Bdf {
            bus: f.bus,
            device: f.device,
            function: f.function,
        })
    };
    let named = Named {
        word: Word {
            rtl8125: at(Name::Rtl8125),
            ..Word::NONE
        },
        intel_eth: at(Name::IntelEth),
    };
    crate::bind::facts()?
        .functions
        .iter()
        .find_map(|f| bind_admit::storage_nic(f, &named))
}

#[derive(Clone, Copy)]
pub enum Route {
    Sata(sata::CandidatePort),
    Nvme(nvme::Identity),
}
#[derive(Clone, Copy)]
pub struct Choice {
    pub identity: sata::Identity,
    pub path: sata::InstallerPath,
    route: Route,
    pub inspected: Option<Inspected>,
    summary: engine::DiskSummary,
    preview_slot: usize,
    pub label_crc: Option<u32>,
    eligible: bool,
    media: bool,
}

impl Choice {
    pub fn activate(self) -> Option<Fence> {
        static ACTIVATION: Activation = Activation::new();
        if !ACTIVATION.take() || !self.path.live() {
            return None;
        }
        match self.route {
            Route::Sata(port) => port.activate(self.identity, self.inspected),
            Route::Nvme(id) => nvme::select_namespace(id, self.inspected),
        }
    }
}

pub fn show_location(mut out: impl Write, id: &sata::Identity) {
    let at = id.pci;
    let _ = write!(out, "{:02x}:{:02x}.{} ", at.bus, at.device, at.function);
    if let Some(ns) = id.namespace {
        let _ = write!(out, "NVMe namespace {ns} ");
    } else {
        let _ = write!(out, "SATA port {} ", id.port);
    }
}

pub struct Inventory {
    root: Option<Request>,
    disks: &'static mut [Option<Choice>],
    previews: &'static mut [engine::PartitionPreview],
    len: usize,
    incomplete: bool,
    small: bool,
    ambiguous: bool,
    nvme_unavailable: bool,
    raid: bool,
    unsupported_format: bool,
    formats: [Option<(pci::Function, u64, u16)>; CONTROLLERS],
    sources: [Option<engine::BootPartition>; 2],
    root_matches: usize,
}
impl Inventory {
    pub fn scan(root: Option<Request>, sources: [Option<engine::BootPartition>; 2]) -> Self {
        // Installer and installed discovery are mutually exclusive, once per
        // boot. A by-value array in both caller and callee crowds the nested
        // GPT survey and controller reads off the BSP stack.
        use core::sync::atomic::{AtomicBool, Ordering};
        static TAKEN: AtomicBool = AtomicBool::new(false);
        static mut DISKS: [Option<Choice>; CAPACITY] = [None; CAPACITY];
        static mut PREVIEWS: [engine::PartitionPreview; CAPACITY] =
            [engine::PartitionPreview::EMPTY; CAPACITY];
        let (disks, previews): (&mut [Option<Choice>], &mut [engine::PartitionPreview]) =
            if TAKEN.swap(true, Ordering::AcqRel) {
                (&mut [], &mut [])
            } else {
                // SAFETY: only the first swap returns false. The flag is never
                // reset and this is the only access to both backing arrays.
                unsafe {
                    (
                        &mut *core::ptr::addr_of_mut!(DISKS),
                        &mut *core::ptr::addr_of_mut!(PREVIEWS),
                    )
                }
            };
        let mut list = Self {
            root,
            disks,
            previews,
            len: 0,
            incomplete: false,
            small: false,

            ambiguous: false,
            nvme_unavailable: false,
            raid: false,
            unsupported_format: false,
            formats: [None; CONTROLLERS],
            sources,
            root_matches: 0,
        };
        if list.disks.is_empty() {
            serial::write("ABSD cannot check the disks again until you restart.\n");
            list.incomplete = true;
            return list;
        }
        let mut nvm = 0;
        pci::each(|f| {
            let class = pci::read32(f, 8) >> 8;
            let (vendor, device) = pci::ids(f);
            list.raid |= absd_kernel::ahci_command::intel_raid(vendor, device, class);
            if class == 0x010802 {
                nvm += 1;
            }
        });
        list.nvme_unavailable = nvm != 0;
        if root.is_some() && list.raid {
            serial::write(RAID_HELP);
        }
        if !available() || !block::WRITES_BUILT {
            list.incomplete = true;
            return list;
        }
        let controllers = crate::amdvi_hw::contain::functions(Driver::Ahci);
        for f in controllers.into_iter().flatten() {
            if let Some(reason) = crate::amdvi_hw::contain::storage_exclusion(Driver::Ahci, f) {
                contain::note_disk_refusal(f, Some("ahci"), format_args!("{reason}"));
                serial::write(
                    "Controller unavailable. Its disks were not checked for duplicates.\n",
                );
                continue;
            }
            if !sata::scan(f, &mut list) {
                let _ = writeln!(
                    Serial,
                    "Cannot check disks on SATA controller {:02x}:{:02x}.{}",
                    f.bus, f.device, f.function
                );
                contain::note_disk_refusal(f, Some("ahci"), format_args!("disk-check-failed"));
                list.skip("AHCI probe");
            }
        }
        let flash = contain::flash();
        for (slot, f) in flash.into_iter().enumerate() {
            let Some(f) = f else { continue };
            if let Some(reason) = crate::amdvi_hw::contain::storage_exclusion(Driver::Nvme, f) {
                contain::note_disk_refusal(f, Some("nvme"), format_args!("{reason}"));
                serial::write(
                    "Controller unavailable. Its disks were not checked for duplicates.\n",
                );
                continue;
            }
            match nvme::probe_inventory(f, slot, root) {
                Ok(id) => {
                    list.nvme_unavailable = false;
                    list.inspect(
                        sata::Identity::namespace(id),
                        Route::Nvme(id),
                        nvme::read_sectors,
                    );
                }
                Err(e) => {
                    let _ = write!(
                        Serial,
                        "NVMe {:02x}:{:02x}.{} ",
                        f.bus, f.device, f.function
                    );
                    if let nvme::NvmeError::Refused(nvme::Refusal::LbaFormat {
                        lba_bytes,
                        metadata_bytes,
                    }) = e
                    {
                        list.formats[slot] = Some((f, lba_bytes, metadata_bytes));
                        let _ = writeln!(
                            Serial,
                            "unsupported format: {lba_bytes} bytes per sector, {metadata_bytes} metadata bytes."
                        );
                        list.reject_format();
                    } else if matches!(e, nvme::NvmeError::Refused(nvme::Refusal::NoNamespace))
                        && !list.finding_root()
                    {
                        // Identify found no addressable disk. Probe cleanup ran
                        // before returning. The shared stop and unit checks
                        // below still veto an unsettled inventory.
                        serial::write("No usable namespace.\n");
                        contain::note_disk_refusal(
                            f,
                            Some("nvme"),
                            format_args!("no usable namespace"),
                        );
                    } else {
                        serial::write("Could not check this drive.\n");
                        contain::note_disk_refusal(f, Some("nvme"), format_args!("{e:?}"));
                        list.skip("NVMe probe");
                    }
                }
            }
        }
        // A readable clone still counts when its identity is unusable.
        // A failed fence or lost unit is never a local media error.
        if (root.is_some() && !Request::unique_root(list.root_matches))
            || !available()
            || !contain::stops_complete()
        {
            list.incomplete = true;
        }
        // Only admitted devices can publish a root. Unsupported PCI
        // functions do not acquire that authority on an installed boot.
        // Mark every occurrence, even when one duplicate was excluded as
        // media or is too small. Never resolve identity by enumeration order.
        for i in 0..list.len {
            let serial = list.disks[i].unwrap().identity;
            if !serial.serial().is_empty()
                && list.disks[..list.len]
                    .iter()
                    .flatten()
                    .filter(|c| c.identity.serial() == serial.serial())
                    .count()
                    > 1
            {
                list.disks[i].as_mut().unwrap().eligible = false;
                list.ambiguous = true;
            }
        }
        list
    }

    pub fn finding_root(&self) -> bool {
        self.root.is_some()
    }

    pub fn reject_format(&mut self) {
        self.unsupported_format = true;
        if self.finding_root() {
            serial::write(FORMAT_HELP);
        }
    }

    pub fn skip(&mut self, reason: &str) {
        if self.finding_root() {
            let _ = writeln!(
                Serial,
                "Root scan skipped unavailable storage ({reason}). Unreadable disks were not checked for clones."
            );
        } else {
            self.incomplete = true;
        }
    }

    pub fn inspect<E: Copy>(
        &mut self,
        id: sata::Identity,
        route: Route,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    ) {
        let Some(mut lease) = crate::boot_gpt::Lease::take() else {
            self.incomplete = true;
            return;
        };
        let scratch = lease.get();
        let nvme = matches!(route, Route::Nvme(_));
        let Some(path) = sata::InstallerPath::for_disk(id.pci, nvme) else {
            self.incomplete = true;
            return;
        };
        let mut label_crc = None;
        let mut summary = engine::DiskSummary::Unknown;
        let mut media = false;
        let mut eligible = engine::identity_issue(id.serial(), id.model(), id.sectors).is_none();
        let mut inspected = None;
        if let Some(request) = self.root {
            match gpt::locate_with_scratch(scratch, id.sectors, &request.root.guid, &mut read) {
                Ok(partition) => {
                    self.root_matches += 1;
                    inspected = Some(Inspected { request, partition });
                }
                Err(gpt::Refusal::Read(_)) => {
                    show_location(Serial, &id);
                    serial::write("unreadable.\n");
                    self.skip("GPT read");
                    return;
                }
                Err(_) => eligible = false,
            }
        } else if id.sectors < engine::MIN_SECTORS {
            self.small = true;
            eligible = false;
        } else {
            let Some(preview) = self.previews.get_mut(self.len) else {
                self.incomplete = true;
                return;
            };
            match engine::inspect_disk(
                &mut scratch.buffers[0],
                id.sectors,
                &self.sources,
                preview,
                &mut read,
            ) {
                Ok(disk) => {
                    summary = disk.summary;
                    media = disk.media;
                    eligible &= !media;
                    if id.serial().is_empty() {
                        label_crc = Some(disk.label_crc);
                    }
                }
                Err(_) => {
                    // Keep the identity for duplicate detection. Path loss
                    // below and incomplete stops still veto the inventory.
                    eligible = false;
                    show_location(serial::UserText, &id);
                    serial::user_line("Cannot read this disk. Skipping it.\n");
                }
            }
        }
        if !path.live() || self.len == self.disks.len() {
            self.incomplete = true;
            return;
        }
        self.disks[self.len] = Some(Choice {
            identity: id,
            path,
            route,
            inspected,
            summary,
            preview_slot: self.len,
            label_crc,
            eligible,
            media,
        });
        self.len += 1;
    }

    fn choices(&self) -> impl Iterator<Item = Choice> + '_ {
        self.disks
            .iter()
            .flatten()
            .copied()
            .filter(|c| c.eligible && !self.incomplete)
    }
    pub fn count(&self) -> usize {
        self.choices().count()
    }
    pub fn choose(&self, index: usize) -> Option<Choice> {
        self.choices().nth(index)
    }
    pub fn show(&self) {
        if self.raid {
            serial::user_line(RAID_HELP);
        }
        for (f, lba, meta) in self.formats.iter().flatten() {
            let _ = writeln!(
                serial::UserText,
                "NVMe {:02x}:{:02x}.{} unsupported format: {lba} bytes per sector, {meta} metadata bytes.",
                f.bus,
                f.device,
                f.function
            );
        }
        if self.unsupported_format {
            serial::user_line(FORMAT_HELP);
        }
        for choice in self.disks.iter().flatten() {
            let id = choice.identity;
            if choice.media {
                show_location(serial::UserText, &id);
                serial::user_line(
                    "Skipped because this disk may contain the installer or startup files.\n",
                );
            }
            if id.sectors < engine::MIN_SECTORS {
                show_location(serial::UserText, &id);
                serial::user_line("This disk is too small for ABSD.\n");
            }
            if let Some(reason) = engine::identity_issue(id.serial(), id.model(), id.sectors) {
                let at = id.pci;
                let _ = write!(
                    serial::UserText,
                    "{:02x}:{:02x}.{} ",
                    at.bus,
                    at.device,
                    at.function
                );
                match choice.route {
                    Route::Sata(_) => {
                        let _ = writeln!(serial::UserText, "disk on port {} {reason}", id.port);
                    }
                    Route::Nvme(n) => {
                        let _ =
                            writeln!(serial::UserText, "NVMe namespace {} {reason}", n.namespace);
                    }
                }
            }
        }
        if self.nvme_unavailable && !self.unsupported_format {
            serial::user_line("ABSD cannot use the NVMe drive with this controller setup.\n");
        }
        if self
            .disks
            .iter()
            .flatten()
            .any(|c| c.identity.model().is_empty() && c.identity.serial().is_empty())
        {
            serial::user_line("Skipped a disk with no model or serial number.\n");
        }
        if self.small {
            serial::user_line("Choose a disk with at least 2.42 GB of space.\n");
        }
        if self.ambiguous {
            serial::user_line("Skipped disks with matching serial numbers.\n");
        }
        contain::show_disk_refusals();
        if self.incomplete {
            serial::user_line("ABSD could not check every disk. Installation cannot continue.\n");
        }
        for (index, c) in self.choices().enumerate() {
            let id = c.identity;
            serial::user_line("Found ");
            let _ = engine::disk_label(
                serial::UserText,
                index + 1,
                &crate::native_install::device(&id, true),
            );
            if id.serial().is_empty() {
                show_location(serial::UserText, &id);
                serial::user_line("\n");
            }
            let _ = writeln!(serial::UserText, "  {}.", c.summary);
            let _ = self.previews[c.preview_slot].show(serial::UserText, c.summary, id.sectors);
        }
    }
}

static REQUESTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STRICT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
pub fn strict() -> bool {
    STRICT.load(core::sync::atomic::Ordering::Acquire)
}
pub fn request(strict: bool) {
    STRICT.store(strict, core::sync::atomic::Ordering::Release);
    REQUESTED.store(true, core::sync::atomic::Ordering::Release);
}
pub fn requested() -> bool {
    REQUESTED.load(core::sync::atomic::Ordering::Acquire)
}
