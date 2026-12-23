//! The machine facts the binding planner decides from, collected once, and
//! the planner's answers for the kernel's arming seam (docs/GENERIC-X86.md,
//! "Migration"). One collector: the read-only plan boot
//! (src/bind_plan_boot.rs) prints from [`collect`], and `dma::admit` asks
//! [`gate`] about the same stored facts, so the printed plan and the
//! arming decision cannot be computed from different inputs.
//!
//! Collection is reads only, the kinds the survey performs: PCI
//! configuration reads (identity, class, header type, the capability list
//! through `pci_interrupt::discover`), the seam's record of inherited bus
//! masters, firmware tables in memory (`acpi_boot::plan_tables`), CPUID,
//! and one COM1 line-status read. It runs on the bootstrap processor,
//! before any application processor or `mmio::freeze`, where
//! `acpi_boot::report` runs.

use absd_kernel::amdvi::scope::Driver;
use absd_kernel::bind_admit::{self, Choice, Facts, Gate, Profile, Why, Words};
use absd_kernel::bind_plan::{
    self, Acpi, Caps, ContainCheck, Entry, Firmware, Ivrs, PciFunction, Platform, Snapshot, Summary,
};
use absd_kernel::device_stop::{self, Failure, Sequence};
use absd_kernel::pci_interrupt;
use absd_kernel::rtl8125;
use absd_kernel::survey_facts as facts;
use absd_kernel::xhci_irq;
use core::fmt::Write;

use crate::serial::{self, Serial};
use crate::{acpi_boot, dma, framebuffer, mmio, pci};

/// Functions the plan stores; a machine with more gets `PLAN TRUNCATED`,
/// and the seam refuses a migrated driver on a function past them.
pub const CAPACITY: usize = 128;

static mut FUNCTIONS: [PciFunction; CAPACITY] = [PciFunction::EMPTY; CAPACITY];
static mut ENTRIES: [Entry; CAPACITY] = [Entry::EMPTY; CAPACITY];
static mut SEEN: usize = 0;
static mut PLATFORM: Option<Platform> = None;
static mut WORDS: Words = Words::NONE;
static LEGACY_ATA: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Records the `ata-legacy` word: the boot names the legacy ATA ports,
/// without DMA, as a storage path.
pub fn name_legacy_ata(named: bool) {
    LEGACY_ATA.store(named, core::sync::atomic::Ordering::Release);
}

/// Whether the boot named the no-DMA legacy ATA path.
pub fn legacy_ata() -> bool {
    LEGACY_ATA.load(core::sync::atomic::Ordering::Acquire)
}

struct Config(pci::Function);

impl pci_interrupt::ConfigSpace for Config {
    fn read32(&mut self, offset: u8) -> u32 {
        pci::read32(self.0, offset)
    }
}

fn describe(function: pci::Function) -> PciFunction {
    let (vendor, device) = pci::ids(function);
    let header = (pci::read32(function, 0x0c) >> 16) as u8;
    let type0 = header & 0x7f == 0;
    PciFunction {
        at: function,
        vendor,
        device,
        class: pci::read32(function, 0x08) >> 8,
        header,
        subsystem: if type0 {
            pci::read32(function, 0x2c)
        } else {
            0
        },
        // The seam's own record of inherited bus masters; past its
        // capacity, the same register read it is built from.
        bus_master_as_found: dma::inherited().any(|found| found.function == function)
            || (dma::inherited_overflow() && pci::bus_master(function)),
        caps: match pci_interrupt::discover(&mut Config(function)) {
            Ok(caps) if type0 => Caps::Read {
                msi: caps.msi.is_some(),
                msix: caps.msix.is_some(),
                msi_capable: caps.msi.map_or(0, |msi| {
                    ((pci::read32(function, msi.capability) >> xhci_irq::MSI_CAPABLE_SHIFT) & 7)
                        as u8
                }),
            },
            _ => Caps::Unread,
        },
        contain: ContainCheck::Unchecked,
    }
}

/// Reads the request words (`dma-experimental`, `dma-uncontained=`) from
/// the whole boot line. A word that cannot be used refuses the boot here,
/// before any driver: nothing was armed, claimed or written.
pub fn read_words<'a>(words: impl Iterator<Item = &'a [u8]>) {
    let mut words = words.peekable();
    let read = bind_admit::mode_position(words.peek().copied())
        .and_then(|()| bind_admit::parse(words, bind_plan::TABLE));
    match read {
        Ok(words) => unsafe { *core::ptr::addr_of_mut!(WORDS) = words },
        Err(refusal) => {
            let _ = writeln!(
                Serial,
                "DMA EXPERIMENTAL WORD REFUSED reason={} nothing-bound firmware-masters=as-found",
                refusal.word()
            );
            crate::exit_qemu(1)
        }
    }
}

/// Whether this boot is in the virtual development profile: `dev-vm` on the
/// boot line and the hypervisor bit (`bind_plan::development_profile`).
/// Asked by the paths that once took the bit alone (review R2-B1).
pub fn development_profile() -> bool {
    bind_plan::profile_in_force(hypervisor_bit(), words().request().dev_vm)
}

/// Whether `dev-vm` is on the boot line (the bit is the witness's own).
pub fn dev_vm_word() -> bool {
    words().request().dev_vm
}

fn hypervisor_bit() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
}

/// The quiesce scope the boot line asked for.
pub fn quiesce_scope() -> bind_admit::Quiesce {
    words().quiesce
}

/// The boot's disk, resolved once from the line's words (`disk_select`).
pub fn disk() -> absd_kernel::disk_select::Disk {
    words().disk
}

fn words() -> &'static Words {
    unsafe { &*core::ptr::addr_of!(WORDS) }
}

pub fn installed_uncontained(at: pci::Function) -> bool {
    words().installed_uncontained == Some(at)
}

/// The collected facts, once [`collect`] has run.
pub fn facts() -> Option<Facts<'static>> {
    let platform = unsafe { *core::ptr::addr_of!(PLATFORM) }?;
    let seen = unsafe { *core::ptr::addr_of!(SEEN) };
    let functions = unsafe { &*core::ptr::addr_of!(FUNCTIONS) };
    Some(Facts {
        platform,
        functions: &functions[..seen.min(CAPACITY)],
        request: words().request(),
    })
}

/// Collects the facts, once; later calls return the stored ones. The
/// function list is taken when this first runs: before any driver in an
/// ordinary boot.
pub fn collect(info: *const u8, total_size: usize) -> Facts<'static> {
    if let Some(facts) = facts() {
        return facts;
    }
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let functions = unsafe { &mut *core::ptr::addr_of_mut!(FUNCTIONS) };
    let mut seen = 0usize;
    pci::each(|function| {
        if let Some(slot) = functions.get_mut(seen) {
            *slot = describe(function);
        }
        seen += 1;
    });
    let mut platform = Platform {
        firmware: if facts::has_tag(block, facts::TAG_EFI64)
            || facts::has_tag(block, facts::TAG_EFI32)
        {
            Firmware::Efi
        } else {
            Firmware::Bios
        },
        hypervisor: hypervisor_bit(),
        framebuffer: framebuffer::summary().is_some(),
        serial: serial::uart_present(),
        acpi: Acpi::NoRsdp,
        ivrs: Ivrs::Absent,
        dmar: false,
        dmar_valid: false,
        hpet: false,
        i8042: None,
        legacy_fadt: false,
        cpus: None,
        ioapics: None,
        machine: None,
    };
    acpi_boot::plan_tables(info, total_size, &mut platform);
    let backend = match (platform.ivrs, platform.dmar) {
        (Ivrs::Valid, _) => Some(absd_kernel::dma_contain::Backend::AmdVi),
        (Ivrs::Absent, true) => Some(absd_kernel::dma_contain::Backend::Vtd),
        _ => None,
    };
    if let Some(backend) = backend {
        for function in &mut functions[..seen.min(CAPACITY)] {
            function.contain = contain_check(backend, function);
        }
    }
    // Resolve before publishing facts (and therefore references to the
    // selection array). The installed partition and write serial must
    // both be well-formed. An explicit containment request never degrades.
    let value = |key: &[u8]| crate::option_value(info, total_size, key);
    let has = |key: &[u8]| crate::boot_word_present(info, total_size, key);
    let writable = match words().disk {
        absd_kernel::disk_select::Disk::Ahci => {
            let selection = absd_kernel::ahci_command::select(
                value(b"ahci-disk="),
                value(b"ahci-write="),
                true,
            );
            !has(b"nvme-write=") && matches!(selection, Ok(Some(disk)) if disk.writable)
        }
        absd_kernel::disk_select::Disk::Default => {
            let mut serials =
                crate::options(info, total_size).filter_map(|w| w.strip_prefix(b"nvme-write="));
            serials.next().is_some_and(|s| (1..=20).contains(&s.len())) && serials.next().is_none()
        }
        _ => false,
    };
    // The closed guided profile was validated before storage discovery.
    // It requests the installed NIC only. Root selection stays with the scan.
    let guided = crate::storage_scan::direct_requested()
        && crate::mode_word(info, total_size) == Some(b"durable=0")
        && has(b"dma-contain=storage");
    let serial_disk = crate::mode_word(info, total_size)
        .is_some_and(|mode| mode.starts_with(b"durable="))
        && !has(b"dma-contain=")
        && !has(b"storage-fence=")
        && value(b"block-partition=")
            .and_then(absd_kernel::gpt::Guid::parse)
            .is_some_and(|id| id != absd_kernel::gpt::Guid::ZERO)
        && writable;
    if seen <= CAPACITY && crate::block::WRITES_BUILT && (guided || serial_disk) {
        let mut request = *words();
        if let Some((nic, port)) = request.select_installed(
            platform,
            &functions[..seen],
            has(b"strict-isolation"),
            |key| {
                crate::mode_word(info, total_size) == Some(b"durable=0")
                    && crate::boot_word_selected(info, total_size, key)
            },
            |f| port_link(f, preference(info, total_size)),
        ) {
            set_network_port(port);
            serial::write_now(format_args!(
                "NETWORK DEGRADED no IOMMU reported. {} at {:02x}:{:02x}.{} may access all memory by DMA.\n",
                nic.driver, nic.at.bus, nic.at.device, nic.at.function
            ));
            serial::quiet_notice("Network running without memory protection for this card.\n");
        }
        unsafe { *core::ptr::addr_of_mut!(WORDS) = request };
    }
    unsafe {
        *core::ptr::addr_of_mut!(SEEN) = seen;
        *core::ptr::addr_of_mut!(PLATFORM) = Some(platform);
    }
    facts().expect("facts were just stored")
}

/// The routed operator's read-only verdict for a row with a contained path.
fn contain_check(
    backend: absd_kernel::dma_contain::Backend,
    function: &PciFunction,
) -> ContainCheck {
    let driver = bind_plan::TABLE
        .iter()
        .filter(|row| bind_plan::matches(row, function))
        .find_map(|row| match row.contain {
            Some("ahci") => Some(Driver::Ahci),
            Some("rtl8125") => Some(Driver::Rtl8125),
            Some("nvme") => Some(Driver::Nvme),
            Some("hda") => Some(Driver::Hda),
            _ => None,
        });
    let driver = driver.filter(|&driver| {
        backend == absd_kernel::dma_contain::Backend::AmdVi || driver == Driver::Hda
    });
    match driver.map(|driver| crate::contain::containable(backend, driver, function.at)) {
        None => ContainCheck::Unchecked,
        Some(Ok(())) => ContainCheck::Containable,
        Some(Err(why)) => ContainCheck::Refused(why),
    }
}

/// How many functions the machine enumerated (may exceed [`CAPACITY`]).
pub fn seen() -> usize {
    unsafe { *core::ptr::addr_of!(SEEN) }
}

/// The plan over the collected facts: what the plan boot prints.
pub fn plan(facts: &Facts<'static>) -> (Summary, &'static [Entry]) {
    let entries = unsafe { &mut *core::ptr::addr_of_mut!(ENTRIES) };
    let summary = bind_plan::plan(
        &Snapshot {
            functions: facts.functions,
            seen: seen(),
            platform: facts.platform,
            request: facts.request,
        },
        bind_plan::TABLE,
        entries,
    );
    (summary, &entries[..summary.planned])
}

/// The profile the isolation lines describe.
fn profile(facts: &Facts<'_>) -> Profile {
    if bind_plan::development_profile(&facts.platform, &facts.request) {
        Profile::DevVm
    } else {
        Profile::Plain
    }
}

/// What the `dev-vm` word does on this machine, for the facts line.
fn dev_vm(facts: &Facts<'_>) -> &'static str {
    match (facts.request.dev_vm, facts.platform.hypervisor) {
        (true, true) => "on(assumed)",
        (true, false) => "off(no-hv-bit)",
        (false, _) => "off",
    }
}

/// Check every selection. A stale USB exception withholds only that
/// request. Required storage contracts retain their existing refusal.
pub fn collect_for_boot(info: *const u8, total_size: usize) {
    let facts = collect(info, total_size);
    // Validate each entry independently. A stale keyboard exception
    // remains in the request to prevent discovery selecting a substitute.
    for entry in facts.request.selected {
        let mut one = facts;
        one.request.selected = core::slice::from_ref(entry);
        let Err((selected, why)) = bind_admit::check_selections(&one, bind_plan::TABLE) else {
            continue;
        };
        if selected.driver == "xhci" {
            serial::user_line_now(format_args!(
                "USB selection {:02x}:{:02x}.{} unavailable ({why}). No other controller will be selected.\n",
                selected.at.bus, selected.at.device, selected.at.function
            ));
            continue;
        }
        let _ = writeln!(
            Serial,
            "DMA UNCONTAINED SELECTION REFUSED entry={}@{:02x}:{:02x}.{:x} reason={why} nothing-bound firmware-masters=as-found",
            selected.driver, selected.at.bus, selected.at.device, selected.at.function,
        );
        crate::exit_qemu(1);
    }
    // The hypervisor bit is printed as a fact; it authorizes nothing.
    let _ = writeln!(
        Serial,
        "BIND FACTS fns={} planned={} hv-bit={} dev-vm={} exp={} sel={}",
        seen(),
        facts.functions.len(),
        if facts.platform.hypervisor {
            "yes"
        } else {
            "no"
        },
        dev_vm(&facts),
        if facts.request.experimental {
            "on"
        } else {
            "off"
        },
        facts.request.selected.len(),
    );
    quiesce(&facts);
}

/// A function's register window, for the stop sequences.
struct Window {
    base: u64,
}

impl Window {
    fn at<T>(&self, offset: u32) -> *mut T {
        (self.base + u64::from(offset)) as *mut T
    }
}

impl device_stop::Regs for Window {
    fn read32(&mut self, offset: u32) -> u32 {
        unsafe { core::ptr::read_volatile(self.at(offset)) }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        unsafe { core::ptr::write_volatile(self.at(offset), value) }
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        crate::i219_device::delay_ms(milliseconds)
    }
}

impl rtl8125::Io for Window {
    fn read8(&mut self, offset: u32) -> u8 {
        unsafe { core::ptr::read_volatile(self.at(offset)) }
    }
    fn read16(&mut self, offset: u32) -> u16 {
        unsafe { core::ptr::read_volatile(self.at(offset)) }
    }
    fn read32(&mut self, offset: u32) -> u32 {
        unsafe { core::ptr::read_volatile(self.at(offset)) }
    }
    fn write8(&mut self, offset: u32, value: u8) {
        unsafe { core::ptr::write_volatile(self.at(offset), value) }
    }
    fn write16(&mut self, offset: u32, value: u16) {
        unsafe { core::ptr::write_volatile(self.at(offset), value) }
    }
    fn write32(&mut self, offset: u32, value: u32) {
        unsafe { core::ptr::write_volatile(self.at(offset), value) }
    }
    fn delay_ms(&mut self, milliseconds: u32) -> bool {
        crate::i219_device::delay_ms(milliseconds)
    }
}

/// The installed boot's network port. Written on the BSP before any NIC
/// driver runs. It records a choice and grants nothing.
static mut NETWORK_PORT: Option<bind_admit::Port> = None;

pub fn set_network_port(port: bind_admit::Port) {
    unsafe { *core::ptr::addr_of_mut!(NETWORK_PORT) = Some(port) }
}

pub fn network_port() -> Option<bind_admit::Port> {
    unsafe { *core::ptr::addr_of!(NETWORK_PORT) }
}

pub fn preference(info: *const u8, total_size: usize) -> Option<[u8; 6]> {
    if crate::mode_word(info, total_size) != Some(b"durable=0")
        || !crate::boot_word_present(info, total_size, b"dma-contain=storage")
    {
        return None;
    }
    crate::option_value(info, total_size, b"net-prefer=")
        .and_then(absd_kernel::native_installer::preferred_mac)
}

/// Whether an Ethernet port no driver holds has link. Read through the
/// one-off stop view. Nothing is claimed and the command register is not
/// written: a port left without memory decoding, or whose registers cannot
/// be mapped, reports no link.
pub fn port_link(function: &PciFunction, preferred: Option<[u8; 6]>) -> bind_admit::PortLink {
    use bind_admit::PortLink;
    let sequence = match bind_plan::stop_sequence(function, bind_plan::TABLE) {
        bind_plan::Stop::Sequence(
            sequence @ (Sequence::Rtl8125Stop | Sequence::I219Drain | Sequence::E1000RxTxOff),
        ) => sequence,
        _ => return PortLink::Down,
    };
    if !pci::memory_enabled(function.at) {
        return PortLink::Down;
    }
    let (bar, bytes) = sequence.window();
    let Ok(physical) = pci::memory_bar(function.at, bar) else {
        return PortLink::Down;
    };
    mmio::stop_clear();
    let Ok(base) = mmio::stop_map(physical, bytes) else {
        return PortLink::Down;
    };
    let mut window = Window { base };
    let up = match sequence {
        Sequence::Rtl8125Stop => rtl8125::port_link(&mut window),
        _ => device_stop::port_link(&mut window),
    };
    let matched = up
        && preferred.is_some_and(|wanted| {
            // e1000 stop only needs STATUS. A mapping refusal for its station
            // registers must not invalidate the link we already observed.
            if matches!(sequence, Sequence::E1000RxTxOff) {
                mmio::stop_clear();
                let Ok(base) = mmio::stop_map(physical, crate::e1000::REGISTER_BYTES) else {
                    return false;
                };
                window = Window { base };
            }
            device_stop::station_matches(sequence, &mut window, wanted)
        });
    mmio::stop_clear();
    if matched {
        PortLink::Preferred
    } else {
        up.into()
    }
}

/// The stop sequences' access to a function: its register window, mapped
/// through the one-off stop view (`mmio::stop_map`, review R2-S4), which
/// takes no region slot and is unmapped after every stop, failed or not.
#[derive(Default)]
struct Masters {
    /// The window [`ready`](bind_admit::MasterControl::ready) mapped for
    /// the next stop.
    window: Option<u64>,
}

impl bind_admit::MasterControl for Masters {
    /// Nothing is claimed (the planner gives the function to no driver in
    /// this boot) and memory decoding is not turned on: a function firmware
    /// left without it is not ours to start decoding, and stays unresolved.
    /// Nothing is written to the device here.
    fn ready(&mut self, at: pci::Function, sequence: Sequence) -> Result<(), Failure> {
        mmio::stop_clear();
        self.window = None;
        if !pci::memory_enabled(at) {
            return Err(Failure::Unconfirmed("memory-decode-off"));
        }
        let (bar, bytes) = sequence.window();
        let base = pci::memory_bar(at, bar).map_err(|_| Failure::Unconfirmed("bar"))?;
        let base = mmio::stop_map(base, bytes).map_err(|_| Failure::Unconfirmed("map"))?;
        // Every refusal that only reads, before the `stopping` line
        // (review R3 N3-a): the line then appears only for a device a
        // write will reach.
        let mut window = Window { base };
        let checked = match sequence {
            Sequence::Rtl8125Stop => rtl8125::check_unbound(&mut window).map_err(rtl8125_failure),
            _ => device_stop::check(sequence, &mut window),
        };
        if let Err(failure) = checked {
            mmio::stop_clear();
            return Err(failure);
        }
        self.window = Some(base);
        Ok(())
    }

    /// Runs the sequence through the window `ready` mapped, then unmaps it.
    fn stop(&mut self, at: pci::Function, sequence: Sequence) -> Result<(), Failure> {
        let Some(base) = self.window.take() else {
            return Err(Failure::Unconfirmed("not-ready"));
        };
        let mut window = Window { base };
        let result = match sequence {
            Sequence::Rtl8125Stop => rtl8125::stop_unbound(&mut window)
                .map(|_| ())
                .map_err(rtl8125_failure),
            // xhci-contain's non-binding: legacy handoff, halt, then Bus
            // Master Enable cleared; it claims and maps the controller
            // itself, so the stop window is let go first. Confirmed only
            // when it reports `Quiesced`.
            Sequence::XhciHandoffHalt => {
                mmio::stop_clear();
                match crate::xhci::quiesce_unbound(
                    at,
                    #[cfg(feature = "test-init")]
                    None,
                ) {
                    Some(done) => done.stop_result(),
                    None => Err(Failure::Unconfirmed("xhci-unopened")),
                }
            }
            _ => device_stop::run(sequence, &mut window),
        };
        mmio::stop_clear();
        result
    }
    fn clear(&mut self, at: pci::Function) {
        pci::disable_dma(at);
    }
    fn enabled(&mut self, at: pci::Function) -> bool {
        pci::bus_master(at)
    }
    fn show(&mut self) {
        crate::serial::flush_screen();
    }
    /// D1: the xHCI's stop claimed the controller as `xhci-unbound`; the
    /// explicit word names it, so that claim is given up for the operator's
    /// driver. Nothing is written to the device.
    fn hand_over(&mut self, at: pci::Function) {
        if pci::hand_over(at, "xhci-unbound") {
            let _ = bind_admit::handover_line(&mut Serial, at);
        }
    }
}

/// The xHCI an explicit `dma-contain=` word names, set before the quiesce
/// (src/main.rs): its stop hands it over to contain custody
/// (`bind_admit::hands_over`).
static mut CONTAIN_XHCI: Option<pci::Function> = None;

/// Records the xHCI the boot's explicit `dma-contain=` word names.
pub fn name_contain_xhci(at: Option<pci::Function>) {
    unsafe { *core::ptr::addr_of_mut!(CONTAIN_XHCI) = at }
}

fn contain_xhci() -> Option<pci::Function> {
    unsafe { *core::ptr::addr_of!(CONTAIN_XHCI) }
}

/// What an RTL8125 refusal records. MCUCMD.IS_OOB shows the chip in
/// out-of-band mode, not who owns it, so it is named for what it shows
/// (review R3 N3-b) and the function stays unresolved.
fn rtl8125_failure(error: rtl8125::Error) -> Failure {
    match error {
        rtl8125::Error::OobMode => Failure::Unconfirmed("oob-mode"),
        rtl8125::Error::UnsupportedRevision(_) => Failure::Unconfirmed("unsupported-chip"),
        _ => Failure::Unconfirmed("rtl8125-stop"),
    }
}

/// The screen line before a stop sequence writes to a device: if the
/// machine stalls there, the screen names the function and the word that
/// leaves it alone. Printed on screen and serial.
fn announce(function: &PciFunction, sequence: Sequence) {
    let refusal = facts().and_then(|facts| {
        bind_admit::stop_refusal(bind_plan::TABLE, &facts, function, contain_xhci())
    });
    let _ = bind_admit::quiesce_announce(&mut Serial, function, sequence, refusal);
}

fn record(function: &PciFunction, outcome: bind_admit::Master) {
    serial::record_only(|| {
        let _ = bind_admit::quiesce_record(&mut Serial, function, outcome);
    });
}

/// Firmware-left bus mastering (docs/GENERIC-X86.md, "Firmware-left bus
/// mastering"): a function nothing binds in this boot whose driver has a
/// stop sequence is stopped, confirmed idle, and only then cleared and read
/// back; every other as-found master is left untouched and counted. One
/// record per function on serial; the counts and the isolation line on the
/// screen too.
fn quiesce(facts: &Facts<'static>) {
    let words = words();
    let tally = bind_admit::quiesce(
        bind_plan::TABLE,
        facts,
        words.quiesce,
        contain_xhci(),
        &mut Masters::default(),
        announce,
        record,
    );
    let _ = bind_admit::isolation_lines(
        &mut Serial,
        words.quiesce,
        &tally,
        facts.request.selected.len(),
        profile(facts),
        seen().saturating_sub(facts.functions.len()),
    );
    // P1 (owner ruling 2026-12-04): the degraded claim names each exception.
    let _ = bind_admit::exception_line(
        &mut Serial,
        bind_admit::exceptions(bind_plan::TABLE, facts),
        false,
    );
}

/// After the drivers: as-found masters left to a driver that no driver
/// claimed are decided again ([`bind_admit::recheck`]). Prints one line
/// only when there was such a function. Runs where `collect_for_boot` ran.
pub fn recheck_after_drivers() {
    let Some(facts) = facts() else {
        return;
    };
    // After `mmio::freeze` (the APs are online) no view can be mapped and
    // the stop sequences' delays are not the uniprocessor ones they assume:
    // the recheck does not run (review R2-S4).
    if mmio::frozen() {
        let _ = writeln!(Serial, "DMA QUIESCE RECHECK skipped reason=mmio-frozen");
        return;
    }
    let words = words();
    let tally = bind_admit::recheck(
        bind_plan::TABLE,
        &facts,
        words.quiesce,
        &mut Masters::default(),
        pci::claimed,
        announce,
        record,
    );
    if tally != bind_admit::Quiesced::default() {
        let _ = writeln!(
            Serial,
            "DMA QUIESCE RECHECK unclaimed={} cleared={} unresolved={}",
            tally.cleared + tally.unresolved(),
            tally.cleared,
            tally.unresolved()
        );
    }
}

// One BSP interrupt route. Only the controller selected for this
// console can use the exception. A lost or entered regime never uses it.
static TRUSTED_USB: bind_admit::ConsoleArm = bind_admit::ConsoleArm::unmanaged();

pub fn revoke_console() {
    TRUSTED_USB.revoke();
}

pub fn trust_console(at: pci::Function) -> bool {
    let Some(facts) = facts() else { return false };
    let fenced = dma::enforced()
        || crate::contain::active()
        || crate::contain::unit_up()
        || crate::contain::remapper_identity_lost();
    if !bind_admit::direct_usb(
        &facts,
        at,
        fenced,
        !fenced
            && facts.platform.ivrs == Ivrs::Valid
            && crate::amdvi_hw::contain::translation_disabled(),
    ) {
        return false;
    }
    TRUSTED_USB.issue(pci::requester(at));
    true
}

/// The planner's answer for `owner` arming `function`: asked by
/// `dma::admit` under the recording profile.
pub fn gate(function: pci::Function, owner: &str, live_domain: bool) -> Gate {
    if owner == absd_kernel::dma_policy::XHCI.owner
        && let Some(gate) = TRUSTED_USB.gate(
            pci::requester(function),
            dma::enforced()
                || crate::contain::active()
                || crate::contain::unit_up()
                || crate::contain::remapper_identity_lost(),
        )
    {
        return gate;
    }
    // The polled console has its own bounded discovery. Bind precisely
    // those functions, only on a boot without a remapper. Every device
    // still passes the common DMA seam before bus mastering.
    if owner == absd_kernel::dma_policy::XHCI.owner && crate::contain::bare_keyboard(function) {
        return Gate::Arm(bind_plan::Under::TrustedKeyboard);
    }
    if crate::storage_scan::direct_endpoint(function, owner) {
        return Gate::Arm(bind_plan::Under::TrustedStorage);
    }
    // Guided boots can select only a NIC this way. Check again at arm,
    // after disk discovery and the driver's own reset.
    if !selection_live(function) {
        return Gate::Refuse(Why::NotThisDriver);
    }
    bind_admit::consult(
        bind_plan::TABLE,
        facts().as_ref(),
        owner,
        function,
        live_domain,
    )
}

/// Prints one binding refusal with the words that would change it.
pub fn refuse_line(owner: &'static str, function: pci::Function, why: Why) {
    let _ = bind_admit::refusal_line(
        &mut Serial,
        bind_admit::driver_name(bind_plan::TABLE, owner),
        function,
        why,
        words().experimental,
    );
}

/// The function the diagnostic or no-DMA row `driver` (`i219-init`) runs
/// on: the planner's choice, refusals printed.
pub fn choose_row(driver: &'static str) -> Choice {
    choose_row_observing(driver, |_, _| {})
}

pub fn choose_row_observing(
    driver: &'static str,
    mut refused: impl FnMut(pci::Function, Why),
) -> Choice {
    if dma::enforced() {
        return Choice::Today;
    }
    bind_admit::choose_row(bind_plan::TABLE, facts().as_ref(), driver, |at, why| {
        refuse_line(driver, at, why);
        refused(at, why);
    })
}

/// Whether a `dma-contain` boot refuses to start `owner`'s driver at all
/// ([`bind_admit::contain_boot_admits`]); prints the refusal once per call.
fn contain_boot_refuses(owner: &'static str, print: bool) -> bool {
    if !crate::contain::active() {
        return false;
    }
    // Composition: every name the word takes (NVMe, xHCI and, on VT-d,
    // the I219 besides the AHCI and RTL8125), on the backend in use.
    let target = |driver: &'static str| {
        absd_kernel::dma_contain::Name::ALL
            .into_iter()
            .find(|name| name.word() == driver)
            .is_some_and(crate::contain::holds)
    };
    // D2: a driver the operator holds no target for is put to the seam's
    // contain gate for each of its functions, before its claim; the seam
    // reports its own refusal. (A boot that entered before the collection
    // has no facts here, and nothing to ask about.)
    let functions = facts().map_or(&[][..], |facts| facts.functions);
    if bind_admit::contain_boot_starts(bind_plan::TABLE, owner, functions, target, |at| {
        dma::contain_gate_admits(at, owner, print)
    }) {
        return false;
    }
    if print {
        let _ = bind_admit::contain_boot_refusal_line(
            &mut Serial,
            bind_admit::driver_name(bind_plan::TABLE, owner),
        );
    }
    true
}

/// The function `owner`'s driver may bind, asked before the driver claims
/// or touches anything; each function the planner refuses is printed. An
/// enforced boot arms only inside a live domain by its own rule; in a
/// `dma-contain` boot a driver the operator holds no target for is refused
/// here, before its claim (Codex r4 blocking 1); the AMD-Vi test boots are
/// not asked.
pub fn choose(owner: &'static str) -> Choice {
    let choice = choose_observing(owner, |_, _| {});
    if let Choice::Bind(at) = choice
        && !selection_live(at)
    {
        refuse_line(owner, at, Why::NotThisDriver);
        return Choice::Refused;
    }
    choice
}

// The closed storage profile has no manual selections. Its boot-local
// network selection must still match the live endpoint before claim or arm.
fn selection_live(at: pci::Function) -> bool {
    !crate::storage_scan::requested()
        || !words().selected().iter().any(|s| s.at == at)
        || crate::storage_scan::direct_network()
}

pub fn choose_observing(
    owner: &'static str,
    mut refused: impl FnMut(pci::Function, Why),
) -> Choice {
    if dma::enforced() {
        if contain_boot_refuses(owner, true) {
            return Choice::Refused;
        }
        return Choice::Today;
    }
    bind_admit::choose(bind_plan::TABLE, facts().as_ref(), owner, |at, why| {
        refuse_line(owner, at, why);
        refused(at, why);
    })
}

pub fn experimental() -> bool {
    words().experimental
}

/// The first function the planner binds `owner`'s driver to, silently: for
/// a driver whose own selection then reports each candidate.
pub fn bound(owner: &'static str) -> Option<pci::Function> {
    if dma::enforced() {
        return None;
    }
    match bind_admit::choose(bind_plan::TABLE, facts().as_ref(), owner, |_, _| {}) {
        Choice::Bind(function) => Some(function),
        _ => None,
    }
}

/// As [`choose`], for a driver that has already picked `function`: why
/// the planner does not bind it there, printed, or `None` when it does.
pub fn refusal(owner: &'static str, function: pci::Function) -> Option<Why> {
    if dma::enforced() {
        return contain_boot_refuses(owner, true).then_some(Why::NotContainTarget);
    }
    if owner == absd_kernel::dma_policy::XHCI.owner
        && TRUSTED_USB.probing(pci::requester(function))
        && !crate::contain::active()
        && !crate::contain::unit_up()
        && !crate::contain::remapper_identity_lost()
    {
        return None;
    }
    match gate(function, owner, false) {
        Gate::Today | Gate::Arm(_) => None,
        Gate::Refuse(why) => {
            refuse_line(owner, function, why);
            Some(why)
        }
    }
}

/// Whether the planner lets `owner`'s driver bind `function`, silently: for
/// a driver whose [`choose`] already printed each refusal. In the AMD-Vi
/// test boots (enforced, not a contain boot) the planner is not asked.
pub fn binds(owner: &'static str, function: pci::Function) -> bool {
    if crate::contain::active() {
        if crate::contain::remapper_identity_lost() {
            return bind_admit::contain_claim_admits(bind_plan::TABLE, owner, |_| None, function);
        }
        let target = |driver: &'static str| match driver {
            "ahci" => crate::amdvi_hw::contain::functions(Driver::Ahci)
                .contains(&Some(function))
                .then_some(function),
            "rtl8125" => crate::contain::named(Driver::Rtl8125),
            "nvme" => crate::contain::flash()
                .contains(&Some(function))
                .then_some(function),
            "hda" => crate::contain::named(Driver::Hda),
            _ => None,
        };
        return bind_admit::contain_claim_admits(bind_plan::TABLE, owner, target, function);
    }
    if dma::enforced() {
        return true;
    }
    !matches!(gate(function, owner, false), Gate::Refuse(_))
}

/// Whether the planner binds `owner`'s driver to `function`; prints the
/// refusal when it does not.
pub fn permit(owner: &'static str, function: pci::Function) -> bool {
    refusal(owner, function).is_none()
}
