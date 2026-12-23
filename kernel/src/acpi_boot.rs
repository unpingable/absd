//! Boot-time ACPI consumption (docs/x86-acpi-20261015/RESULT.md).
//!
//! Served boots default to strict S5. `acpi-poweroff` allows the tolerant
//! walk and `no-poweroff` disables both S5 and the fixed button.
//! Parsing is the library's (`absd_kernel::acpi`); this
//! module only supplies physical access and serial records.
//!
//! Physical access (policy in `acpi::admit`, host-tested): a range wholly
//! inside the first GiB is read through the boot identity map. A range
//! wholly above it is read through `mmio::scratch_map`, one view of two
//! 2 MiB pages that takes no mmio region slot, remapped read-only and
//! write-back for each read, and only when the Multiboot2 memory map types
//! every byte of the range reserved, ACPI reclaim or ACPI NVS. The view is
//! unmapped when the walk ends. A straddling range, one needing more than
//! two pages, or one in other memory is refused with an `ACPI ACCESS
//! REFUSED` line. This runs on the BSP before any AP start and before
//! `mmio::freeze`.
//!
//! AMD-Vi discovery (#111 increment 2): the IVRS, when listed, is read the
//! same way, validated by `absd_kernel::ivrs`, cross-checked against the
//! IOMMU's PCI function (configuration reads only) and the memory map, and
//! reported as `AMDVI` lines. Nothing is mapped, written or enabled: no
//! MMIO register is read, so the firmware's handoff state of the unit
//! (Control, Status, the live EFR) is not observed here.

use crate::mmio;
use crate::serial::{Serial, finish_output as serial_finish_output, write};
use absd_kernel::acpi::{self, Access, Memory};
use absd_kernel::acpi_s5::{self, Form, PowerPolicy, Refusal};
use absd_kernel::bind_plan;
use absd_kernel::ivrs::{self, BaseCheck, Entries, Placement, Source, Unit, Variety};
use absd_kernel::smp_plan;
use absd_kernel::survey_facts::{TAG_ACPI_NEW, TAG_ACPI_OLD, TAG_MEMORY_MAP, tags};
use core::arch::asm;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

struct Physical {
    memory_map: Option<&'static [u8]>,
    remaps: u64,
    lowest: u64,
    highest: u64,
    refusals: u64,
    /// Count refusals without printing them (the binding plan's read).
    quiet: bool,
}

impl Memory for Physical {
    fn bytes(&mut self, physical: u64, length: usize) -> Option<&[u8]> {
        let address = match acpi::admit(physical, length, self.memory_map) {
            Ok(Access::Identity) => physical,
            Ok(Access::Window {
                base,
                pages,
                offset,
            }) => match mmio::scratch_map(base, pages) {
                Ok(virt) => {
                    self.remaps += 1;
                    virt + offset
                }
                Err(error) => {
                    self.refusals += 1;
                    if !self.quiet {
                        let _ = writeln!(
                            Serial,
                            "ACPI ACCESS REFUSED address={physical:#x} length={length} reason=Map{error:?}"
                        );
                    }
                    return None;
                }
            },
            Err(error) => {
                self.refusals += 1;
                if !self.quiet {
                    let _ = writeln!(
                        Serial,
                        "ACPI ACCESS REFUSED address={physical:#x} length={length} reason={error:?}"
                    );
                }
                return None;
            }
        };
        self.lowest = self.lowest.min(physical);
        self.highest = self.highest.max(physical + length as u64);
        Some(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
    }
}

#[derive(Clone, Copy)]
struct PowerOff {
    pm1a: u16,
    pm1b: Option<u16>,
    typ_a: u8,
    typ_b: u8,
}

static ARMED: AtomicBool = AtomicBool::new(false);
static mut POWER: Option<PowerOff> = None;
static BUTTON_ARMED: AtomicBool = AtomicBool::new(false);
// Published before userspace; subsequently used only by BSP with the BKL held.
static mut BUTTON: Option<absd_kernel::power_button::Button> = None;

struct ButtonIo;
impl absd_kernel::power_button::Io for ButtonIo {
    fn read(&mut self, port: u16) -> u16 {
        inw(port)
    }
    fn write(&mut self, port: u16, value: u16) {
        outw(port, value);
    }
    fn enable_acpi(&mut self, port: u16, value: u8) {
        unsafe {
            crate::serial::outb(port, value);
        }
    }
}

/// Fixed status is sticky, so BSP scheduler polling needs no SCI unmasking
/// or interrupt routing. Never call this from an AP or inside an IRQ writer.
/// Called on every scheduler pass; `Button::pass` reads PM1 once per tick,
/// with tick-independent fallbacks while the tick is not advancing. The SCI
/// stays masked, so a press does not wake a halted CPU: with the timer
/// stalled it is seen on the first pass, among those something else causes,
/// for which a fallback (64 passes or 2^24 cycles) is due.
pub fn button_progress() {
    if !BUTTON_ARMED.load(Ordering::Acquire) {
        return;
    }
    let Some(button) = (unsafe { &mut *core::ptr::addr_of_mut!(BUTTON) }) else {
        return;
    };
    let now = crate::sched::now();
    let progress = button.pass(&mut ButtonIo, now, crate::kernel_lock::cycles());
    if progress.first {
        write("ACPI POWER BUTTON event=fixed request=halt\n");
    }
    if progress.offer {
        use absd_kernel::{kernel_log, power_button};
        kernel_log::LOG.emit(power_button::SOURCE, 5, Some(now), power_button::REQUEST, 0);
    }
    if progress.expired {
        // This terminal cause must be visible even after managed startup
        // capture ended and journal persistence is no longer available.
        crate::serial::emergency_presentation();
        write("ACPI POWER BUTTON outcome=unclean reason=lifecycle-timeout fallback=stop\n");
        crate::serial::quiet_notice("Shutdown timed out. Recent changes may be incomplete.\n");
        crate::exit_qemu(1);
    }
}

// Written only by BSP discovery before AP startup; immutable afterward.
// No borrowed table storage survives.
// Separate publication from S5: DSDT/PM1 eligibility cannot suppress reset.
static RESET_PUBLISHED: AtomicBool = AtomicBool::new(false);
static mut RESET: Result<acpi::ResetPlan, acpi::ResetError> = Err(acpi::ResetError::Disabled);

/// The boot readers' one ACPI root and one MADT. Each is over 4 KiB and the
/// readers run on the 32 KiB BSP boot stack (docs/KERNEL-STACK-FRAMES.md),
/// so they live here. A reader holds one through [`Slot`]; a nested reader
/// is refused instead of aliasing it.
static ROOT_HELD: AtomicBool = AtomicBool::new(false);
static mut ROOT: acpi::Root = acpi::Root::EMPTY;
static MADT_HELD: AtomicBool = AtomicBool::new(false);
static mut MADT: acpi::Madt = acpi::Madt::EMPTY;

/// Exclusive use of one of the statics above until dropped.
struct Slot<T: 'static> {
    held: &'static AtomicBool,
    value: *mut T,
}

impl<T> Slot<T> {
    fn take(held: &'static AtomicBool, value: *mut T) -> Option<Self> {
        held.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Slot { held, value })
    }
}

fn root_slot() -> Option<Slot<acpi::Root>> {
    Slot::take(&ROOT_HELD, core::ptr::addr_of_mut!(ROOT))
}

fn madt_slot() -> Option<Slot<acpi::Madt>> {
    Slot::take(&MADT_HELD, core::ptr::addr_of_mut!(MADT))
}

impl<T> core::ops::Deref for Slot<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `take` gave this slot sole use of the static until drop.
        unsafe { &*self.value }
    }
}

impl<T> core::ops::DerefMut for Slot<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as for `deref`.
        unsafe { &mut *self.value }
    }
}

impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        self.held.store(false, Ordering::Release);
    }
}

fn publish_reset(plan: Result<acpi::ResetPlan, acpi::ResetError>) {
    unsafe { core::ptr::write(core::ptr::addr_of_mut!(RESET), plan) };
    RESET_PUBLISHED.store(true, Ordering::Release);
}

pub fn reset_plan() -> Result<acpi::ResetPlan, acpi::ResetError> {
    if !RESET_PUBLISHED.load(Ordering::Acquire) {
        return Err(acpi::ResetError::Disabled);
    }
    unsafe { core::ptr::read(core::ptr::addr_of!(RESET)) }
}

/// What the existing SMP bring-up will assume, for the MADT cross-check.
pub struct SmpView<'a> {
    pub operator: Option<&'a mut crate::smp_operator::Request>,
    /// A kernel-only AP start is configured for this boot.
    pub active: bool,
    /// `cpu::count()`: the bring-up registers APIC IDs 1..count as APs.
    pub assumed_cpus: usize,
}

fn bsp_apic_id() -> u32 {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    if __cpuid(0).eax >= 0xb {
        let leaf = __cpuid_count(0xb, 0);
        if leaf.ebx & 0xffff != 0 {
            return leaf.edx;
        }
    }
    __cpuid(1).ebx >> 24
}

fn inw(port: u16) -> u16 {
    let value: u16;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn outw(port: u16, value: u16) {
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
    }
}

fn opt_port(port: Option<u16>) -> u64 {
    port.map_or(0, u64::from)
}

fn space(space: u8) -> &'static str {
    match space {
        acpi::SPACE_MEMORY => "memory",
        acpi::SPACE_IO => "io",
        acpi::SPACE_PCI => "pci",
        _ => "other",
    }
}

/// Reads, validates and reports the ACPI tables, and arms S5 power-off when
/// policy admits the sleep type and PM1 I/O ports. Returns
/// whether the walk reached the end (`ACPI OK`). `reset` caches a checked
/// Q35 plan from a unique validated FADT, independent of the MADT. Never panics on a table.
pub fn report(
    info: *const u8,
    total_size: usize,
    smp: SmpView<'_>,
    poweroff: PowerPolicy,
    reset: bool,
) -> bool {
    // Without a valid root and unique FADT there is no reset plan.
    if reset {
        publish_reset(Err(acpi::ResetError::Walk));
    }
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let mut tag = None;
    let mut memory_map = None;
    for (kind, bytes) in tags(block) {
        if kind == TAG_ACPI_NEW || (kind == TAG_ACPI_OLD && tag.is_none()) {
            tag = Some((kind, &bytes[8..]));
        }
        if kind == TAG_MEMORY_MAP && memory_map.is_none() {
            memory_map = Some(bytes);
        }
    }
    let Some((kind, rsdp)) = tag else {
        write("ACPI REFUSED stage=rsdp reason=NoTag\n");
        if poweroff != PowerPolicy::Halt {
            write(
                "No ACPI tables. Automatic power-off and the ACPI power button are unavailable.\n",
            );
        }
        return false;
    };
    let rsdp = match acpi::parse_rsdp(rsdp) {
        Ok(rsdp) => rsdp,
        Err(error) => {
            let _ = writeln!(Serial, "ACPI REFUSED stage=rsdp reason={error:?}");
            return false;
        }
    };
    let _ = writeln!(
        Serial,
        "ACPI RSDP tag={} revision={} rsdt={:#x} xsdt={:#x}",
        if kind == TAG_ACPI_NEW { "new" } else { "old" },
        rsdp.revision,
        rsdp.rsdt,
        rsdp.xsdt.unwrap_or(0)
    );
    let mut memory = Physical {
        memory_map,
        remaps: 0,
        lowest: u64::MAX,
        highest: 0,
        refusals: 0,
        quiet: false,
    };
    let button = !crate::contain::active() && crate::has_option(info, total_size, b"served");
    let ok = walk(&mut memory, &rsdp, smp, poweroff, reset, button);
    mmio::scratch_clear();
    let lowest = if memory.lowest == u64::MAX {
        0
    } else {
        memory.lowest
    };
    let above = if memory.highest > acpi::IDENTITY_LIMIT {
        "yes"
    } else {
        "no"
    };
    let _ = writeln!(
        Serial,
        "ACPI LOCATION lowest={lowest:#x} highest={:#x} above-first-gib={above} mmio-slots=0 scratch-pages={} scratch-remaps={} access-refusals={}",
        memory.highest,
        mmio::SCRATCH_PAGES,
        memory.remaps,
        memory.refusals
    );
    if ok {
        write("ACPI OK\n");
    }
    ok
}

/// The table facts the binding plan needs (src/bind_plan_boot.rs), read
/// through the same admitted physical access as `report` and printing
/// nothing. Reads only: tables in memory are parsed, no port is read, no
/// register is touched or armed. DMAR is parsed for the planner's VT-d
/// precheck. HPET is noted by signature.
pub fn plan_tables(info: *const u8, total_size: usize, platform: &mut bind_plan::Platform) {
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let mut tag = None;
    let mut memory_map = None;
    for (kind, bytes) in tags(block) {
        if kind == TAG_ACPI_NEW || (kind == TAG_ACPI_OLD && tag.is_none()) {
            tag = Some(&bytes[8..]);
        }
        if kind == TAG_MEMORY_MAP && memory_map.is_none() {
            memory_map = Some(bytes);
        }
    }
    let Some(rsdp) = tag else {
        platform.acpi = bind_plan::Acpi::NoRsdp;
        return;
    };
    platform.acpi = bind_plan::Acpi::Refused;
    let Ok(rsdp) = acpi::parse_rsdp(rsdp) else {
        return;
    };
    let mut memory = Physical {
        memory_map,
        remaps: 0,
        lowest: u64::MAX,
        highest: 0,
        refusals: 0,
        quiet: true,
    };
    if let Some(mut root) = root_slot()
        && acpi::read_root_into(&mut memory, &rsdp, &mut root).is_ok()
    {
        // An unreadable signature could hide the remapping table.
        if root.entries().iter().all(|entry| entry.signature != [0; 4]) {
            platform.acpi = bind_plan::Acpi::Read;
        }
        plan_root(&mut memory, &root, platform);
    }
    mmio::scratch_clear();
}

fn plan_root(memory: &mut Physical, root: &acpi::Root, platform: &mut bind_plan::Platform) {
    let listed = |signature: &[u8; 4]| {
        root.entries()
            .iter()
            .any(|entry| &entry.signature == signature)
    };
    platform.dmar = listed(b"DMAR");
    let memory_map = memory.memory_map;
    if platform.dmar
        && !listed(b"IVRS")
        && let Ok(address) = root.find(b"DMAR")
        && let Ok((_, bytes)) = acpi::read_table(memory, address, Some(b"DMAR"))
    {
        platform.dmar_valid = parse_dmar_for_containment(bytes, memory_map).is_ok();
    }
    platform.hpet = listed(b"HPET");
    platform.ivrs = match root.find(b"IVRS") {
        Err(acpi::Error::Missing) => bind_plan::Ivrs::Absent,
        Err(_) => bind_plan::Ivrs::Invalid,
        Ok(address) => match acpi::read_table(memory, address, Some(b"IVRS")) {
            Ok((_, bytes)) => {
                let unit = unsafe { &mut *core::ptr::addr_of_mut!(UNIT) };
                let scratch = unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) };
                if ivrs::parse(bytes, unit, scratch).is_ok() {
                    unsafe { *core::ptr::addr_of_mut!(PLANNED_UNIT) = true };
                    bind_plan::Ivrs::Valid
                } else {
                    bind_plan::Ivrs::Invalid
                }
            }
            Err(_) => bind_plan::Ivrs::Invalid,
        },
    };
    if let Some(mut madt) = madt_slot()
        && root
            .find(b"APIC")
            .and_then(|address| acpi::read_table(memory, address, Some(b"APIC")))
            .and_then(|(_, bytes)| acpi::parse_madt_into(bytes, &mut madt))
            .is_ok()
    {
        platform.cpus = Some(madt.enabled().min(usize::from(u16::MAX)) as u16);
        platform.ioapics = Some(madt.ioapics().len().min(usize::from(u8::MAX)) as u8);
    }
    platform.i8042 = root
        .find(b"FACP")
        .and_then(|address| acpi::read_table(memory, address, Some(b"FACP")))
        .ok()
        .and_then(|(_, bytes)| {
            platform.legacy_fadt = acpi::parse_fadt(bytes).is_ok_and(|f| f.revision == 1);
            acpi::fadt_boot_architecture(bytes)
        })
        .map(|flags| flags & acpi::IAPC_8042 != 0);
}

fn walk(
    memory: &mut Physical,
    rsdp: &acpi::Rsdp,
    smp: SmpView<'_>,
    poweroff: PowerPolicy,
    reset: bool,
    button: bool,
) -> bool {
    let Some(mut root) = root_slot() else {
        write("ACPI REFUSED stage=root reason=busy\n");
        return false;
    };
    if let Err(error) = acpi::read_root_into(memory, rsdp, &mut root) {
        let _ = writeln!(Serial, "ACPI REFUSED stage=root reason={error:?}");
        return false;
    }
    let root = &*root;
    let _ = writeln!(
        Serial,
        "ACPI ROOT kind={} address={:#x} tables={}",
        if root.xsdt { "XSDT" } else { "RSDT" },
        root.address,
        root.count
    );
    for entry in root.entries() {
        let sig = core::str::from_utf8(&entry.signature).unwrap_or("????");
        match entry.header {
            Ok(header) => {
                let _ = writeln!(
                    Serial,
                    "ACPI TABLE sig={sig} address={:#x} length={} revision={}",
                    entry.address, header.length, header.revision
                );
            }
            Err(error) => {
                let _ = writeln!(
                    Serial,
                    "ACPI TABLE REFUSED sig={sig} address={:#x} reason={error:?}",
                    entry.address
                );
            }
        }
    }
    amdvi(memory, root);
    vtd(memory, root);
    if crate::contain::active() {
        keep_contain_tables(memory, root);
    }
    let madt_ok = madt(memory, root, smp);
    let fadt = match root
        .find(b"FACP")
        .and_then(|address| acpi::read_table(memory, address, Some(b"FACP")))
        .and_then(|(_, bytes)| acpi::parse_fadt(bytes))
    {
        Ok(fadt) => fadt,
        Err(error) => {
            let _ = writeln!(Serial, "ACPI REFUSED stage=fadt reason={error:?}");
            return false;
        }
    };
    let ports = acpi::pm1_ports(&fadt);
    // Keep the diagnostic port read opt-in. Default button I/O waits for S5.
    let sci_en = match ports {
        Ok((pm1a, _)) if poweroff == PowerPolicy::AllowTolerant => {
            if inw(pm1a) & 1 != 0 {
                "1"
            } else {
                "0"
            }
        }
        _ => "unread",
    };
    let _ = writeln!(
        Serial,
        "ACPI FADT revision={} length={} flags={:#x} sci={} pm1a-cnt={:#x} pm1b-cnt={:#x} pm1-cnt-len={} sci-en={} hw-reduced={} smi-cmd={:#x}",
        fadt.revision,
        fadt.length,
        fadt.flags,
        fadt.sci,
        fadt.pm1a_cnt,
        fadt.pm1b_cnt,
        fadt.pm1_cnt_len,
        sci_en,
        u8::from(fadt.flags & acpi::FADT_HW_REDUCED != 0),
        fadt.smi_cmd
    );
    match fadt.reset {
        Some((gas, value)) => {
            let _ = writeln!(
                Serial,
                "ACPI FADT RESET supported={} space={} address={:#x} width={} value={:#04x} machine-reset-port={} machine-reset-value={}",
                u8::from(fadt.flags & acpi::FADT_RESET_REG_SUP != 0),
                space(gas.space),
                gas.address,
                gas.width,
                value,
                // `machine_reset` writes 0x02 then 0x06 to I/O port 0xcf9.
                if gas.space == acpi::SPACE_IO && gas.address == 0xcf9 {
                    "same"
                } else {
                    "different"
                },
                if value == 0x06 { "same" } else { "different" }
            );
        }
        None => write("ACPI FADT RESET absent (table too short)\n"),
    }
    let s5 = s5(memory, &fadt, root);
    match (ports, s5) {
        (Ok((pm1a, pm1b)), Some(found)) => {
            let (typ_a, typ_b) = found.types;
            let _ = writeln!(
                Serial,
                "ACPI S5 slp-typa={typ_a} slp-typb={typ_b} pm1a={:#x} pm1b={:#x}",
                pm1a,
                opt_port(pm1b)
            );
            if poweroff.allows(found.form) {
                unsafe {
                    core::ptr::write(
                        core::ptr::addr_of_mut!(POWER),
                        Some(PowerOff {
                            pm1a,
                            pm1b,
                            typ_a,
                            typ_b,
                        }),
                    );
                }
                ARMED.store(true, Ordering::Release);
                write("ACPI POWEROFF ARMED\n");
            }
        }
        (Err(error), _) => {
            let _ = writeln!(Serial, "ACPI S5 REFUSED reason=Pm1{error:?} fallback=halt");
        }
        (Ok(_), None) => {}
    }
    if poweroff != PowerPolicy::Halt && !ARMED.load(Ordering::Acquire) {
        write("ACPI POWEROFF REFUSED fallback=halt\n");
        write(
            "Automatic power-off unavailable. Wait for the shutdown result before switching off.\n",
        );
    }
    if button && ARMED.load(Ordering::Acquire) {
        match absd_kernel::power_button::Button::arm(&fadt, &mut ButtonIo) {
            Ok(button) => {
                unsafe {
                    *core::ptr::addr_of_mut!(BUTTON) = Some(button);
                }
                BUTTON_ARMED.store(true, Ordering::Release);
                write("ACPI POWER BUTTON ARMED mechanism=fixed delivery=bsp-poll\n");
            }
            Err(error) => {
                let _ = writeln!(Serial, "ACPI POWER BUTTON REFUSED reason={error:?}");
                write(match error {
                    absd_kernel::power_button::Error::ControlMethod => {
                        "This firmware requires a control method for the power button. Use shutdown instead.\n"
                    }
                    _ => "The power button could not be armed. Use shutdown instead.\n",
                });
            }
        }
    }
    if reset {
        let plan = acpi::qemu_reset_plan(true, Some(&fadt));
        match plan {
            Ok(_) => write("ACPI RESET ARMED profile=q35-byte-io port=0xcf9 value=0x0f\n"),
            Err(error) => {
                let _ = writeln!(
                    Serial,
                    "ACPI RESET REFUSED reason={error:?} fallback=checked-chipset-or-halt"
                );
            }
        }
        publish_reset(plan);
    }
    madt_ok
}

/// Read the one checked DMAR for the closed VT-d boot. The returned value
/// owns its bounded parsed records; no pointer into the remapped view escapes.
#[cfg(any(test, feature = "contain-qemu-fixture"))]
pub fn dmar(info: *const u8, total_size: usize) -> Result<absd_kernel::vtd::Dmar, &'static str> {
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let mut rsdp_bytes = None;
    let mut memory_map = None;
    for (kind, bytes) in tags(block) {
        if kind == TAG_ACPI_NEW || (kind == TAG_ACPI_OLD && rsdp_bytes.is_none()) {
            rsdp_bytes = bytes.get(8..);
        }
        if kind == TAG_MEMORY_MAP && memory_map.is_none() {
            memory_map = Some(bytes);
        }
    }
    let result = (|| {
        let rsdp = acpi::parse_rsdp(rsdp_bytes.ok_or("rsdp-tag")?).map_err(|_| "rsdp")?;
        let mut memory = Physical {
            memory_map,
            remaps: 0,
            lowest: u64::MAX,
            highest: 0,
            refusals: 0,
            quiet: false,
        };
        let mut root = root_slot().ok_or("root-busy")?;
        acpi::read_root_into(&mut memory, &rsdp, &mut root).map_err(|_| "root")?;
        let address = root.find(b"DMAR").map_err(|_| "dmar-unique")?;
        let (_, bytes) =
            acpi::read_table(&mut memory, address, Some(b"DMAR")).map_err(|_| "dmar-table")?;
        absd_kernel::vtd::parse_dmar(bytes).map_err(|_| "dmar-unsupported")
    })();
    mmio::scratch_clear();
    result
}

fn s5(memory: &mut Physical, fadt: &acpi::Fadt, root: &acpi::Root) -> Option<acpi_s5::Found> {
    let Some(address) = fadt.dsdt_address() else {
        write("ACPI S5 REFUSED reason=DsdtAddress fallback=halt\n");
        return None;
    };
    let dsdt = match acpi::read_table(memory, address, Some(b"DSDT")) {
        Ok((header, bytes)) => {
            let _ = writeln!(
                Serial,
                "ACPI DSDT address={address:#x} length={} revision={}",
                header.length, header.revision
            );
            bytes
        }
        Err(error) => {
            let _ = writeln!(Serial, "ACPI S5 REFUSED reason=Dsdt{error:?} fallback=halt");
            return None;
        }
    };
    let mut decision = acpi_s5::Decision::new(dsdt);
    // Every validated SSDT the root lists is read. When the DSDT holds no
    // definition they are searched and must agree; when it does, they are
    // read only for a Method named _S5_, which refuses either way.
    let (mut scanned, mut refused) = (0, 0);
    for entry in root.entries() {
        if &entry.signature != b"SSDT" {
            continue;
        }
        match acpi::read_table(memory, entry.address, Some(b"SSDT")) {
            Ok((_, bytes)) => {
                decision.ssdt(bytes);
                scanned += 1;
            }
            Err(_) => refused += 1,
        }
    }
    // Printed as before: only when the answer came from the SSDTs.
    if decision.searching() {
        let _ = writeln!(Serial, "ACPI S5 SSDT scanned={scanned} refused={refused}");
    }
    match decision.finish() {
        Ok(found) => {
            s5_found(found);
            Some(found)
        }
        Err(refusal) => {
            s5_refused(refusal);
            None
        }
    }
}

fn s5_found(found: acpi_s5::Found) {
    match found.form {
        // The line every DSDT accepted before S5-as-found still prints.
        Form::Strict => write(
            "ACPI S5 IDENTITY observation=root-name-termlist decision=accept outcome=sleep-types\n",
        ),
        Form::RootTerm if found.table == 0 => write(
            "ACPI S5 IDENTITY observation=root-name-term table=DSDT decision=accept outcome=sleep-types\n",
        ),
        Form::RootTerm => {
            let _ = writeln!(
                Serial,
                "ACPI S5 IDENTITY observation=root-name-term table=SSDT ssdt-index={} decision=accept outcome=sleep-types",
                found.table
            );
        }
    }
}

fn s5_refused(refusal: Refusal) {
    match refusal {
        Refusal::Unestablished {
            opcode,
            stop,
            at,
            types,
        } => {
            let _ = writeln!(
                Serial,
                "ACPI S5 REFUSED reason=Unestablished walk-stop-opcode=0x{opcode:x} walk-stop-offset=0x{stop:x} candidate-offset=0x{at:x} candidate-slp-typa={} candidate-slp-typb={} observation=position-not-established decision=refuse outcome=unarmed fallback=halt",
                types.0, types.1
            );
        }
        refusal => {
            let _ = writeln!(
                Serial,
                "ACPI S5 REFUSED reason={refusal:?} observation=unsupported-dsdt decision=refuse outcome=unarmed fallback=halt"
            );
        }
    }
}

fn madt(memory: &mut Physical, root: &acpi::Root, mut smp: SmpView<'_>) -> bool {
    let Some(mut madt) = madt_slot() else {
        write("ACPI REFUSED stage=madt reason=busy\n");
        return false;
    };
    if let Err(error) = root
        .find(b"APIC")
        .and_then(|address| acpi::read_table(memory, address, Some(b"APIC")))
        .and_then(|(_, bytes)| acpi::parse_madt_into(bytes, &mut madt))
    {
        let _ = writeln!(Serial, "ACPI REFUSED stage=madt reason={error:?}");
        return false;
    }
    let madt = &*madt;
    // An operator boot starts the processors the MADT lists, as found
    // (docs/modern-smp/MADT-AS-FOUND.md): the BSP plus the lowest startable
    // xAPIC IDs, exactly the requested count, or it refuses.
    let mut selected = false;
    if let Some(request) = smp.operator.as_mut() {
        if core::arch::x86_64::__cpuid(1).edx & (1 << 9) == 0 {
            request.plan = Err("No local APIC");
            return false;
        }
        let (low, high): (u32, u32);
        unsafe {
            asm!("rdmsr", in("ecx") 0x1bu32, out("eax") low, out("edx") high, options(nomem, nostack));
        }
        let msr = (u64::from(high) << 32) | u64::from(low);
        let msr_base = msr & 0x000f_ffff_ffff_f000;
        let bsp = bsp_apic_id();
        let plan = if request.automatic {
            match absd_kernel::operator_policy::automatic_plan(madt.cpus(), bsp) {
                Ok(plan) => Ok(plan),
                Err(reason) => {
                    request.plan = Err(reason);
                    return true;
                }
            }
        } else {
            smp_plan::plan(madt.cpus(), bsp, request.count, crate::cpu::MAX_CPUS)
        };
        let count = plan.as_ref().map_or(request.count, |p| p.apic().len());
        // The shape the fixed policy accepted keeps its exact output.
        let exact = absd_kernel::operator_policy::topology(
            madt.cpus(),
            bsp,
            madt.lapic_address,
            msr_base,
            count,
        )
        .is_ok();
        if msr & (1 << 11) == 0
            || msr & (1 << 10) != 0
            || madt.lapic_address != msr_base
            || madt.lapic_address == 0
            || plan.is_err()
        {
            request.plan = Err("Unsupported processor topology or local APIC");
            if request.automatic {
                return true;
            }
            if let Err(reason) = plan {
                let census = smp_plan::census(madt.cpus());
                let _ = writeln!(
                    Serial,
                    "SMP CPUS REFUSED reason={reason:?} requested={count} bsp-apic={bsp} found={} enabled={} online-capable={} startable={} skipped-x2apic={} paired={}",
                    census.found,
                    census.enabled,
                    census.online_capable,
                    census.startable,
                    census.skipped_x2apic,
                    madt.pairs
                );
            }
            write("SMP OPERATOR REFUSED reason=topology\n");
            return false;
        }
        let Ok(plan) = plan else { return false };
        request.plan = Ok(plan);
        smp.assumed_cpus = count;
        smp.active = true;
        if !exact {
            selected = true;
            let _ = writeln!(
                Serial,
                "SMP CPUS found={} enabled={} online-capable={} startable={} selected={count} unstarted={} skipped-x2apic={} paired={}",
                plan.census.found,
                plan.census.enabled,
                plan.census.online_capable,
                plan.census.startable,
                plan.unstarted(),
                plan.census.skipped_x2apic,
                madt.pairs
            );
        }
        let _ = write!(Serial, "SMP OPERATOR TOPOLOGY enabled={count} ids={bsp}");
        for id in &plan.apic()[1..] {
            let _ = write!(Serial, ",{id}");
        }
        let _ = writeln!(Serial, " bsp={bsp} lapic=matched");
    }
    for cpu in madt.cpus() {
        let _ = writeln!(
            Serial,
            "ACPI MADT CPU kind={} uid={} apic={} enabled={} online-capable={}",
            match cpu.kind {
                acpi::CpuKind::Xapic => "xapic",
                acpi::CpuKind::X2apic => "x2apic",
            },
            cpu.uid,
            cpu.apic,
            u8::from(cpu.enabled()),
            u8::from(cpu.online_capable())
        );
    }
    for io in madt.ioapics() {
        let _ = writeln!(
            Serial,
            "ACPI MADT IOAPIC id={} address={:#x} gsi-base={}",
            io.id, io.address, io.gsi_base
        );
    }
    for iso in madt.isos() {
        let _ = writeln!(
            Serial,
            "ACPI MADT ISO bus={} irq={} gsi={} flags={:#06x}",
            iso.bus, iso.source, iso.gsi, iso.flags
        );
    }
    let enabled = madt.enabled();
    let _ = writeln!(
        Serial,
        "ACPI MADT cpus={} online-capable={} disabled={} ioapics={} isos={} other={} lapic={:#x} pcat-compat={}",
        enabled,
        madt.online_capable(),
        madt.cpus().len() - enabled - madt.online_capable(),
        madt.ioapics().len(),
        madt.isos().len(),
        madt.other,
        madt.lapic_address,
        madt.flags & 1
    );
    // Outside an operator boot the bring-up does not consult the MADT: it
    // addresses APIC IDs 1..assumed (the identity table). Disclose whether
    // the firmware agrees; change nothing.
    let bsp = bsp_apic_id();
    let bsp_listed = madt.has_apic(bsp);
    // The unconfigured AP table has a two-entry test default. No AP
    // plan exists here, so report only the firmware count and active BSP.
    if !smp.active {
        let _ = writeln!(
            Serial,
            "ACPI MADT SMP-CHECK bsp-apic={bsp} bsp-listed={} bringup=inactive madt-cpus={enabled} result=not-compared",
            if bsp_listed { "yes" } else { "no" }
        );
        return true;
    }
    let ids_listed = if let Some(plan) = smp.operator.and_then(|r| r.plan.ok()) {
        plan.apic().iter().all(|id| madt.has_apic(u32::from(*id)))
    } else {
        (1..smp.assumed_cpus)
            .all(|index| madt.has_apic(u32::from(crate::cpu::apic_id(index as u8))))
    };
    let result = if bsp_listed && ids_listed && enabled == smp.assumed_cpus {
        "match"
    } else if selected && bsp_listed && ids_listed {
        // An operator plan that starts a subset of what the table lists.
        "selected"
    } else {
        "MISMATCH"
    };
    let _ = writeln!(
        Serial,
        "ACPI MADT SMP-CHECK bsp-apic={bsp} bsp-listed={} bringup=kernel-only-ap assumed-cpus={} assumed-ids-listed={} madt-cpus={enabled} result={result}",
        if bsp_listed { "yes" } else { "no" },
        smp.assumed_cpus,
        if ids_listed { "yes" } else { "no" },
    );
    true
}

/// Whether an S5 request would be attempted: `acpi-poweroff` was on the boot
/// line and the FADT, PM1 and `_S5` values parsed.
pub fn poweroff_armed() -> bool {
    ARMED.load(Ordering::Acquire)
}

/// Enters S5 when `acpi-poweroff` armed it; returns only if the machine is
/// still running afterwards, having said so, so the caller's default end
/// (debug-exit, else halt) follows. The terminal callback runs once after
/// the serial verdict drains and before any sleep-control writes.
pub fn poweroff_if_armed(before_sleep: impl FnOnce()) {
    if !ARMED.load(Ordering::Acquire) {
        return;
    }
    let Some(power) = (unsafe { core::ptr::read(core::ptr::addr_of!(POWER)) }) else {
        return;
    };
    unsafe { asm!("cli", options(nomem, nostack)) };
    let _ = writeln!(
        Serial,
        "ACPI S5 POWEROFF pm1a={:#x} slp-typa={} pm1b={:#x} slp-typb={}",
        power.pm1a,
        power.typ_a,
        opt_port(power.pm1b),
        power.typ_b
    );
    serial_finish_output();
    // Let the UART drain its FIFO and shift register, within the ending's
    // serial budget (orderly: about 0.1 s in total).
    crate::serial::settle_line();
    before_sleep();
    // SLP_TYP first, then SLP_TYP|SLP_EN, to PM1a and then PM1b, as ACPICA
    // does; every other bit of each register is preserved.
    let a = inw(power.pm1a);
    let b = power.pm1b.map(inw);
    // Interrupts are off, so the library (built with a red zone) is safe.
    outw(power.pm1a, acpi::pm1_sleep_value(a, power.typ_a, false));
    if let (Some(port), Some(b)) = (power.pm1b, b) {
        outw(port, acpi::pm1_sleep_value(b, power.typ_b, false));
    }
    outw(power.pm1a, acpi::pm1_sleep_value(a, power.typ_a, true));
    if let (Some(port), Some(b)) = (power.pm1b, b) {
        outw(port, acpi::pm1_sleep_value(b, power.typ_b, true));
    }
    for _ in 0..10_000_000 {
        core::hint::spin_loop();
    }
    write("ACPI S5 POWEROFF FAILED fallback=halt\n");
}

// The parsed unit is ~1.5 KiB: kept off the 32 KiB bootstrap stack.
static mut UNIT: Unit = Unit::EMPTY;
/// Set when the binding planner's collection parsed a valid IVRS into
/// [`UNIT`].
static mut PLANNED_UNIT: bool = false;

/// The IVRS unit the planner's collection parsed, for the containment
/// operator's read-only checks (`contain::containable`). Nothing was
/// enabled to get it.
pub fn planned_unit() -> Option<&'static Unit> {
    unsafe { *core::ptr::addr_of!(PLANNED_UNIT) }.then(|| unsafe { &*core::ptr::addr_of!(UNIT) })
}
/// The planner's IVHD control function with a fresh, matching PCI identity.
pub fn planned_iommu_function() -> Option<crate::pci::Function> {
    let unit = planned_unit()?;
    if crate::storage_scan::requested() {
        unit.storage_control_function(crate::pci::read32)
    } else {
        unit.verified_pci_function(crate::pci::read32)
    }
}

static mut SCRATCH: Entries = Entries::EMPTY;
/// Set when discovery reached its `AMDVI RESULT` line (structurally valid,
/// PCI and memory-map cross-checks passed); read by increment 3's
/// enforce-test boot (src/amdvi_hw.rs). Nothing else reads it.
static mut DISCOVERED: Option<Discovered> = None;

static mut MCFG: Option<absd_kernel::mcfg::Regions> = None;

/// What the `dma-contain` path needs later: MCFG. No output, and only in that boot.
fn keep_contain_tables(memory: &mut Physical, root: &acpi::Root) {
    let Ok(address) = root.find(b"MCFG") else {
        return;
    };
    if let Ok((_, bytes)) = acpi::read_table(memory, address, Some(b"MCFG"))
        && let Ok(regions) = absd_kernel::mcfg::parse(bytes)
    {
        unsafe { *core::ptr::addr_of_mut!(MCFG) = Some(regions) };
    }
}

/// A function's ECAM configuration page, when MCFG describes it.
pub fn config_page(bus: u8, device: u8, function: u8) -> Option<u64> {
    unsafe { *core::ptr::addr_of!(MCFG) }?.config_page(bus, device, function)
}

/// Each ECAM span MCFG describes, when this boot kept the table.
pub fn ecam_spans(visit: &mut dyn FnMut(u64, u64)) {
    if let Some(regions) = unsafe { *core::ptr::addr_of!(MCFG) } {
        for (start, end) in regions.spans() {
            visit(start, end);
        }
    }
}

/// What discovery established, for the enforce-test boot.
#[derive(Clone, Copy)]
pub struct Discovered {
    pub validation: ivrs::Validation,
    /// The capability header as read in the PCI cross-check.
    pub cap_header: u32,
}

/// The discovered unit, when discovery reached its result line.
pub fn discovered() -> Option<(&'static Unit, Discovered)> {
    let found = unsafe { *core::ptr::addr_of!(DISCOVERED) }?;
    Some((unsafe { &*core::ptr::addr_of!(UNIT) }, found))
}

fn bdf(id: u16) -> (u16, u16, u16) {
    (id >> 8, (id >> 3) & 0x1f, id & 7)
}

struct Id(u16);

impl core::fmt::Display for Id {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (bus, device, function) = bdf(self.0);
        write!(f, "{bus:02x}:{device:02x}.{function}")
    }
}

fn text(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    match core::str::from_utf8(&bytes[..end]) {
        Ok(text) if text.bytes().all(|b| b.is_ascii_graphic()) => text,
        _ => "?",
    }
}

/// Discovery only (#111 increment 2): find, validate and report the one
/// AMD-Vi unit, or the precise refusal. Enables nothing.
///
/// A structurally valid table is reported with every deviation the parser
/// found in its validated subset, cross-checked against PCI and the memory
/// map, and summarised by one `AMDVI RESULT` line that carries the scope as
/// separate properties: structure, deviations, how many fields were
/// validated and carried unvalidated, and DMA admission, which increment 2
/// never establishes.
fn amdvi(memory: &mut Physical, root: &acpi::Root) {
    let address = match root.find(b"IVRS") {
        Ok(address) => address,
        Err(acpi::Error::Missing) => {
            write("AMDVI NONE reason=no-ivrs\n");
            return;
        }
        Err(error) => {
            let _ = writeln!(
                Serial,
                "AMDVI REFUSED class={} reason=table-{error:?}",
                table_class(error)
            );
            return;
        }
    };
    let bytes = match acpi::read_table(memory, address, Some(b"IVRS")) {
        Ok((_, bytes)) => bytes,
        Err(error) => {
            let _ = writeln!(
                Serial,
                "AMDVI REFUSED class={} reason=table-{error:?} address={address:#x}",
                table_class(error)
            );
            return;
        }
    };
    let unit = unsafe { &mut *core::ptr::addr_of_mut!(UNIT) };
    let scratch = unsafe { &mut *core::ptr::addr_of_mut!(SCRATCH) };
    let ivinfo = if bytes.len() >= ivrs::HEADER_BYTES {
        u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]])
    } else {
        0
    };
    let _ = writeln!(
        Serial,
        "AMDVI IVRS address={address:#x} length={} revision={} ivinfo={ivinfo:#010x} efrsup={} preboot-dma-protection={}",
        bytes.len(),
        bytes.get(8).copied().unwrap_or(0),
        ivinfo & ivrs::IVINFO_EFR_SUP,
        (ivinfo & ivrs::IVINFO_DMA_REMAP) >> 1
    );
    let validation = match ivrs::parse(bytes, unit, scratch) {
        Ok(validation) => validation,
        Err(error) => {
            report_refusal(&error);
            return;
        }
    };
    report_unit(unit);
    for finding in unit.findings.items() {
        let _ = writeln!(
            Serial,
            "AMDVI DEVIATION block={} offset={:#x} field={} rule={} {}",
            Block(finding.block),
            finding.offset,
            finding.field.name(),
            finding.field.rule(),
            finding.detail
        );
    }
    let window = unit.window();
    let (base_check, cap_header) = match pci_cross_check(unit) {
        Ok(check) => check,
        Err(reason) => {
            let _ = writeln!(
                Serial,
                "AMDVI REFUSED class={} reason=pci-{reason}",
                pci_refusal_class(reason)
            );
            return;
        }
    };
    let rows = memory.memory_map.map(acpi::memory_map_entries);
    let placement = match rows {
        None => {
            write("AMDVI REFUSED class=unsupported reason=no-memory-map\n");
            return;
        }
        Some(rows) => ivrs::placement(unit.base, window, rows),
    };
    match placement {
        Ok(placement) => {
            let _ = writeln!(
                Serial,
                "AMDVI MEMORY base={:#x} window={window:#x} map={}",
                unit.base,
                match placement {
                    Placement::Reserved => "reserved",
                    Placement::Unlisted => "unlisted",
                }
            );
        }
        Err(kind) => {
            let _ = writeln!(
                Serial,
                "AMDVI REFUSED class=mismatch reason=base-in-memory base={:#x} window={window:#x} row-type={kind}",
                unit.base
            );
            return;
        }
    }
    report_handoff();
    let _ = writeln!(
        Serial,
        "AMDVI RESULT devid={} base={:#x} pci-base={} structure=valid deviations={} validated-fields={} unvalidated-fields={} dma-admission={} preboot-dma=uncontained",
        Id(unit.devid),
        unit.base,
        match base_check {
            BaseCheck::Matched => "matched",
            BaseCheck::Unverified => "unverified-enable-0",
        },
        validation.deviations,
        validation.validated.len(),
        validation.unvalidated.len(),
        validation.dma_admission.name()
    );
    unsafe {
        *core::ptr::addr_of_mut!(DISCOVERED) = Some(Discovered {
            validation,
            cap_header,
        })
    };
}

static mut DMAR: absd_kernel::dmar::Table = absd_kernel::dmar::Table::EMPTY;
/// Set once the DMAR parsed in full: the boot memory map tag it was read
/// beside (address, length), for a later [`dmar_plan`].
static mut DMAR_PARSED: Option<(usize, usize)> = None;

/// Which remapping tables the ACPI root lists: (IVRS, DMAR). Reads the RSDP
/// and the root table only, prints nothing and changes nothing; `None` when
/// the root cannot be read. A `dma-contain` boot asks this once, before
/// [`report`], to choose its backend (`vtd::select::backend`).
pub fn remapping_tables(info: *const u8, total_size: usize) -> Option<(bool, bool)> {
    with_boot_root(info, total_size, |_, root| {
        let listed = |signature: &[u8; 4]| {
            root.entries()
                .iter()
                .any(|entry| &entry.signature == signature)
        };
        Some((listed(b"IVRS"), listed(b"DMAR")))
    })
}

pub fn installer_pm_port(info: *const u8, total_size: usize) -> Option<u16> {
    with_boot_root(info, total_size, |memory, root| {
        let address = root.find(b"FACP").ok()?;
        let (_, table) = acpi::read_table(memory, address, Some(b"FACP")).ok()?;
        acpi::pm_timer_port(table)
    })
}

fn with_boot_root<T>(
    info: *const u8,
    total_size: usize,
    read: impl FnOnce(&mut Physical, &acpi::Root) -> Option<T>,
) -> Option<T> {
    let block = unsafe { core::slice::from_raw_parts(info, total_size) };
    let mut rsdp_bytes = None;
    let mut memory_map = None;
    for (kind, bytes) in tags(block) {
        if kind == TAG_ACPI_NEW || (kind == TAG_ACPI_OLD && rsdp_bytes.is_none()) {
            rsdp_bytes = bytes.get(8..);
        }
        if kind == TAG_MEMORY_MAP && memory_map.is_none() {
            memory_map = Some(bytes);
        }
    }
    let result = (|| {
        let rsdp = acpi::parse_rsdp(rsdp_bytes?).ok()?;
        let mut memory = Physical {
            memory_map,
            remaps: 0,
            lowest: u64::MAX,
            highest: 0,
            refusals: 0,
            quiet: false,
        };
        let mut root = root_slot()?;
        acpi::read_root_into(&mut memory, &rsdp, &mut root).ok()?;
        read(&mut memory, &root)
    })();
    mmio::scratch_clear();
    result
}

/// The parsed DMAR of this boot's [`report`] and the `dma-contain` plan for
/// `targets` (`vtd::select::plan`: unit selection, graphics unit, reserved
/// regions). Configuration reads only. The refusal is the word to print.
pub fn dmar_plan(
    targets: &[absd_kernel::dmar::Bdf],
    keyboard: Option<absd_kernel::dmar::Bdf>,
) -> Result<
    (
        &'static absd_kernel::dmar::Table,
        absd_kernel::vtd::select::Plan,
    ),
    PlanRefused,
> {
    let Some((address, length)) = (unsafe { *core::ptr::addr_of!(DMAR_PARSED) }) else {
        return Err(PlanRefused::NoTable);
    };
    let table = unsafe { &*core::ptr::addr_of!(DMAR) };
    let facts = DmarFacts {
        memory_map: (length != 0)
            .then(|| unsafe { core::slice::from_raw_parts(address as *const u8, length) }),
    };
    match keyboard {
        Some(at) => absd_kernel::vtd::select::console_plan(table, &facts, targets, at),
        None => absd_kernel::vtd::select::plan(table, &facts, targets),
    }
    .map(|plan| (table, plan))
    .map_err(PlanRefused::Plan)
}

/// Why [`dmar_plan`] gave no plan.
#[derive(Clone, Copy)]
pub enum PlanRefused {
    NoTable,
    Plan(absd_kernel::vtd::select::Refusal),
}

impl PlanRefused {
    pub fn word(&self) -> &'static str {
        match self {
            PlanRefused::NoTable => "no-usable-dmar",
            PlanRefused::Plan(refusal) => refusal.word(),
        }
    }
}

impl core::fmt::Display for PlanRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            PlanRefused::NoTable => f.write_str(self.word()),
            PlanRefused::Plan(refusal) => absd_kernel::vtd::select::Line(refusal).fmt(f),
        }
    }
}

/// What an inherited bus master gets before the units of `plan` come up
/// (`vtd::select::inherited`). Configuration reads only.
pub fn dmar_inherited(
    plan: &absd_kernel::vtd::select::Plan,
    function: absd_kernel::dmar::Bdf,
) -> Result<absd_kernel::vtd::select::Inherited, absd_kernel::vtd::select::Refusal> {
    let table = unsafe { &*core::ptr::addr_of!(DMAR) };
    let facts = DmarFacts { memory_map: None };
    absd_kernel::vtd::select::inherited(plan, table, &facts, function)
}

/// The processor's physical address width: CPUID 80000008h EAX[7:0] where
/// the leaf exists, else 36 bits (the width before that leaf existed).
pub(crate) fn cpu_physical_bits() -> u8 {
    let highest = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    if highest >= 0x8000_0008 {
        core::arch::x86_64::__cpuid(0x8000_0008).eax as u8
    } else {
        36
    }
}

/// The facts `vtd::select` asks of the machine: configuration reads and the
/// boot memory map. Nothing is written.
struct DmarFacts<'a> {
    memory_map: Option<&'a [u8]>,
}

impl absd_kernel::dmar::Buses for DmarFacts<'_> {
    fn bridge(&self, at: absd_kernel::dmar::Bdf) -> Option<(u8, u8)> {
        let function = crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        };
        if crate::pci::ids(function).0 == 0xffff
            || (crate::pci::read32(function, 0x0c) >> 16) & 0x7f != 1
        {
            return None;
        }
        let buses = crate::pci::read32(function, 0x18);
        Some(((buses >> 8) as u8, (buses >> 16) as u8))
    }

    fn upstream(&self, bus: u8) -> Option<absd_kernel::dmar::Bdf> {
        let mut found = None;
        let mut count = 0u32;
        crate::pci::each(|function| {
            if (crate::pci::read32(function, 0x0c) >> 16) & 0x7f == 1
                && (crate::pci::read32(function, 0x18) >> 8) as u8 == bus
            {
                count += 1;
                found = Some(absd_kernel::dmar::Bdf {
                    bus: function.bus,
                    device: function.device,
                    function: function.function,
                });
            }
        });
        if count == 1 { found } else { None }
    }
}

impl absd_kernel::vtd::select::Facts for DmarFacts<'_> {
    fn display(&self, at: absd_kernel::dmar::Bdf) -> bool {
        let function = crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        };
        crate::pci::ids(function).0 != 0xffff
            && absd_kernel::bind_admit::is_display(crate::pci::read32(function, 0x08) >> 8)
    }

    fn reserved(&self, base: u64, limit: u64) -> bool {
        self.memory_map.is_some_and(|tag| {
            absd_kernel::vtd::select::reserved_in(
                || {
                    acpi::memory_map_entries(tag)
                        .map(|(base, length, kind)| (base, length, kind == ivrs::MEMORY_RESERVED))
                },
                base,
                limit,
            )
        })
    }

    fn physical_bits(&self) -> u8 {
        cpu_physical_bits()
    }

    fn each_function(&self, visit: &mut dyn FnMut(absd_kernel::dmar::Bdf)) {
        crate::pci::each(|function| {
            visit(absd_kernel::dmar::Bdf {
                bus: function.bus,
                device: function.device,
                function: function.function,
            })
        });
    }

    fn phantom_bits(&self, at: absd_kernel::dmar::Bdf) -> u8 {
        crate::amdvi_hw::contain::phantom_bits(crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        })
    }

    fn header_type(&self, at: absd_kernel::dmar::Bdf) -> u8 {
        let function = crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        };
        ((crate::pci::read32(function, 0x0c) >> 16) & 0x7f) as u8
    }

    fn hotplug_capable(&self, at: absd_kernel::dmar::Bdf) -> bool {
        crate::amdvi_hw::contain::hotplug_capable(crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        })
    }

    fn other_segment(&self) -> Option<u16> {
        unsafe { *core::ptr::addr_of!(MCFG) }.and_then(|ecam| ecam.other_segment())
    }

    fn express_type(&self, at: absd_kernel::dmar::Bdf) -> Option<u8> {
        crate::amdvi_hw::contain::express_type(crate::pci::Function {
            bus: at.bus,
            device: at.device,
            function: at.function,
        })
    }

    fn device_memory(&self, base: u64, limit: u64) -> bool {
        let overlaps = |(first, last): (u64, u64)| first <= limit && base <= last;
        if unsafe { *core::ptr::addr_of!(MCFG) }.is_some_and(|ecam| ecam.overlaps(base, limit))
            || crate::framebuffer::extent().is_some_and(overlaps)
        {
            return true;
        }
        let mut found = false;
        crate::pci::each(|function| {
            // Type 0 headers have six BARs, type 1 two; others none here.
            let count = match (crate::pci::read32(function, 0x0c) >> 16) & 0x7f {
                0 => 6,
                1 => 2,
                _ => 0,
            };
            let mut words = [0u32; 6];
            for (index, word) in words.iter_mut().enumerate().take(count) {
                *word = crate::pci::read32(function, 0x10 + 4 * index as u8);
            }
            found |= absd_kernel::vtd::select::bar_extents(&words[..count]).any(overlaps);
        });
        found
    }
}

struct Pci(absd_kernel::dmar::Bdf);

impl core::fmt::Display for Pci {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}.{}",
            self.0.bus, self.0.device, self.0.function
        )
    }
}

fn parse_dmar_for_containment(
    bytes: &[u8],
    memory_map: Option<&[u8]>,
) -> Result<&'static absd_kernel::dmar::Table, absd_kernel::dmar::Error> {
    unsafe { *core::ptr::addr_of_mut!(DMAR_PARSED) = None };
    let table = unsafe { &mut *core::ptr::addr_of_mut!(DMAR) };
    absd_kernel::dmar::parse(bytes, table)?;
    unsafe {
        *core::ptr::addr_of_mut!(DMAR_PARSED) =
            Some(memory_map.map_or((0, 0), |tag| (tag.as_ptr() as usize, tag.len())));
    }
    Ok(table)
}

/// VT-d discovery (#117, docs/VTD.md): when the root lists a DMAR, parse
/// it, and report its units, its reserved regions and what a zero-target
/// `dma-contain` plan would do with them. No unit register is mapped or
/// read and nothing is enabled here; a `dma-contain` boot on a DMAR machine
/// takes the parsed table from here through [`dmar_plan`].
/// A boot without a DMAR prints nothing here. The lines start `DMAR`, not
/// `VTD`: the closed q35 boot's `VTD` stage lines are an observer's oracle.
fn vtd(memory: &mut Physical, root: &acpi::Root) {
    use absd_kernel::vtd::select::{self, RegionAction, UnitAction};
    let address = match root.find(b"DMAR") {
        Ok(address) => address,
        Err(acpi::Error::Missing) => return,
        Err(error) => {
            let _ = writeln!(
                Serial,
                "DMAR REFUSED class={} reason=table-{error:?}",
                table_class(error)
            );
            return;
        }
    };
    let memory_map = memory.memory_map;
    let bytes = match acpi::read_table(memory, address, Some(b"DMAR")) {
        Ok((_, bytes)) => bytes,
        Err(error) => {
            let _ = writeln!(
                Serial,
                "DMAR REFUSED class={} reason=table-{error:?} address={address:#x}",
                table_class(error)
            );
            return;
        }
    };
    let length = bytes.len();
    let table = match parse_dmar_for_containment(bytes, memory_map) {
        Ok(table) => table,
        Err(error) => {
            let _ = writeln!(
                Serial,
                "DMAR REFUSED class={} reason={} detail={error:?} address={address:#x} length={length}",
                error.class().name(),
                error.word()
            );
            return;
        }
    };
    let skipped = table.skipped;
    let _ = writeln!(
        Serial,
        "DMAR TABLE address={address:#x} length={length} haw={} flags={:#x} units={} regions={} deviations={} skipped=atsr:{},rhsa:{},andd:{},satc:{},sidp:{},unknown:{}",
        table.haw,
        table.flags,
        table.units().len(),
        table.rmrrs().len(),
        table.deviations().len(),
        skipped.atsr,
        skipped.rhsa,
        skipped.andd,
        skipped.satc,
        skipped.sidp,
        skipped.unknown
    );
    for deviation in table.deviations() {
        let _ = writeln!(
            Serial,
            "DMAR DEVIATION offset={} field={:?}",
            deviation.offset, deviation.field
        );
    }
    let facts = DmarFacts {
        memory_map: memory.memory_map,
    };
    let plan = select::plan(table, &facts, &[]);
    for (index, unit) in table.units().iter().enumerate() {
        let action = match plan.as_ref().map(|plan| plan.units()[index]) {
            Ok(UnitAction::Enable) => "enable",
            Ok(UnitAction::UntouchedGraphics) => "untouched-graphics",
            Err(_) => "undecided",
        };
        let _ = writeln!(
            Serial,
            "DMAR UNIT index={index} base={:#x} window={:#x} include-all={} scopes={} census-action={action}",
            unit.base,
            unit.window,
            u8::from(unit.include_all),
            unit.scopes.as_slice().len()
        );
    }
    for (index, region) in table.rmrrs().iter().enumerate() {
        let _ = writeln!(
            Serial,
            "DMAR REGION index={index} base={:#x} limit={:#x} scopes={}",
            region.base,
            region.limit,
            region.scopes.as_slice().len()
        );
    }
    match plan {
        Ok(plan) => {
            for (region, action) in plan.regions() {
                let _ = match *action {
                    RegionAction::Identity {
                        unit,
                        function,
                        requester,
                    } => writeln!(
                        Serial,
                        "DMAR REGION-PLAN region={region} pci={} census-action=identity unit={unit} requester={}",
                        Pci(function),
                        Pci(requester)
                    ),
                    RegionAction::Outside { function } => writeln!(
                        Serial,
                        "DMAR REGION-PLAN region={region} pci={} census-action=outside",
                        Pci(function)
                    ),
                };
            }
            write(
                "DMAR RESULT structure=valid census-plan=ok registers=unread dma-admission=none qualification=none\n",
            );
        }
        Err(refusal) => {
            let _ = writeln!(
                Serial,
                "DMAR RESULT structure=valid census-plan=refused reason={} detail={refusal:?} registers=unread dma-admission=none qualification=none",
                refusal.word()
            );
        }
    }
}

/// A finding's block: the IVRS header, or an IVHD type.
struct Block(u8);

impl core::fmt::Display for Block {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => f.write_str("header"),
            kind => write!(f, "{kind:02x}h"),
        }
    }
}

/// An IVRS the ACPI reader refuses: a second IVRS (§5.2: "a single
/// IVRS in a system"), a bad checksum or length are malformed; a table the
/// reader cannot reach or count is beyond what it supports.
fn table_class(error: acpi::Error) -> &'static str {
    match error {
        acpi::Error::Unreachable | acpi::Error::TooManyTables => ivrs::Class::Unsupported.name(),
        _ => ivrs::Class::Malformed.name(),
    }
}

/// What is known about the unit's live state. No IOMMU MMIO register is
/// read in increment 2 (Control, Status and the live EFR are unobserved),
/// so the firmware's handoff state is printed as not observed; what ABSD
/// itself did is a fact of this code: it wrote nothing to the unit.
fn report_handoff() {
    if cfg!(absd_mutant_amdvi_claim_disabled) {
        write("AMDVI HANDOFF iommu-en=0 translation=none absd-enabled=no\n");
        return;
    }
    write("AMDVI HANDOFF iommu-en=not-observed translation=not-observed absd-enabled=no\n");
}

fn report_refusal(error: &ivrs::Error) {
    let _ = write!(
        Serial,
        "AMDVI REFUSED class={} reason={}",
        error.class().name(),
        error.name()
    );
    if let Some(offset) = error.offset() {
        let _ = write!(Serial, " offset={offset:#x}");
    }
    let _ = match *error {
        ivrs::Error::Entry { problem, .. } => writeln!(Serial, " problem={problem:?}"),
        ivrs::Error::Inconsistent { field, .. } => writeln!(Serial, " field={field}"),
        ivrs::Error::UnknownBlock { kind, .. }
        | ivrs::Error::Ivmd { kind, .. }
        | ivrs::Error::IvmdMalformed { kind, .. }
        | ivrs::Error::BlockNotAllowed { kind, .. } => writeln!(Serial, " block={kind:#04x}"),
        ivrs::Error::Revision(value) => writeln!(Serial, " revision={value}"),
        ivrs::Error::Segment { segment, kind, .. } => {
            writeln!(Serial, " block={kind:#04x} segment={segment}")
        }
        ivrs::Error::CapabilityOffset { capability, .. } => {
            writeln!(Serial, " capability={capability:#x}")
        }
        ivrs::Error::HatsReserved { kind, raw, .. } => {
            writeln!(Serial, " block={kind:#04x} raw={raw:#x}")
        }
        ivrs::Error::HostTranslationDisabled { kind, raw, .. } => {
            writeln!(Serial, " block={kind:#04x} raw={raw:#x}")
        }
        ivrs::Error::BaseAlignment(base) | ivrs::Error::BaseRange(base) => {
            writeln!(Serial, " base={base:#x}")
        }
        _ => writeln!(Serial),
    };
}

/// A PCI cross-check refusal. Apart from an out-of-range capability offset
/// (malformed; the parser already refuses it), these say the table and this
/// machine disagree (no such function, not an IOMMU, another base): the
/// table is not checked against the spec here but against the hardware, so
/// the class is `mismatch`.
fn pci_refusal_class(reason: &str) -> &'static str {
    if reason == "capability-offset" {
        ivrs::Class::Malformed.name()
    } else {
        "mismatch"
    }
}

fn report_unit(unit: &Unit) {
    // Raw images for the report only; decisions use validated accessors.
    let images = unit.images();
    let _ = write!(
        Serial,
        "AMDVI UNIT devid={} cap={:#x} base={:#x} window={:#x} segment={} {} used={:02x}h present=",
        Id(unit.devid),
        unit.capability,
        unit.base,
        unit.window(),
        unit.segment,
        images.header(),
        unit.used
    );
    let mut first = true;
    for (bit, name) in [(1u8, "10h"), (2, "11h"), (4, "40h")] {
        if unit.present & bit != 0 {
            let _ = write!(Serial, "{}{name}", if first { "" } else { "," });
            first = false;
        }
    }
    let _ = write!(Serial, " {}", images.efr());
    match unit.host_levels() {
        Some(levels) => {
            let _ = writeln!(Serial, " host-levels={levels} ivmd=0");
        }
        None => write(" host-levels=unknown ivmd=0\n"),
    }
    for span in unit.entries.spans() {
        let _ = write!(
            Serial,
            "AMDVI ENTRY {} first={} last={} setting={:#04x}",
            if span.alias.is_some() {
                "alias"
            } else {
                "plain"
            },
            Id(span.first),
            Id(span.last),
            span.setting
        );
        if let Some(extended) = span.extended {
            let _ = write!(Serial, " extended={extended:#010x}");
        }
        match span.alias {
            Some(target) => {
                let _ = writeln!(Serial, " source={}", Id(target));
            }
            None => write("\n"),
        }
    }
    for special in unit.entries.specials() {
        let _ = writeln!(
            Serial,
            "AMDVI SPECIAL {} handle={} source={} setting={:#04x}",
            match special.variety {
                Variety::IoApic => "ioapic",
                Variety::Hpet => "hpet",
            },
            special.handle,
            Id(special.source),
            special.setting
        );
    }
    for hid in unit.entries.hids() {
        let _ = writeln!(
            Serial,
            "AMDVI HID devid={} hid={} uid={} setting={:#04x} use=recorded-only",
            Id(hid.devid),
            text(&hid.hid),
            text(hid.uid()),
            hid.setting
        );
    }
    let _ = writeln!(
        Serial,
        "AMDVI SUMMARY spans={} aliased-ids={} specials={} hids={} padding={} own-source={}",
        unit.entries.spans().len(),
        unit.aliased(),
        unit.entries.specials().len(),
        unit.entries.hids().len(),
        unit.entries.padding,
        match unit.source(unit.devid) {
            Source::Own => "yes",
            Source::Alias(_) => "alias",
            Source::Undescribed => "undescribed",
        }
    );
}

/// Report the same read-only configuration check used at the entry gates.
fn pci_cross_check(unit: &Unit) -> Result<(BaseCheck, u32), &'static str> {
    let identity = unit.pci_identity(crate::pci::read32)?;
    let _ = writeln!(
        Serial,
        "AMDVI PCI devid={} ids={:#010x} class={:#08x} cap={:#x} listed={} cap-header={:#010x} base-low={:#010x} base-high={:#010x} base={:#x} base-enable={}",
        Id(unit.devid),
        identity.ids,
        identity.class,
        identity.cap,
        if identity.listed { "yes" } else { "no" },
        identity.header,
        identity.low,
        identity.high,
        identity.base(),
        identity.low & 1
    );
    Ok((identity.check(unit.base)?, identity.header))
}
