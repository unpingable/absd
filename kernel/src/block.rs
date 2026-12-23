//! Device-bound block access for the ordinary RAM identity and, when
//! explicitly requested, one read-only AHCI maintenance target.
//!
//! Every operation resolves the handle's `BlockId`, boot and target
//! generations, and partition range before reaching a backend. The sector
//! size is always 512 bytes and errors use the same `BlockError` values.
//!
//! Backend selection is deterministic: an NVMe namespace (`src/nvme.rs`)
//! if a controller is present and usable, otherwise the primary ATA master
//! (`src/ata.rs`). An NVMe controller that is present but refused or failed
//! is reported on the console and the ATA probe runs as if it were absent.
//! Boots with neither probe as "no device" and expose nothing.
//!
//! A boot that names a SATA disk (`ahci-disk=SERIAL` or `ahci-write=SERIAL`,
//! `src/ahci_block.rs`) uses the AHCI backend and nothing else: NVMe and
//! ATA are not probed, so a disk that is missing or refused leaves the boot
//! with no device instead of another, possibly writable, one.
//!
//! A boot that names a virtio disk (`virtio-blk=SERIAL` or
//! `virtio-blk-write=SERIAL`, `src/virtio_blk_pci.rs`, #232) uses that
//! virtio-blk device and nothing else, exactly like the AHCI selection.
//!
//! A boot with the `block-module` option (experimental, served-from-RAM
//! profile: `src/ram_block.rs`, docs/hardware/IGNER-CONTAINMENT.md) uses the
//! Multiboot2 module named `absd-block` as the device and probes no
//! controller at all. It is the one device that a `dma-contain` boot may
//! have without naming an AHCI target: the module is CPU-written RAM, so
//! the "no storage fallback" rule, which keeps a contained boot from
//! starting a controller it did not name, has nothing to guard. A module
//! and a SATA selection together are refused.
//!
//! A boot may name one GPT partition (`block-partition=GUID`,
//! docs/hardware/GPT-PARTITION.md). The device is then that partition:
//! `sector_count` is its length, every LBA above this layer is relative to
//! its first sector, and the range checks bound every request to it before
//! the base is added. A partition that cannot be validated leaves the boot
//! with no device, never the whole disk.
//!
//! Contract: a completed `write_sector` means the device accepted the
//! sector (QEMU: its host write returned, so it survives an abrupt QEMU
//! exit); a completed `flush` means the device reported every previously
//! completed write stable (ATA `FLUSH CACHE`, NVMe `FLUSH`, AHCI `FLUSH
//! CACHE EXT`; QEMU: host `fdatasync`). Host power loss is not modelled here.

use absd_kernel::disk_select::Disk;
use core::fmt::{self, Write};

use absd_kernel::amdvi::scope::Driver;
use absd_kernel::syscall::{
    BLOCK_MAX_READ_SECTORS, BLOCK_MAX_TRANSFER_SECTORS, BLOCK_SECTOR_BYTES,
};

pub use absd_kernel::maintenance_target::BlockId;
use absd_kernel::maintenance_target::{
    DeviceIdentity, MaintenanceInfo, PartitionRange, Registry, ResolveError,
};
use absd_kernel::storage_fence::{self, Declaration, Fence};

use crate::boot_gpt as gpt;
use crate::kernel_lock::{self, WaitSite};
use crate::serial::{self, Serial};
use crate::{ahci_block, ata, nvme, virtio_blk_pci};
use absd_kernel::ahci_command;
use absd_kernel::bind_admit::{Choice, Why};
use absd_kernel::dma_policy;
use absd_kernel::handle::Object;
use absd_kernel::native_installer::storage;
use absd_kernel::ram_block;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockError {
    /// No device answered the probe, or no device was ever found.
    Absent,
    /// The requested sector is outside the device.
    OutOfRange,
    /// An in-range read exceeds the backend's single-command limit.
    ReadTooLong,
    /// The device reported an error for this request.
    Device,
    /// The device did not reach the expected state within the poll bound.
    Timeout,
    /// A submitted write or protected flush has an unconfirmed media outcome.
    WriteUncertain,
    /// The device was not selected as writable at boot.
    ReadOnly,
    /// The target generation carried by the handle has been retired.
    Retired,
    /// The protected installer lost the prepared DMA domain.
    ContainmentLost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Ata,
    Nvme,
    Ahci,
    /// A boot module in RAM (`block-module`).
    Ram,
    /// A virtio-blk device named by `virtio-blk=` or `virtio-blk-write=`.
    Virtio,
}

pub enum DriverRefusal {
    AhciController(&'static str),
    Ahci(ahci_block::Refusal),
    Nvme(nvme::Refusal),
    Virtio(virtio_blk_pci::Refusal),
}

impl fmt::Display for DriverRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AhciController(reason) => f.write_str(reason),
            Self::Ahci(reason) => write!(f, "{reason:?}"),
            Self::Nvme(reason) => write!(f, "{reason:?}"),
            Self::Virtio(reason) => write!(f, "{reason:?}"),
        }
    }
}

/// A stack-local report from this probe. Maintenance and driver reprobes
/// have their own reports and cannot replace the installer boot's cause.
#[derive(Default)]
pub struct Refusals(pub storage::Refusals<DriverRefusal>);

impl Refusals {
    pub fn into_refusal(self) -> Option<storage::Refusal<DriverRefusal>> {
        self.0.into_refusal()
    }

    pub fn retain_first(&mut self, other: Self) {
        self.0.retain_first(other.0);
    }

    pub fn record(
        &mut self,
        driver: &'static str,
        at: crate::pci::Function,
        cause: storage::Cause<DriverRefusal>,
    ) {
        self.0.record(driver, at, cause);
    }

    pub fn binding(&mut self, driver: &'static str, at: crate::pci::Function, why: Why) {
        self.record(
            driver,
            at,
            storage::Cause::Binding {
                why,
                experimental: crate::bind::experimental(),
            },
        );
    }

    pub fn dma(
        &mut self,
        driver: &'static str,
        at: crate::pci::Function,
        why: dma_policy::Refusal,
    ) {
        match why {
            dma_policy::Refusal::Plan(why) => self.binding(driver, at, why),
            _ => self.record(driver, at, storage::Cause::Dma(why)),
        }
    }

    pub fn choose(&mut self, owner: &'static str) -> Choice {
        let driver = absd_kernel::bind_admit::driver_name(absd_kernel::bind_plan::TABLE, owner);
        let mut rejected = Self::default();
        let choice =
            crate::bind::choose_observing(owner, |at, why| rejected.binding(driver, at, why));
        if choice == Choice::Refused {
            self.retain_first(rejected);
        }
        choice
    }

    fn outside_containment(&mut self, owner: &'static str) {
        let Some(row) = absd_kernel::bind_plan::row_for_owner(absd_kernel::bind_plan::TABLE, owner)
        else {
            return;
        };
        if let Some(facts) = crate::bind::facts()
            && let Some(function) = facts
                .functions
                .iter()
                .find(|function| absd_kernel::bind_plan::matches(row, function))
        {
            self.binding(row.driver, function.at, Why::NotContainTarget);
        }
    }
}

pub struct Probe {
    pub cycles_per_ms: Option<u64>,
    pub disk: Disk,
    pub refusals: Refusals,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Device {
    backend: Backend,
    /// The device LBA of this device's sector 0: a selected partition's
    /// first sector, otherwise 0.
    base: u64,
    /// Whether `base` and `sectors` describe a GPT partition.
    partitioned: bool,
    /// Sectors addressable through this layer: the partition's length when
    /// one is selected, otherwise the whole device.
    sectors: u64,
    writable: bool,
    fence: Fence,
}

static mut REGISTRY: Registry<Device> = Registry::new(1);
static mut MAINTENANCE_ID: Option<BlockId> = None;
static mut AHCI_IDENTITY: Option<ahci_block::Identity> = None;
static mut MAINTENANCE_WRITES: u64 = 0;
static mut MAINTENANCE_FLUSHES: u64 = 0;

/// The RAM backend's module, set by `probe_ram` before the device is
/// published and never changed afterwards.
static mut RAM: Option<ram_block::Module> = None;

/// The RAM backend's image. Every byte has an existing kernel RAM mapping
/// (`ram_block::find` checked boot.S's first GiB or the installed whole-RAM
/// direct-map pages, both physical == virtual), and `whole_ram::reserve`
/// took its frames out of the allocator before any allocation, so no
/// other mapping aliases it; the BSP device-access assertion in `device()`
/// is the only access path, like every other backend's registers.
fn ram_image() -> &'static mut [u8] {
    kernel_lock::assert_bsp_device_access();
    let module = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(RAM)) }
        .expect("RAM block image accessed before the module was probed");
    unsafe {
        core::slice::from_raw_parts_mut(
            module.start as usize as *mut u8,
            (module.end - module.start) as usize,
        )
    }
}

fn ram_error(error: ram_block::Error) -> BlockError {
    match error {
        ram_block::Error::OutOfRange => BlockError::OutOfRange,
    }
}

/// False in the `block-read-only` build: no write or flush reaches any
/// backend, and no boot option can change that.
pub const WRITES_BUILT: bool = !cfg!(feature = "block-read-only");

/// Largest request `write_sectors` accepts, and `read_sectors` on every
/// backend: one page.
pub const MAX_TRANSFER_SECTORS: usize = BLOCK_MAX_TRANSFER_SECTORS as usize;
/// Largest request `read_sectors` accepts on a backend that moves it in one
/// command without a single-page bounce (`read_limit`).
pub const MAX_READ_SECTORS: usize = BLOCK_MAX_READ_SECTORS as usize;

/// The longest read `backend` takes as one command. ATA with bus-master
/// DMA moves up to 64 KiB (one PRD per bounce page) and the RAM device is
/// a copy. ATA PIO keeps one page: its per-sector data phases are bounded
/// as they were. NVMe, AHCI and virtio-blk move data through one declared
/// bounce page, so a longer read there would be either several commands or
/// a wider DMA window; neither is done, and their limit stays one page.
pub fn read_limit(backend: Backend) -> usize {
    match backend {
        Backend::Ata if ata::long_reads() => MAX_READ_SECTORS,
        Backend::Ram => MAX_READ_SECTORS,
        Backend::Ata | Backend::Nvme | Backend::Ahci | Backend::Virtio => MAX_TRANSFER_SECTORS,
    }
}

/// Once per boot: the first read refused for being longer than its
/// backend's one command, so a log shows which outcome a backend gave.
static mut LONG_READ_REFUSED: bool = false;

fn long_read_refused(backend: Backend) {
    unsafe {
        if core::ptr::read(core::ptr::addr_of!(LONG_READ_REFUSED)) {
            return;
        }
        core::ptr::write(core::ptr::addr_of_mut!(LONG_READ_REFUSED), true);
    }
    serial::write("BLOCK LONG READ REFUSED backend=");
    serial::write(match backend {
        Backend::Ata => "ata",
        Backend::Nvme => "nvme",
        Backend::Ahci => "ahci",
        Backend::Ram => "ram",
        Backend::Virtio => "virtio",
    });
    serial::write(" limit=8\n");
}

/// Completion interrupts observed; incremented by `block_stub` (ATA only;
/// the NVMe and AHCI backends poll with interrupts masked).
#[unsafe(no_mangle)]
pub static mut block_interrupts: u64 = 0;

/// Request counters for the boot's final accounting line.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlockStats {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub errors: u64,
    /// In-range reads refused before dispatch at the backend's length limit.
    pub long_read_refusals: u64,
    pub first_error: Option<BlockError>,
    /// Wait windows entered while a request was pending.
    pub waits: u64,
}

static mut STATS: BlockStats = BlockStats {
    reads: 0,
    writes: 0,
    flushes: 0,
    errors: 0,
    long_read_refusals: 0,
    first_error: None,
    waits: 0,
};

pub fn stats() -> BlockStats {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(STATS)) }
}

pub fn interrupts() -> u64 {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(block_interrupts)) }
}

fn count(update: impl FnOnce(&mut BlockStats)) {
    unsafe {
        let mut current = stats();
        update(&mut current);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(STATS), current);
    }
}

fn counted<T>(result: Result<T, BlockError>, update: fn(&mut BlockStats)) -> Result<T, BlockError> {
    crate::contain::poll();
    crate::hda::service();
    match result {
        Ok(value) => {
            count(update);
            Ok(value)
        }
        Err(error) => {
            count(|stats| match error {
                BlockError::ReadTooLong => stats.long_read_refusals += 1,
                _ => {
                    stats.errors += 1;
                    stats.first_error.get_or_insert(error);
                }
            });
            Err(error)
        }
    }
}

/// Let an ATA interrupt or the PIT drive the next poll. Return false if
/// neither source makes progress within the cycle bound.
pub fn wait_for_interrupt(site: WaitSite) -> bool {
    count(|stats| stats.waits += 1);
    kernel_lock::wait_for_irq(site)
}

/// Count a bounded, non-halting tick wait for polled NVMe commands.
pub fn poll_for_tick(site: WaitSite) -> bool {
    count(|stats| stats.waits += 1);
    let progress = kernel_lock::poll_for_tick(site);
    // This continuation may span dozens of PIT ticks without visiting the
    // scheduler. Sample HDA with ownership revalidated, and defer any stop
    // that could reenter the block driver until counted() takes the result.
    crate::hda::service_block_wait();
    progress
}

fn device() -> Option<Device> {
    kernel_lock::assert_bsp_device_access();
    unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(BlockId::RAM)
        .ok()
        .copied()
}

pub fn ram_id() -> BlockId {
    unsafe { &*core::ptr::addr_of!(REGISTRY) }.ram_id()
}

pub fn maintenance_id() -> Option<BlockId> {
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(MAINTENANCE_ID)) }
}

/// The published maintenance target as the registry still resolves it:
/// `None` when none was published or the generation is retired. The boot's
/// `MAINTENANCE TARGET HELD` check observes this, not the cached identity.
pub fn maintenance_target_live() -> Option<BlockId> {
    let id = maintenance_id()?;
    unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(id)
        .ok()
        .map(|_| id)
}

/// A block handle was released. When it was the last handle anywhere to
/// the live maintenance target, the target generation is retired: every
/// copy of its identity resolves `Retired` from here on, and the port is
/// withdrawn so no later command reaches the disk in this boot.
pub fn released(id: BlockId) {
    let BlockId::MaintenanceTarget { .. } = id else {
        return;
    };
    if maintenance_id() != Some(id) || crate::sched::any_live_process_holds(Object::Block(id)) {
        return;
    }
    kernel_lock::assert_bsp_device_access();
    let registry = unsafe { &mut *core::ptr::addr_of_mut!(REGISTRY) };
    let retired = registry.retire_target();
    unsafe {
        *core::ptr::addr_of_mut!(MAINTENANCE_ID) = None;
    }
    if retired.is_some() {
        ahci_block::withdraw_retired_target();
        if let BlockId::MaintenanceTarget {
            target_generation, ..
        } = id
        {
            serial::write("MAINTENANCE TARGET retired target_generation=");
            serial::decimal(target_generation);
            serial::write("\n");
        }
    }
}

pub fn maintenance_info_for(id: BlockId) -> Result<MaintenanceInfo, BlockError> {
    kernel_lock::assert_bsp_device_access();
    let BlockId::MaintenanceTarget {
        boot_generation,
        target_generation,
        range,
    } = id
    else {
        return Err(BlockError::Device);
    };
    unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(id)
        .map_err(resolve_error)?;
    let found = unsafe { *core::ptr::addr_of!(AHCI_IDENTITY) }.ok_or(BlockError::Device)?;
    let mut serial = [0u8; 20];
    serial[..found.serial().len()].copy_from_slice(found.serial());
    let mut model = [0u8; 40];
    model[..found.model().len()].copy_from_slice(found.model());
    Ok(MaintenanceInfo {
        identity: DeviceIdentity {
            boot_generation,
            target_generation,
            pci_bus: found.pci.bus,
            pci_device: found.pci.device,
            pci_function: found.pci.function,
            vendor: found.vendor,
            device: found.device,
            port: found.port,
            serial,
            serial_len: found.serial().len(),
            model,
            model_len: found.model().len(),
            device_sectors: range.device_sectors,
            first_lba: range.first_lba,
            sectors: range.sectors,
            disk_guid: range.disk_guid,
            partition_guid: range.partition_guid,
        },
        target_writes: unsafe { core::ptr::read_volatile(core::ptr::addr_of!(MAINTENANCE_WRITES)) },
        target_flushes: unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!(MAINTENANCE_FLUSHES))
        },
    })
}

/// Sector count of the probed device, if any.
pub fn sector_count() -> Option<u64> {
    device().map(|found| found.sectors)
}

/// Whether the probed device accepts writes and flushes.
pub fn writable() -> bool {
    device().is_some_and(|found| found.writable)
}

pub fn backend() -> Option<Backend> {
    device().map(|found| found.backend)
}

/// Whether the device is a GPT partition selected by `block-partition=`.
pub fn partitioned() -> bool {
    device().is_some_and(|found| found.partitioned)
}

/// This boot's storage fence (`absd_kernel::storage_fence`); not
/// established without a device.
pub fn fence() -> Fence {
    device().map_or(
        Fence::NotEstablished(storage_fence::Reason::ReadOnly),
        |found| found.fence,
    )
}

fn nvme_error(error: nvme::NvmeError) -> BlockError {
    match error {
        nvme::NvmeError::Absent => BlockError::Absent,
        nvme::NvmeError::OutOfRange => BlockError::OutOfRange,
        nvme::NvmeError::ReadOnly => BlockError::ReadOnly,
        nvme::NvmeError::Timeout(_) | nvme::NvmeError::OutcomeUnknown(_) => BlockError::Timeout,
        nvme::NvmeError::Refused(_)
        | nvme::NvmeError::Fatal
        | nvme::NvmeError::NotSubmitted
        | nvme::NvmeError::Command { .. } => BlockError::Device,
    }
}

fn ahci_error(error: ahci_block::AhciError) -> BlockError {
    match error {
        ahci_block::AhciError::Absent => BlockError::Absent,
        ahci_block::AhciError::OutOfRange => BlockError::OutOfRange,
        ahci_block::AhciError::ReadOnly => BlockError::ReadOnly,
        ahci_block::AhciError::ContainmentLost => BlockError::ContainmentLost,
        ahci_block::AhciError::WriteUncertain => BlockError::WriteUncertain,
        ahci_block::AhciError::Command(ahci_command::Completion::Timeout) => BlockError::Timeout,
        ahci_block::AhciError::Refused(_)
        | ahci_block::AhciError::Command(_)
        | ahci_block::AhciError::Retired
        | ahci_block::AhciError::LinkChanged => BlockError::Device,
    }
}

fn virtio_error(error: virtio_blk_pci::VirtioError) -> BlockError {
    match error {
        virtio_blk_pci::VirtioError::Absent => BlockError::Absent,
        virtio_blk_pci::VirtioError::OutOfRange => BlockError::OutOfRange,
        virtio_blk_pci::VirtioError::ReadOnly => BlockError::ReadOnly,
        virtio_blk_pci::VirtioError::Refused(_)
        | virtio_blk_pci::VirtioError::Device(_)
        | virtio_blk_pci::VirtioError::Failed => BlockError::Device,
    }
}

fn print_field(bytes: &[u8]) {
    for &byte in bytes {
        serial::byte_out(if byte.is_ascii_graphic() || byte == b' ' {
            byte
        } else {
            b'?'
        });
    }
}

/// The SATA disk a boot names, from the `ahci-disk=` and `ahci-write=`
/// options.
#[derive(Clone, Copy, Debug, Default)]
pub struct AhciOptions<'a> {
    pub disk: Option<&'a [u8]>,
    pub write: Option<&'a [u8]>,
    /// `ahci-pretend-pending=N` and `ahci-pretend-decode-off`:
    /// qualification only (src/ahci_block.rs).
    pub pretend_pending: Option<u32>,
    pub pretend_decode_off: bool,
}

/// The virtio disk a boot names, from `virtio-blk=` and `virtio-blk-write=`.
#[derive(Clone, Copy, Debug, Default)]
pub struct VirtioOptions<'a> {
    pub disk: Option<&'a [u8]>,
    pub write: Option<&'a [u8]>,
}

/// Selects the backend. `nvme_write` is the serial number named by the
/// `nvme-write=` boot option, the only way an NVMe namespace becomes
/// writable; `ahci` names a SATA disk, which then is the only candidate;
/// `declaration` is the `storage-fence=` option, classified against the
/// backend found.
///
/// `partition` is the `block-partition=` value: the backend is selected
/// and proved exactly as without it, then the device becomes that GPT
/// partition or, if it cannot be validated, no device at all.
///
/// `module` is the `block-module` boot module (`ram_block::find`, run by
/// the caller on the Multiboot2 information): when present it is the
/// device, no controller is probed, and any disk selection beside it is
/// refused rather than ignored.
///
/// With no storage word the binding planner decides (docs/GENERIC-X86.md):
/// NVMe is probed only on the function the planner binds, and a refused
/// NVMe function ends the probe. The legacy ATA ports are probed only when
/// the planner binds the emulated bus-master IDE function (the QEMU
/// development profile) or the `ata-legacy` word names the no-DMA legacy
/// path (`bind::legacy_ata`).
pub fn probe(
    nvme_write: Option<&[u8]>,
    ahci: AhciOptions,
    virtio: VirtioOptions,
    declaration: Declaration,
    partition: Option<&[u8]>,
    module: Option<ram_block::Module>,
    probe: &mut Probe,
) -> Result<u64, BlockError> {
    let Probe {
        disk,
        refusals,
        cycles_per_ms,
    } = probe;
    let disk = *disk;
    // A `dma-contain` boot has no storage fallback: only the named target.
    // The experimental RAM module is exempt on purpose: the gate keeps a
    // contained boot from starting a storage controller it did not name,
    // and a module is RAM the CPU writes, not a controller. AHCI stays
    // unadmitted (dma_contain::check_options refuses the words together;
    // the device-layer check below is the same rule).
    //
    // An NVMe target (lane nvme-contain-20261203) is the disk only when no
    // other disk is selected. `disk` is the line's one resolved selection
    // (`disk_select`), the value `dma_contain::check_options` and the plan
    // consume too.
    if module.is_none()
        && crate::contain::active()
        && !(crate::contain::named(Driver::Ahci).is_some() && disk == Disk::Ahci)
        && !(crate::contain::named(Driver::Nvme).is_some() && disk.nvme())
    {
        match disk {
            Disk::Ahci => refusals.outside_containment(dma_policy::AHCI_BLOCK.owner),
            Disk::Virtio => refusals.outside_containment(dma_policy::VIRTIO_BLK.owner),
            Disk::Default => refusals.outside_containment(dma_policy::NVME.owner),
            Disk::Module => {}
        }
        return Err(BlockError::Absent);
    }
    kernel_lock::assert_bsp_device_access();
    crate::survey::forbid("block device probe");
    let partition = match partition.map(gpt::Guid::parse) {
        None => None,
        Some(Some(guid)) => Some(guid),
        Some(None) => {
            // Refused before any controller is touched.
            serial::write("BLOCK PARTITION REFUSED malformed-guid\n");
            return Err(BlockError::Absent);
        }
    };
    // The selection is decided; what follows checks only that the other
    // disk words do not contradict it.
    let other_ahci = ahci.disk.is_some() || ahci.write.is_some();
    let other_virtio = virtio.disk.is_some() || virtio.write.is_some();
    match disk {
        Disk::Module => {
            let Some(module) = module else {
                return Err(BlockError::Absent);
            };
            if other_ahci || nvme_write.is_some() || other_virtio {
                serial::write("BLOCK MODULE REFUSED another-device-selected\n");
                return Err(BlockError::Absent);
            }
            return probe_ram(module, declaration, partition);
        }
        Disk::Virtio => {
            if other_ahci {
                serial::write("VIRTIO BLK REFUSED another-device-selected\n");
                return Err(BlockError::Absent);
            }
            if nvme_write.is_some() {
                serial::write("NVME WRITE OPTION IGNORED: a virtio disk is selected\n");
            }
            return probe_virtio(virtio, declaration, partition, refusals);
        }
        Disk::Ahci => {
            if nvme_write.is_some() {
                serial::write("NVME WRITE OPTION IGNORED: an AHCI disk is selected\n");
            }
            return probe_ahci_as(ahci, declaration, partition, Publication::Ram, refusals);
        }
        Disk::Default => {}
    }
    if !WRITES_BUILT && nvme_write.is_some() {
        serial::write("NVME WRITE OPTION IGNORED: read-only build\n");
    }
    let nvme_write = if WRITES_BUILT { nvme_write } else { None };
    let legacy_ata = crate::bind::legacy_ata();
    let installed = partition.is_some_and(|id| id != gpt::Guid::ZERO)
        && declaration == Declaration::None
        && nvme_write.is_some();
    let selection = nvme::Selection {
        write_serial: nvme_write,
        recovery_clock: installed.then_some(cycles_per_ms.unwrap_or(0)),
    };
    match nvme::probe(selection, refusals) {
        Ok(identity) => {
            let function = identity.pci;
            // Lane nvme-contain-20261203: the backend only while a live domain
            // holds the function; nothing is printed outside a contain boot.
            // Worked out before the record so the record stays plain writes
            // over local values: the platform's check-hinv-contract.py runs
            // these exact statements through hinv's parser.
            let nvme_containment = crate::contain::active().then(|| {
                let containment = nvme::containment(function);
                let domain = match containment {
                    absd_kernel::nvme_contain::Containment::Contained(domain) => Some(domain),
                    _ => None,
                };
                (containment.word(crate::contain::backend_word()), domain)
            });
            serial::write("NVME CONTROLLER pci=");
            serial::hex_digits(u64::from(function.bus), 2);
            serial::write(":");
            serial::hex_digits(u64::from(function.device), 2);
            serial::write(".");
            serial::hex_digits(u64::from(function.function), 1);
            serial::write(" vendor=");
            serial::hex_digits(u64::from(identity.vendor), 4);
            serial::write(" device=");
            serial::hex_digits(u64::from(identity.device), 4);
            serial::write(" version=");
            serial::hex_digits(u64::from(identity.version), 8);
            serial::write(" vwc=");
            serial::decimal(u64::from(identity.volatile_write_cache));
            // Kernel-supplied fields come before the device's own text: the
            // serial and model are device bytes, so nothing after them can be
            // told apart from model text (Codex r2 finding 2).
            if let Some((word, domain)) = nvme_containment {
                serial::write(" containment=");
                serial::write(word);
                if let Some(domain) = domain {
                    serial::write(" domain=");
                    serial::decimal(u64::from(domain));
                }
            }
            serial::write(" serial=");
            print_field(identity.serial());
            serial::write(" model=");
            print_field(identity.model());
            serial::write("\n");
            serial::write("NVME NAMESPACE nsid=");
            serial::decimal(u64::from(identity.namespace));
            serial::write(" lba_bytes=512 sectors=");
            serial::decimal(identity.sectors);
            serial::write(if identity.writable {
                " access=read-write (selected by nvme-write)\n"
            } else {
                " access=read-only\n"
            });
            // One read through the I/O queue proves the data path even on a
            // boot that never writes.
            let mut sector = [0u8; BLOCK_SECTOR_BYTES];
            match nvme::read_sector(0, &mut sector) {
                Ok(()) => {
                    serial::write("NVME READ OK lba=0 fnv1a=");
                    serial::hex(fnv1a(&sector));
                    serial::write("\n");
                }
                Err(error) => {
                    serial::write("NVME READ FAILED lba=0 ");
                    let _ = write!(Serial, "{error:?}");
                    serial::write("\n");
                    nvme::withdraw_failed_probe();
                    return Err(nvme_error(error));
                }
            }
            return publish(
                Device {
                    backend: Backend::Nvme,
                    base: 0,
                    partitioned: false,
                    sectors: identity.sectors,
                    writable: identity.writable,
                    fence: if installed && identity.writable && identity.reset_checked {
                        Fence::LocalNvme
                    } else {
                        storage_fence::classify(
                            storage_fence::Backend::Nvme,
                            identity.writable,
                            declaration,
                            true,
                        )
                    },
                },
                partition,
            );
        }
        Err(nvme::NvmeError::Absent) => {}
        Err(nvme::NvmeError::Refused(nvme::Refusal::Binding)) => {
            // `bind::choose` printed each refusal with its reason and, where
            // one exists, the boot words that grant it (`bind_admit::
            // refusal_line`). This line points the operator at them: a
            // refusal explains itself and names its grant. No fallback: an
            // NVMe controller the planner does not bind is not replaced by
            // whatever answers on the legacy ports.
            serial::write(
                "NVME NOT BOUND: bind plan refused it; DMA BIND REFUSED says why, DMA BIND HINT gives the boot words that grant it\n",
            );
            if !legacy_ata {
                return Err(BlockError::Absent);
            }
        }
        Err(error) => {
            serial::write("NVME UNAVAILABLE ");
            let _ = write!(Serial, "{error:?}");
            serial::write("\n");
        }
    }
    // Never substitute legacy ATA for an installed NVMe selection.
    if installed || crate::contain::active() {
        return Err(BlockError::Absent);
    }
    if !legacy_ata
        && !matches!(
            refusals.choose(dma_policy::ATA_BMIDE.owner),
            absd_kernel::bind_admit::Choice::Today | absd_kernel::bind_admit::Choice::Bind(_)
        )
    {
        serial::write("ATA LEGACY PROBE SKIPPED: no IDE DMA bound; append ata-legacy for PIO\n");
        return Err(BlockError::Absent);
    }
    // Review R2-S6: the legacy ports are the `ata-pio` row's, and the
    // planner binds it only on a machine with an IDE-class function; the
    // word alone no longer pokes 0x1f0 on a machine that has none.
    if legacy_ata {
        let mut rejected = Refusals::default();
        let choice = crate::bind::choose_row_observing("ata-pio", |at, why| {
            rejected.binding("ata-pio", at, why);
        });
        if !matches!(choice, Choice::Today | Choice::Bind(_)) {
            refusals.retain_first(rejected);
            serial::write("ATA LEGACY PROBE SKIPPED: no IDE-class function bound for ata-pio\n");
            return Err(BlockError::Absent);
        }
    }
    let sectors = ata::probe()?;
    // A fallback disk answered. Any later publication failure belongs to
    // that disk's validation, and the earlier NVMe refusal is incidental.
    *refusals = Refusals::default();
    publish(
        Device {
            backend: Backend::Ata,
            base: 0,
            partitioned: false,
            sectors,
            writable: WRITES_BUILT,
            // The PIO driver issues no reset of its own.
            fence: storage_fence::classify(
                storage_fence::Backend::Ata,
                WRITES_BUILT,
                declaration,
                false,
            ),
        },
        partition,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Publication {
    Ram,
    Maintenance,
}

/// The RAM backend: the module is the whole device, writable in every
/// build that writes at all (nothing but RAM is written), proved by one
/// read of sector 0 like the controllers' probes.
fn probe_ram(
    module: ram_block::Module,
    declaration: Declaration,
    partition: Option<gpt::Guid>,
) -> Result<u64, BlockError> {
    kernel_lock::assert_bsp_device_access();
    unsafe {
        *core::ptr::addr_of_mut!(RAM) = Some(module);
    }
    serial::write("BLOCK MODULE start=");
    serial::hex(module.start);
    serial::write(" end=");
    serial::hex(module.end);
    serial::write(" lba_bytes=512 sectors=");
    serial::decimal(module.sectors());
    serial::write(if WRITES_BUILT {
        " access=read-write (RAM; nothing survives a halt)\n"
    } else {
        " access=read-only\n"
    });
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    ram_block::read(ram_image(), 0, &mut sector).map_err(ram_error)?;
    serial::write("BLOCK MODULE READ OK lba=0 fnv1a=");
    serial::hex(fnv1a(&sector));
    serial::write("\n");
    publish(
        Device {
            backend: Backend::Ram,
            base: 0,
            partitioned: false,
            sectors: module.sectors(),
            writable: WRITES_BUILT,
            // No controller, no predecessor: classified like the rest,
            // which is `none` (storage_fence::Backend::Ram).
            fence: storage_fence::classify(
                storage_fence::Backend::Ram,
                WRITES_BUILT,
                declaration,
                false,
            ),
        },
        partition,
    )
}

/// The virtio-blk backend (#232): the named device or no device.
fn probe_virtio(
    options: VirtioOptions,
    declaration: Declaration,
    partition: Option<gpt::Guid>,
    refusals: &mut Refusals,
) -> Result<u64, BlockError> {
    if !WRITES_BUILT && options.write.is_some() {
        serial::write("VIRTIO BLK WRITE OPTION IGNORED: read-only build\n");
    }
    let selection = match ahci_command::select(options.disk, options.write, WRITES_BUILT) {
        Ok(Some(selection)) => selection,
        Ok(None) => return Err(BlockError::Absent),
        Err(error) => {
            let _ = writeln!(Serial, "VIRTIO BLK UNAVAILABLE Selection({error:?})");
            return Err(BlockError::Absent);
        }
    };
    let identity = match virtio_blk_pci::probe(selection, refusals) {
        Ok(identity) => identity,
        Err(error) => {
            let _ = writeln!(Serial, "VIRTIO BLK UNAVAILABLE {error:?}");
            return Err(BlockError::Absent);
        }
    };
    serial::write("VIRTIO BLK DEVICE pci=");
    serial::hex_digits(u64::from(identity.pci.bus), 2);
    serial::write(":");
    serial::hex_digits(u64::from(identity.pci.device), 2);
    serial::write(".");
    serial::hex_digits(u64::from(identity.pci.function), 1);
    serial::write(" device=");
    serial::hex_digits(u64::from(identity.device), 4);
    serial::write(" serial=");
    print_field(identity.serial());
    serial::write(" flush=");
    serial::decimal(u64::from(identity.flush));
    serial::write(" device_ro=");
    serial::decimal(u64::from(identity.device_read_only));
    serial::write("\n");
    serial::write("VIRTIO BLK DISK lba_bytes=512 sectors=");
    serial::decimal(identity.sectors);
    serial::write(if identity.writable {
        " access=read-write (selected by virtio-blk-write)\n"
    } else {
        " access=read-only\n"
    });
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    match virtio_blk_pci::read_sector(0, &mut sector) {
        Ok(()) => {
            serial::write("VIRTIO BLK READ OK lba=0 fnv1a=");
            serial::hex(fnv1a(&sector));
            serial::write("\n");
        }
        Err(error) => {
            let _ = writeln!(Serial, "VIRTIO BLK READ FAILED lba=0 {error:?}");
            virtio_blk_pci::withdraw_failed_probe();
            return Err(virtio_error(error));
        }
    }
    publish(
        Device {
            backend: Backend::Virtio,
            base: 0,
            partitioned: false,
            sectors: identity.sectors,
            writable: identity.writable,
            // A probe that returned the identity read status 0 back after
            // its reset, before building the queue.
            fence: storage_fence::classify(
                storage_fence::Backend::Virtio,
                identity.writable,
                declaration,
                true,
            ),
        },
        partition,
    )
}

fn probe_ahci_as(
    options: AhciOptions,
    declaration: Declaration,
    partition: Option<gpt::Guid>,
    publication: Publication,
    refusals: &mut Refusals,
) -> Result<u64, BlockError> {
    if !WRITES_BUILT && options.write.is_some() {
        serial::write("AHCI WRITE OPTION IGNORED: read-only build\n");
    }
    let mut selection = match ahci_command::select(options.disk, options.write, WRITES_BUILT) {
        Ok(Some(selection)) => selection,
        Ok(None) => return Err(BlockError::Absent),
        Err(error) => {
            serial::write("AHCI UNAVAILABLE ");
            let _ = write!(
                Serial,
                "{:?}",
                ahci_block::AhciError::Refused(ahci_block::Refusal::Selection(error))
            );
            serial::write("\n");
            return Err(BlockError::Absent);
        }
    };
    if let Some(port) = options.pretend_pending {
        ahci_block::pretend_pending(u64::from(port));
    }
    if options.pretend_decode_off {
        ahci_block::pretend_decode_off();
    }
    selection.installed = publication == Publication::Ram
        && partition.is_some()
        && selection.writable
        && declaration == Declaration::None;
    let found = match crate::contain::named(Driver::Ahci) {
        Some(function) => ahci_block::probe_contained(function, selection, refusals),
        None => ahci_block::probe_observing(selection, refusals),
    };
    let identity = match found {
        Ok(identity) => identity,
        Err(error) => {
            serial::write("AHCI UNAVAILABLE ");
            let _ = write!(Serial, "{error:?}");
            serial::write("\n");
            return Err(BlockError::Absent);
        }
    };
    unsafe {
        *core::ptr::addr_of_mut!(AHCI_IDENTITY) = Some(identity);
    }
    serial::write("AHCI CONTROLLER pci=");
    serial::hex_digits(u64::from(identity.pci.bus), 2);
    serial::write(":");
    serial::hex_digits(u64::from(identity.pci.device), 2);
    serial::write(".");
    serial::hex_digits(u64::from(identity.pci.function), 1);
    serial::write(" vendor=");
    serial::hex_digits(u64::from(identity.vendor), 4);
    serial::write(" device=");
    serial::hex_digits(u64::from(identity.device), 4);
    serial::write(" port=");
    serial::decimal(u64::from(identity.port));
    serial::write(" serial=");
    print_field(identity.serial());
    serial::write(" model=");
    print_field(identity.model());
    serial::write("\n");
    serial::write("AHCI DISK lba_bytes=512 sectors=");
    serial::decimal(identity.sectors);
    serial::write(if identity.writable {
        " access=read-write (selected by ahci-write)\n"
    } else {
        " access=read-only\n"
    });
    let fence = if selection.installed {
        storage_fence::installed_fence(identity.reset_checked, || {
            let checked = ahci_block::confirm_local(&identity);
            if !checked {
                serial::write("AHCI RECOVERY REFUSED local confirmation failed\n");
            }
            checked
        })
    } else {
        storage_fence::classify(
            storage_fence::Backend::Ahci,
            identity.writable,
            declaration,
            false,
        )
    };
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    match ahci_block::read_sector(0, &mut sector) {
        Ok(()) => {
            serial::write("AHCI READ OK lba=0 fnv1a=");
            serial::hex(fnv1a(&sector));
            serial::write("\n");
        }
        Err(error) => {
            serial::write("AHCI READ FAILED lba=0 ");
            let _ = write!(Serial, "{error:?}");
            serial::write("\n");
            ahci_block::withdraw_failed_probe();
            return Err(ahci_error(error));
        }
    }
    // The target must be the controller's only present disk: a second
    // present port, whatever it holds, could carry the same serial and
    // GUIDs, and the port walk takes the first match. Ordinary selection
    // keeps its behaviour.
    if publication == Publication::Maintenance {
        let present = ahci_block::present_ports().unwrap_or(0);
        if present != 1 {
            serial::write("MAINTENANCE TARGET REFUSED ambiguous-ports present=");
            serial::decimal(u64::from(present));
            serial::write("\n");
            ahci_block::withdraw_failed_probe();
            return Err(BlockError::Absent);
        }
    }
    publish_as(
        Device {
            backend: Backend::Ahci,
            base: 0,
            partitioned: false,
            sectors: identity.sectors,
            writable: identity.writable,
            fence,
        },
        partition,
        publication,
        None,
    )
}

/// Probes exactly the contained AHCI target named by the maintenance profile.
/// There is no ATA/NVMe fallback and no whole-disk or writable publication.
pub fn probe_maintenance(serial: &[u8], partition: &[u8]) -> Result<u64, BlockError> {
    if !crate::contain::active() || crate::contain::named(Driver::Ahci).is_none() {
        serial::write("MAINTENANCE TARGET REFUSED containment-required\n");
        return Err(BlockError::Absent);
    }
    // The ordinary device was probed first and keeps whatever it got. One
    // AHCI port state exists; a boot whose ordinary device is already that
    // controller's disk cannot also publish a target on it.
    if backend() == Some(Backend::Ahci) {
        serial::write("MAINTENANCE TARGET REFUSED ahci-in-use\n");
        return Err(BlockError::Absent);
    }
    let Some(partition) = gpt::Guid::parse(partition) else {
        serial::write("MAINTENANCE TARGET REFUSED malformed-guid\n");
        return Err(BlockError::Absent);
    };
    probe_ahci_as(
        AhciOptions {
            disk: Some(serial),
            write: None,
            pretend_pending: None,
            pretend_decode_off: false,
        },
        Declaration::None,
        Some(partition),
        Publication::Maintenance,
        &mut Refusals::default(),
    )
}

/// Device-absolute reads for the GPT walk, before the device is published:
/// uncounted, like each backend's proving read.
fn read_whole_device(backend: Backend, lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    match backend {
        Backend::Ata => ata::read_sectors(lba, buffer),
        Backend::Nvme => nvme::read_sectors(lba, buffer).map_err(nvme_error),
        Backend::Ahci => ahci_block::read_sectors(lba, buffer).map_err(ahci_error),
        Backend::Ram => ram_block::read(ram_image(), lba, buffer).map_err(ram_error),
        Backend::Virtio => virtio_blk_pci::read_sectors(lba, buffer).map_err(virtio_error),
    }
}

/// Publishes the ordinary RAM identity or the one maintenance target. A
/// maintenance publication always names a validated GPT partition and is
/// read-only even if another boot option could select a writer.
fn publish(whole: Device, partition: Option<gpt::Guid>) -> Result<u64, BlockError> {
    publish_as(whole, partition, Publication::Ram, None)
}

fn publish_as(
    mut whole: Device,
    partition: Option<gpt::Guid>,
    publication: Publication,
    installed: Option<(&crate::storage_scan::Choice, bool)>,
) -> Result<u64, BlockError> {
    let Some(target) = partition else {
        if publication == Publication::Maintenance {
            serial::write("MAINTENANCE TARGET REFUSED partition-required\n");
            return Err(BlockError::Absent);
        }
        let registry = unsafe { &mut *core::ptr::addr_of_mut!(REGISTRY) };
        registry
            .publish_ram(whole)
            .map_err(|_| BlockError::Device)?;
        return Ok(whole.sectors);
    };
    let mut scratch = gpt::Lease::take().ok_or(BlockError::Device)?;
    let found = match gpt::locate(
        scratch.get(),
        whole.sectors,
        &target,
        |lba, buffer: &mut [u8]| read_whole_device(whole.backend, lba, buffer),
    ) {
        Ok(found) => found,
        Err(refusal) => {
            let _ = writeln!(Serial, "BLOCK PARTITION REFUSED {refusal}");
            return Err(BlockError::Absent);
        }
    };
    if let Some((choice, rescue_media)) = installed {
        let inspected = choice.inspected.ok_or(BlockError::Absent)?;
        let device = crate::native_install::device(&choice.identity, true);
        let live = choice.path.live()
            && match whole.backend {
                Backend::Ahci => ahci_block::link_session_intact(),
                Backend::Nvme => nvme::session_intact(),
                _ => false,
            };
        let Some((fence, reason)) = inspected
            .publication_for_boot(&device, found, whole.fence, rescue_media)
            .filter(|_| live)
        else {
            serial::write("BLOCK PARTITION REFUSED installed partition or session changed\n");
            return Err(BlockError::Device);
        };
        whole.fence = fence;
        if let Some(reason) = reason {
            let _ = writeln!(Serial, "local-recovery-unavailable reason={reason}");
            serial::quiet_notice_fmt(format_args!(
                "Local recovery unavailable ({reason}). A dirty disk needs another recovery path.\n"
            ));
        }
    }
    serial::write("BLOCK PARTITION guid=");
    for byte in found.guid.text() {
        serial::byte_out(byte);
    }
    serial::write(" disk_guid=");
    for byte in found.disk_guid.text() {
        serial::byte_out(byte);
    }
    serial::write(" first_lba=");
    serial::decimal(found.first_lba);
    serial::write(" sectors=");
    serial::decimal(found.sectors);
    serial::write(" (of device_sectors=");
    serial::decimal(whole.sectors);
    serial::write(")\n");
    let writable = publication == Publication::Ram && whole.writable;
    serial::write(if !writable {
        "BLOCK PARTITION access=read-only\n"
    } else if crate::storage_scan::requested() {
        "BLOCK PARTITION access=read-write (selected by partition GUID)\n"
    } else {
        match whole.backend {
            Backend::Ahci => {
                "BLOCK PARTITION access=read-write (selected writable by ahci-write)\n"
            }
            Backend::Nvme => {
                "BLOCK PARTITION access=read-write (selected writable by nvme-write)\n"
            }
            Backend::Ata => {
                "BLOCK PARTITION access=read-write (selected writable by the ATA default)\n"
            }
            Backend::Ram => "BLOCK PARTITION access=read-write (a RAM module is writable)\n",
            Backend::Virtio => {
                "BLOCK PARTITION access=read-write (selected writable by virtio-blk-write)\n"
            }
        }
    });
    let selected = Device {
        base: found.first_lba,
        partitioned: true,
        sectors: found.sectors,
        writable,
        fence: if writable {
            whole.fence
        } else {
            Fence::NotEstablished(storage_fence::Reason::ReadOnly)
        },
        ..whole
    };
    let registry = unsafe { &mut *core::ptr::addr_of_mut!(REGISTRY) };
    let id = match publication {
        Publication::Ram => registry.publish_ram(selected),
        Publication::Maintenance => {
            let range = PartitionRange::new(
                whole.sectors,
                found.first_lba,
                found.sectors,
                found.disk_guid.0,
                found.guid.0,
            )
            .map_err(resolve_error)?;
            let id = registry.publish_target(range, selected);
            if id.is_ok() {
                serial::write("MAINTENANCE TARGET published access=read-only\n");
            }
            id
        }
    }
    .map_err(|_| BlockError::Device)?;
    if publication == Publication::Maintenance {
        unsafe {
            *core::ptr::addr_of_mut!(MAINTENANCE_ID) = Some(id);
        }
    }
    Ok(found.sectors)
}

pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn resolve_error(error: ResolveError) -> BlockError {
    match error {
        ResolveError::Absent => BlockError::Absent,
        ResolveError::Retired => BlockError::Retired,
        ResolveError::Identity => BlockError::Device,
        ResolveError::OutOfRange => BlockError::OutOfRange,
    }
}

/// Resolves one handle identity and bounds its span before any backend call.
fn check_span_for(id: BlockId, lba: u64, sectors: usize) -> Result<(Device, u64), BlockError> {
    check_span_for_guarded(id, lba, sectors, None)
}

fn check_span_for_guarded(
    id: BlockId,
    lba: u64,
    sectors: usize,
    guard: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(Device, u64), BlockError> {
    crate::contain::poll();
    kernel_lock::assert_bsp_device_access();
    check_installer_dispatch(Backend::Ahci, guard)?;
    let resolved = unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve_span(id, lba, sectors as u64)
        .map_err(resolve_error)?;
    let found = *resolved.device;
    let end = lba
        .checked_add(sectors as u64)
        .ok_or(BlockError::OutOfRange)?;
    if end > found.sectors {
        return Err(BlockError::OutOfRange);
    }
    let absolute = match id {
        BlockId::Ram { .. } => found.base.checked_add(lba),
        BlockId::MaintenanceTarget { .. } => Some(resolved.absolute_lba),
    }
    .ok_or(BlockError::OutOfRange)?;
    Ok((found, absolute))
}

/// The sector count a whole-sector buffer of `bytes` describes, bounded to
/// one request. Anything else is a malformed request, reported like a
/// range error.
pub fn transfer_sectors(bytes: usize) -> Result<usize, BlockError> {
    read_transfer_sectors(bytes, MAX_TRANSFER_SECTORS)
}

/// As `transfer_sectors`, bounded to `limit` sectors (a backend's
/// `read_limit`).
pub fn read_transfer_sectors(bytes: usize, limit: usize) -> Result<usize, BlockError> {
    let sectors = bytes / BLOCK_SECTOR_BYTES;
    if bytes == 0 || !bytes.is_multiple_of(BLOCK_SECTOR_BYTES) || sectors > limit {
        return Err(BlockError::OutOfRange);
    }
    Ok(sectors)
}

pub fn sector_count_for(id: BlockId) -> Result<u64, BlockError> {
    kernel_lock::assert_bsp_device_access();
    unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(id)
        .map(|found| found.sectors)
        .map_err(resolve_error)
}

pub fn read_sector_for(
    id: BlockId,
    lba: u64,
    buffer: &mut [u8; BLOCK_SECTOR_BYTES],
) -> Result<(), BlockError> {
    let result = check_span_for(id, lba, 1).and_then(|(found, lba)| match found.backend {
        Backend::Ata => ata::read_sector(lba, buffer),
        Backend::Nvme => nvme::read_sector(lba, buffer).map_err(nvme_error),
        Backend::Ahci => ahci_block::read_sector(lba, buffer).map_err(ahci_error),
        Backend::Ram => ram_block::read(ram_image(), lba, buffer).map_err(ram_error),
        Backend::Virtio => virtio_blk_pci::read_sector(lba, buffer).map_err(virtio_error),
    });
    counted(result, |stats| stats.reads += 1)
}

/// Reads one sector from the ordinary RAM identity.
pub fn read_sector(lba: u64, buffer: &mut [u8; BLOCK_SECTOR_BYTES]) -> Result<(), BlockError> {
    read_sector_for(ram_id(), lba, buffer)
}

pub fn write_sector_for(
    id: BlockId,
    lba: u64,
    buffer: &[u8; BLOCK_SECTOR_BYTES],
) -> Result<(), BlockError> {
    let result = check_span_for(id, lba, 1).and_then(|(found, lba)| {
        if !WRITES_BUILT || !found.writable {
            return Err(BlockError::ReadOnly);
        }
        match found.backend {
            Backend::Ata => ata::write_sector(lba, buffer),
            Backend::Nvme => nvme::write_sector(lba, buffer).map_err(nvme_error),
            Backend::Ahci => ahci_block::write_sector(lba, buffer).map_err(ahci_error),
            Backend::Ram => ram_block::write(ram_image(), lba, buffer).map_err(ram_error),
            Backend::Virtio => virtio_blk_pci::write_sector(lba, buffer).map_err(virtio_error),
        }
    });
    if result.is_ok() && matches!(id, BlockId::MaintenanceTarget { .. }) {
        unsafe {
            *core::ptr::addr_of_mut!(MAINTENANCE_WRITES) += 1;
        }
    }
    counted(result, |stats| stats.writes += 1)
}

/// Writes one sector to the ordinary RAM identity.
pub fn write_sector(lba: u64, buffer: &[u8; BLOCK_SECTOR_BYTES]) -> Result<(), BlockError> {
    write_sector_for(ram_id(), lba, buffer)
}

fn check_installer_dispatch(
    backend: Backend,
    guard: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(), BlockError> {
    if let Some(guard) = guard {
        let controller = (backend == Backend::Ahci)
            .then(ahci_block::function)
            .flatten();
        guard.check(controller).map_err(ahci_error)?;
    }
    Ok(())
}

pub fn read_sectors_for(id: BlockId, lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    read_sectors_for_guarded(id, lba, buffer, None)
}

fn read_sectors_for_guarded(
    id: BlockId,
    lba: u64,
    buffer: &mut [u8],
    mut guard: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(), BlockError> {
    // The span is resolved before the length is held to the backend's
    // limit, and both before any backend call: a read longer than this
    // device's backend takes is refused with no transfer command issued
    // (resolution itself services containment, as for every request).
    let result = read_transfer_sectors(buffer.len(), MAX_READ_SECTORS)
        .and_then(|sectors| {
            check_span_for_guarded(id, lba, sectors, guard.as_deref_mut())
                .map(|found| (found, sectors))
        })
        .and_then(|((found, lba), sectors)| {
            if sectors > read_limit(found.backend) {
                long_read_refused(found.backend);
                return Err(BlockError::ReadTooLong);
            }
            Ok((found, lba))
        })
        .and_then(|(found, lba)| {
            check_installer_dispatch(found.backend, guard.as_deref_mut())?;
            match found.backend {
                Backend::Ata => ata::read_sectors(lba, buffer),
                Backend::Nvme => nvme::read_sectors(lba, buffer).map_err(nvme_error),
                Backend::Ahci => {
                    ahci_block::read_sectors_guarded(lba, buffer, guard).map_err(ahci_error)
                }
                Backend::Ram => ram_block::read(ram_image(), lba, buffer).map_err(ram_error),
                Backend::Virtio => virtio_blk_pci::read_sectors(lba, buffer).map_err(virtio_error),
            }
        });
    counted(result, |stats| stats.reads += 1)
}

/// Reads consecutive sectors from the ordinary RAM identity.
pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    read_sectors_for(ram_id(), lba, buffer)
}

pub(crate) fn read_sectors_guarded(
    lba: u64,
    buffer: &mut [u8],
    guard: &mut ahci_block::InstallerGuard<'_>,
) -> Result<(), BlockError> {
    read_sectors_for_guarded(ram_id(), lba, buffer, Some(guard))
}

pub fn write_sectors_for(id: BlockId, lba: u64, buffer: &[u8]) -> Result<(), BlockError> {
    write_sectors_for_guarded(id, lba, buffer, None)
}

fn write_sectors_for_guarded(
    id: BlockId,
    lba: u64,
    buffer: &[u8],
    mut guard: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(), BlockError> {
    let result = transfer_sectors(buffer.len())
        .and_then(|sectors| check_span_for_guarded(id, lba, sectors, guard.as_deref_mut()))
        .and_then(|(found, lba)| {
            check_installer_dispatch(found.backend, guard.as_deref_mut())?;
            if !WRITES_BUILT || !found.writable {
                return Err(BlockError::ReadOnly);
            }
            match found.backend {
                Backend::Ata => ata::write_sectors(lba, buffer),
                Backend::Nvme => nvme::write_sectors(lba, buffer).map_err(nvme_error),
                Backend::Ahci => {
                    ahci_block::write_sectors_guarded(lba, buffer, guard).map_err(ahci_error)
                }
                Backend::Ram => ram_block::write(ram_image(), lba, buffer).map_err(ram_error),
                Backend::Virtio => virtio_blk_pci::write_sectors(lba, buffer).map_err(virtio_error),
            }
        });
    if result.is_ok() && matches!(id, BlockId::MaintenanceTarget { .. }) {
        unsafe {
            *core::ptr::addr_of_mut!(MAINTENANCE_WRITES) += 1;
        }
    }
    counted(result, |stats| stats.writes += 1)
}

/// Writes consecutive sectors to the ordinary RAM identity.
pub fn write_sectors(lba: u64, buffer: &[u8]) -> Result<(), BlockError> {
    write_sectors_for(ram_id(), lba, buffer)
}

pub(crate) fn write_sectors_guarded(
    lba: u64,
    buffer: &[u8],
    guard: &mut ahci_block::InstallerGuard<'_>,
) -> Result<(), BlockError> {
    write_sectors_for_guarded(ram_id(), lba, buffer, Some(guard))
}

pub fn flush_for(id: BlockId) -> Result<(), BlockError> {
    flush_for_guarded(id, None)
}

fn flush_for_guarded(
    id: BlockId,
    mut guard: Option<&mut ahci_block::InstallerGuard<'_>>,
) -> Result<(), BlockError> {
    crate::contain::poll();
    kernel_lock::assert_bsp_device_access();
    check_installer_dispatch(Backend::Ahci, guard.as_deref_mut())?;
    let result = unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(id)
        .copied()
        .map_err(resolve_error)
        .and_then(|found| {
            check_installer_dispatch(found.backend, guard.as_deref_mut())?;
            if !WRITES_BUILT || !found.writable {
                return Err(BlockError::ReadOnly);
            }
            match found.backend {
                Backend::Ata => ata::flush(),
                Backend::Nvme => nvme::flush().map_err(nvme_error),
                Backend::Ahci => ahci_block::flush_guarded(guard).map_err(ahci_error),
                // Every completed write is already in the image; there is
                // no cache between the CPU and it, and nothing more durable
                // to reach.
                Backend::Ram => Ok(()),
                // VIRTIO_BLK_T_FLUSH; a writable virtio device always
                // negotiated VIRTIO_BLK_F_FLUSH (src/virtio_blk_pci.rs).
                Backend::Virtio => virtio_blk_pci::flush().map_err(virtio_error),
            }
        });
    if result.is_ok() && matches!(id, BlockId::MaintenanceTarget { .. }) {
        unsafe {
            *core::ptr::addr_of_mut!(MAINTENANCE_FLUSHES) += 1;
        }
    }
    counted(result, |stats| stats.flushes += 1)
}

/// Asks the ordinary RAM device to make every completed write durable.
pub fn flush() -> Result<(), BlockError> {
    flush_for(ram_id())
}

pub(crate) fn flush_guarded(guard: &mut ahci_block::InstallerGuard<'_>) -> Result<(), BlockError> {
    flush_for_guarded(ram_id(), Some(guard))
}

/// The installed profile publishes only a partition, after scanning readable disks, a unique GUID match, re-identification and a second GPT check.
pub fn discover_root(
    request: absd_kernel::root_binding::Request,
    nvme_write: Option<&[u8]>,
    declaration: Declaration,
    rescue_media: bool,
) -> Result<u64, BlockError> {
    let guid = request.root.guid;
    let inventory = crate::storage_scan::Inventory::scan(Some(request), [None; 2]);
    crate::report_boot_stack();
    if inventory.count() != 1 {
        serial::write("BLOCK PARTITION REFUSED missing, ambiguous or incomplete root inventory\n");
        return Err(BlockError::Absent);
    }
    let choice = inventory.choose(0).ok_or(BlockError::Absent)?;
    if let Some(encoded) = nvme_write
        && (!choice.path.nvme
            || !absd_kernel::native_installer::matches_nvme(choice.identity.serial(), encoded))
    {
        serial::write("BLOCK PARTITION REFUSED NVMe declaration mismatch\n");
        return Err(BlockError::Absent);
    }
    if declaration != Declaration::None || choice.inspected.is_none() {
        return Err(BlockError::Absent);
    }
    let provisional = choice.activate().ok_or(BlockError::Device)?;
    let backend = if choice.path.nvme {
        Backend::Nvme
    } else {
        Backend::Ahci
    };
    let result = publish_as(
        Device {
            backend,
            base: 0,
            partitioned: false,
            sectors: choice.identity.sectors,
            writable: choice.identity.writable,
            fence: provisional,
        },
        Some(guid),
        Publication::Ram,
        Some((&choice, rescue_media)),
    );
    if result.is_err() {
        if choice.path.nvme {
            nvme::withdraw_failed_probe();
        } else {
            ahci_block::withdraw_failed_probe();
        }
    } else if !choice.path.nvme {
        // SAFETY: serialized boot, after both GPT checks and before init.
        unsafe {
            *core::ptr::addr_of_mut!(AHCI_IDENTITY) = Some(choice.identity);
        }
    }
    result
}
