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

use core::fmt::Write;

use absd_kernel::amdvi::scope::Driver;
use absd_kernel::syscall::{
    BLOCK_MAX_READ_SECTORS, BLOCK_MAX_TRANSFER_SECTORS, BLOCK_SECTOR_BYTES,
};

pub use absd_kernel::maintenance_target::BlockId;
use absd_kernel::maintenance_target::{
    DeviceIdentity, MaintenanceInfo, PartitionRange, Registry, ResolveError,
};
use absd_kernel::storage_fence::{self, Declaration, Fence};

use crate::kernel_lock::{self, WaitSite};
use crate::serial::{self, Serial};
use crate::{ahci_block, ata, nvme, virtio_blk_pci};
use absd_kernel::ahci_command;
use absd_kernel::gpt;
use absd_kernel::handle::Object;
use absd_kernel::ram_block;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockError {
    /// No device answered the probe, or no device was ever found.
    Absent,
    /// The requested sector is outside the device.
    OutOfRange,
    /// The device reported an error for this request.
    Device,
    /// The device did not reach the expected state within the poll bound.
    Timeout,
    /// The device was not selected as writable at boot.
    ReadOnly,
    /// The target generation carried by the handle has been retired.
    Retired,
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
    /// Times the driver slept for an interrupt while a request was pending.
    pub waits: u64,
}

static mut STATS: BlockStats = BlockStats {
    reads: 0,
    writes: 0,
    flushes: 0,
    errors: 0,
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
    match result {
        Ok(value) => {
            count(update);
            Ok(value)
        }
        Err(error) => {
            count(|stats| stats.errors += 1);
            Err(error)
        }
    }
}

/// Sleeps until the next interrupt (a device completion, or the timer).
/// Legacy ATA uses this IRQ wait. NVMe uses `poll_for_tick`, whose cycle
/// bound still permits refusal when PIT delivery stops.
pub fn wait_for_interrupt(site: WaitSite) {
    count(|stats| stats.waits += 1);
    kernel_lock::wait_for_irq(site);
}

/// Count a bounded, non-halting tick wait for polled NVMe commands.
pub fn poll_for_tick(site: WaitSite) -> bool {
    count(|stats| stats.waits += 1);
    kernel_lock::poll_for_tick(site)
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
        nvme::NvmeError::Timeout(_) => BlockError::Timeout,
        nvme::NvmeError::Refused(_) | nvme::NvmeError::Fatal | nvme::NvmeError::Command { .. } => {
            BlockError::Device
        }
    }
}

fn ahci_error(error: ahci_block::AhciError) -> BlockError {
    match error {
        ahci_block::AhciError::Absent => BlockError::Absent,
        ahci_block::AhciError::OutOfRange => BlockError::OutOfRange,
        ahci_block::AhciError::ReadOnly => BlockError::ReadOnly,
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
pub fn probe(
    nvme_write: Option<&[u8]>,
    ahci: AhciOptions,
    virtio: VirtioOptions,
    declaration: Declaration,
    partition: Option<&[u8]>,
    module: Option<ram_block::Module>,
) -> Result<u64, BlockError> {
    // A `dma-contain` boot has no storage fallback: only the named target.
    // The experimental RAM module is exempt on purpose: the gate keeps a
    // contained boot from starting a storage controller it did not name,
    // and a module is RAM the CPU writes, not a controller. AHCI stays
    // unadmitted (dma_contain::check_options refuses the words together;
    // the device-layer check below is the same rule).
    if module.is_none()
        && crate::contain::active()
        && (crate::contain::named(Driver::Ahci).is_none()
            || (ahci.disk.is_none() && ahci.write.is_none()))
    {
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
    let virtio_named = virtio.disk.is_some() || virtio.write.is_some();
    if let Some(module) = module {
        if ahci.disk.is_some() || ahci.write.is_some() || nvme_write.is_some() || virtio_named {
            serial::write("BLOCK MODULE REFUSED another-device-selected\n");
            return Err(BlockError::Absent);
        }
        return probe_ram(module, declaration, partition);
    }
    if virtio_named {
        if ahci.disk.is_some() || ahci.write.is_some() {
            serial::write("VIRTIO BLK REFUSED another-device-selected\n");
            return Err(BlockError::Absent);
        }
        if nvme_write.is_some() {
            serial::write("NVME WRITE OPTION IGNORED: a virtio disk is selected\n");
        }
        return probe_virtio(virtio, declaration, partition);
    }
    if ahci.disk.is_some() || ahci.write.is_some() {
        if nvme_write.is_some() {
            serial::write("NVME WRITE OPTION IGNORED: an AHCI disk is selected\n");
        }
        return probe_ahci(ahci, declaration, partition);
    }
    if !WRITES_BUILT && nvme_write.is_some() {
        serial::write("NVME WRITE OPTION IGNORED: read-only build\n");
    }
    let nvme_write = if WRITES_BUILT { nvme_write } else { None };
    match nvme::probe(nvme_write) {
        Ok(identity) => {
            let function = identity.pci;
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
                    // A probe that returned the identity completed the
                    // disable handshake (nvme::disable_before_probe) before
                    // rebuilding its queues or enabling DMA.
                    fence: storage_fence::classify(
                        storage_fence::Backend::Nvme,
                        identity.writable,
                        declaration,
                        true,
                    ),
                },
                partition,
            );
        }
        Err(nvme::NvmeError::Absent) => {}
        Err(error) => {
            serial::write("NVME UNAVAILABLE ");
            let _ = write!(Serial, "{error:?}");
            serial::write("\n");
        }
    }
    let sectors = ata::probe()?;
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
    let identity = match virtio_blk_pci::probe(selection) {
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

fn probe_ahci(
    options: AhciOptions,
    declaration: Declaration,
    partition: Option<gpt::Guid>,
) -> Result<u64, BlockError> {
    probe_ahci_as(options, declaration, partition, Publication::Ram)
}

fn probe_ahci_as(
    options: AhciOptions,
    declaration: Declaration,
    partition: Option<gpt::Guid>,
    publication: Publication,
) -> Result<u64, BlockError> {
    if !WRITES_BUILT && options.write.is_some() {
        serial::write("AHCI WRITE OPTION IGNORED: read-only build\n");
    }
    let selection = match ahci_command::select(options.disk, options.write, WRITES_BUILT) {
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
    let found = match crate::contain::named(Driver::Ahci) {
        Some(function) => ahci_block::probe_contained(function, selection),
        None => ahci_block::probe(selection),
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
            // Port stop and start only: no COMRESET, no HBA reset.
            fence: storage_fence::classify(
                storage_fence::Backend::Ahci,
                identity.writable,
                declaration,
                false,
            ),
        },
        partition,
        publication,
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
    publish_as(whole, partition, Publication::Ram)
}

fn publish_as(
    whole: Device,
    partition: Option<gpt::Guid>,
    publication: Publication,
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
    let found = match gpt::locate(whole.sectors, &target, |lba, buffer: &mut [u8]| {
        read_whole_device(whole.backend, lba, buffer)
    }) {
        Ok(found) => found,
        Err(refusal) => {
            let _ = writeln!(Serial, "BLOCK PARTITION REFUSED {refusal}");
            return Err(BlockError::Absent);
        }
    };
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
    crate::contain::poll();
    kernel_lock::assert_bsp_device_access();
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

pub fn read_sectors_for(id: BlockId, lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    // The span is resolved before the length is held to the backend's
    // limit, and both before any backend call: a read longer than this
    // device's backend takes is refused with no transfer command issued
    // (resolution itself services containment, as for every request).
    let result = read_transfer_sectors(buffer.len(), MAX_READ_SECTORS)
        .and_then(|sectors| check_span_for(id, lba, sectors).map(|found| (found, sectors)))
        .and_then(|((found, lba), sectors)| {
            if sectors > read_limit(found.backend) {
                long_read_refused(found.backend);
                return Err(BlockError::OutOfRange);
            }
            Ok((found, lba))
        })
        .and_then(|(found, lba)| match found.backend {
            Backend::Ata => ata::read_sectors(lba, buffer),
            Backend::Nvme => nvme::read_sectors(lba, buffer).map_err(nvme_error),
            Backend::Ahci => ahci_block::read_sectors(lba, buffer).map_err(ahci_error),
            Backend::Ram => ram_block::read(ram_image(), lba, buffer).map_err(ram_error),
            Backend::Virtio => virtio_blk_pci::read_sectors(lba, buffer).map_err(virtio_error),
        });
    counted(result, |stats| stats.reads += 1)
}

/// Reads consecutive sectors from the ordinary RAM identity.
pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), BlockError> {
    read_sectors_for(ram_id(), lba, buffer)
}

pub fn write_sectors_for(id: BlockId, lba: u64, buffer: &[u8]) -> Result<(), BlockError> {
    let result = transfer_sectors(buffer.len())
        .and_then(|sectors| check_span_for(id, lba, sectors))
        .and_then(|(found, lba)| {
            if !WRITES_BUILT || !found.writable {
                return Err(BlockError::ReadOnly);
            }
            match found.backend {
                Backend::Ata => ata::write_sectors(lba, buffer),
                Backend::Nvme => nvme::write_sectors(lba, buffer).map_err(nvme_error),
                Backend::Ahci => ahci_block::write_sectors(lba, buffer).map_err(ahci_error),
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

pub fn flush_for(id: BlockId) -> Result<(), BlockError> {
    crate::contain::poll();
    kernel_lock::assert_bsp_device_access();
    let result = unsafe { &*core::ptr::addr_of!(REGISTRY) }
        .resolve(id)
        .copied()
        .map_err(resolve_error)
        .and_then(|found| {
            if !WRITES_BUILT || !found.writable {
                return Err(BlockError::ReadOnly);
            }
            match found.backend {
                Backend::Ata => ata::flush(),
                Backend::Nvme => nvme::flush().map_err(nvme_error),
                Backend::Ahci => ahci_block::flush().map_err(ahci_error),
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
