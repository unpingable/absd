//! virtio-blk as a block backend (#232, increment 1): the kernel half.
//! `absd_kernel::virtio_blk` holds the driver (feature negotiation, queue 0,
//! requests and every check on what the device returns); this file finds
//! the PCI function, maps its modern VirtIO capability regions
//! (`sound_pci::Capabilities`, the layout parser shared with virtio-sound),
//! and supplies MMIO, the wait bound and the DMA arm.
//!
//! Selection is by name only, like AHCI: `virtio-blk=SERIAL` (read-only) or
//! `virtio-blk-write=SERIAL` (writable), matched against the device's GET_ID
//! serial. A boot that names a virtio disk probes nothing else.
//!
//! Authority (#232): bus mastering is armed through `dma::arm_in_vm` with
//! `dma_policy::VIRTIO_BLK`, which needs a `VmEnvelopeObserved` token, so
//! this driver arms only in a KVM guest on QEMU q35 (detected, not
//! verified). The declaration is `Assumed(VmTrusted)`, never `Contained`;
//! the storage fence stays `none`. MSI and MSI-X must be off as found and
//! INTx is masked by the arm: completion is polled, never interrupt-driven.
//! Waits spin and never halt: a tick bound while the timer runs and the
//! TSC backstop AHCI uses if it does not.
//!
//! Failure: a refused probe or a device fault writes FAILED and clears bus
//! mastering; the static ring stays the device's for the rest of the boot
//! and nothing is retried.

use crate::{mmio, pci};
use absd_kernel::ahci_command::{self, Selection};
use absd_kernel::dma_policy::{self, VmEnvelopeObserved};
use absd_kernel::pci_interrupt::{self, ConfigSpace};
use absd_kernel::rtl8125_pci;
use absd_kernel::sound_pci::{self, Bar, Capabilities};
use absd_kernel::syscall::BLOCK_SECTOR_BYTES;
use absd_kernel::virtio_blk::{self, Driver, Ring, Transport};
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::Ordering;

const VENDOR: u16 = 0x1af4;
/// Modern-only (`disable-legacy=on`) and transitional virtio-blk.
const DEVICE_IDS: [u16; 2] = [0x1042, 0x1001];
/// Ticks (~1 ms) any one wait (reset, a request) may take.
const WAIT_TICKS: u64 = 10_000;
/// Device-configuration bytes the driver reads: capacity at 0, blk_size at 20.
const CONFIG_BYTES: u32 = 24;
/// A finite mapping bound for each capability region (QEMU uses 4 KiB).
const REGION_LIMIT: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Claim(pci::ClaimError),
    /// The VM envelope check (`rtl8125_pci::containment`) did not pass.
    Envelope(rtl8125_pci::Uncontained),
    /// MSI or MSI-X enabled as found, or the capability walk failed.
    Interrupts,
    Capabilities(sound_pci::Error),
    Bar,
    /// A capability region larger than the mapping bound, or a device
    /// configuration shorter than [`CONFIG_BYTES`].
    Region,
    Map,
    Init(virtio_blk::Refusal),
    /// GET_ID failed.
    Identify(virtio_blk::Error),
    /// The device's serial is not the one the boot named.
    NotSelected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtioError {
    Absent,
    OutOfRange,
    ReadOnly,
    Refused(Refusal),
    /// The device reported IOERR (1) or UNSUPP (2).
    Device(u8),
    /// The driver is quarantined (this call or an earlier one).
    Failed,
}

#[derive(Clone, Copy, Debug)]
pub struct Identity {
    pub pci: pci::Function,
    pub device: u16,
    pub serial: [u8; virtio_blk::ID_BYTES],
    pub sectors: u64,
    pub writable: bool,
    /// The device offered RO.
    pub device_read_only: bool,
    pub flush: bool,
}

impl Identity {
    pub fn serial(&self) -> &[u8] {
        ahci_command::trim(&self.serial)
    }
}

static RING: Ring = Ring::new();

struct Mmio {
    function: pci::Function,
    caps: Capabilities,
    notify: u64,
    observed: Option<VmEnvelopeObserved>,
    start_ticks: u64,
    start_tsc: u64,
}

struct Backend {
    driver: Driver<'static, Mmio>,
    function: pci::Function,
    writable: bool,
}

static mut BACKEND: Option<Backend> = None;

fn backend() -> Option<&'static mut Backend> {
    crate::kernel_lock::assert_bsp_device_access();
    unsafe { (*addr_of_mut!(BACKEND)).as_mut() }
}

fn ticks() -> u64 {
    crate::timer_ticks.load(Ordering::Relaxed)
}

fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

// Every offset is a VirtIO common-configuration field below 56, the
// minimum length `Capabilities::parse` admits, and the device offsets are
// below CONFIG_BYTES, checked in `probe`.
impl Transport for Mmio {
    fn read8(&mut self, offset: u16) -> u8 {
        unsafe { read_volatile((self.caps.common.address + u64::from(offset)) as *const u8) }
    }
    fn read16(&mut self, offset: u16) -> u16 {
        unsafe { read_volatile((self.caps.common.address + u64::from(offset)) as *const u16) }
    }
    fn read32(&mut self, offset: u16) -> u32 {
        unsafe { read_volatile((self.caps.common.address + u64::from(offset)) as *const u32) }
    }
    fn write8(&mut self, offset: u16, value: u8) {
        unsafe {
            write_volatile(
                (self.caps.common.address + u64::from(offset)) as *mut u8,
                value,
            )
        }
    }
    fn write16(&mut self, offset: u16, value: u16) {
        unsafe {
            write_volatile(
                (self.caps.common.address + u64::from(offset)) as *mut u16,
                value,
            )
        }
    }
    fn write32(&mut self, offset: u16, value: u32) {
        unsafe {
            write_volatile(
                (self.caps.common.address + u64::from(offset)) as *mut u32,
                value,
            )
        }
    }
    fn config_read32(&mut self, offset: u16) -> u32 {
        if u32::from(offset) + 4 > CONFIG_BYTES {
            return u32::MAX;
        }
        unsafe { read_volatile((self.caps.device.address + u64::from(offset)) as *const u32) }
    }
    fn set_notify(&mut self, notify_off: u16) -> bool {
        match self.caps.notification(notify_off) {
            Ok(address) => {
                self.notify = address;
                true
            }
            Err(_) => false,
        }
    }
    fn notify(&mut self) {
        unsafe { write_volatile(self.notify as *mut u16, 0) }
    }
    fn arm_dma(&mut self) -> bool {
        // One arm per probe: the token is spent here.
        let Some(observed) = self.observed.take() else {
            return false;
        };
        crate::dma::arm_in_vm(self.function, &dma_policy::VIRTIO_BLK, &observed).is_ok()
            && pci::bus_master(self.function)
    }
    fn start_wait(&mut self) {
        self.start_ticks = ticks();
        self.start_tsc = tsc();
    }
    fn keep_waiting(&mut self) -> bool {
        core::hint::spin_loop();
        ticks().wrapping_sub(self.start_ticks) <= WAIT_TICKS
            && tsc().wrapping_sub(self.start_tsc)
                <= WAIT_TICKS.saturating_mul(crate::ahci::TSC_PER_TICK_BACKSTOP)
    }
}

struct Config(pci::Function);
impl ConfigSpace for Config {
    fn read32(&mut self, offset: u8) -> u32 {
        pci::read32(self.0, offset)
    }
}

fn refused(function: pci::Function, refusal: Refusal) -> VirtioError {
    pci::disable_dma(function);
    VirtioError::Refused(refusal)
}

/// Finds, initializes and identifies the one virtio-blk function; it becomes
/// the backend only if its serial is the selected one.
pub fn probe(selection: Selection) -> Result<Identity, VirtioError> {
    crate::kernel_lock::assert_bsp_device_access();
    if backend().is_some() {
        return Err(VirtioError::Failed);
    }
    let function = DEVICE_IDS
        .iter()
        .find_map(|&id| pci::find_id(VENDOR, id))
        .ok_or(VirtioError::Absent)?;
    let (_, device) = pci::ids(function);
    pci::claim(function, "virtio-blk")
        .map_err(|error| VirtioError::Refused(Refusal::Claim(error)))?;
    pci::disable_dma(function);
    let host_bridge = pci::read32(
        pci::Function {
            bus: 0,
            device: 0,
            function: 0,
        },
        0,
    );
    let observed = rtl8125_pci::containment(&rtl8125_pci::Envelope::probe(host_bridge))
        .map_err(|why| refused(function, Refusal::Envelope(why)))?;
    match pci_interrupt::discover(&mut Config(function)) {
        Ok(caps)
            if !caps.msi.is_some_and(|msi| msi.enabled)
                && !caps.msix.is_some_and(|msix| msix.enabled) => {}
        _ => return Err(refused(function, Refusal::Interrupts)),
    }
    let mut config = [0u8; 256];
    for i in (0..256).step_by(4) {
        config[i..i + 4].copy_from_slice(&pci::read32(function, i as u8).to_le_bytes());
    }
    let mut bars = [None; 6];
    let mut i = 0;
    while i < 6 {
        let raw = pci::read32(function, 0x10 + 4 * i as u8);
        let wide = raw & 1 == 0 && (raw >> 1) & 3 == 2;
        if let Ok(base) = pci::memory_bar(function, i as u8) {
            let size = pci::memory_bar_size(function, i as u8)
                .map_err(|_| refused(function, Refusal::Bar))?;
            bars[i] = Some(Bar { base, size });
        }
        i += if wide { 2 } else { 1 };
    }
    let mut caps = Capabilities::parse(&config, bars)
        .map_err(|error| refused(function, Refusal::Capabilities(error)))?;
    if caps.device.length < CONFIG_BYTES {
        return Err(refused(function, Refusal::Region));
    }
    for region in [
        &mut caps.common,
        &mut caps.notify,
        &mut caps.isr,
        &mut caps.device,
    ] {
        if region.length > REGION_LIMIT {
            return Err(refused(function, Refusal::Region));
        }
        region.address = mmio::map(
            region.address,
            u64::from(region.length),
            mmio::Cache::Uncached,
        )
        .map_err(|_| refused(function, Refusal::Map))?;
    }
    pci::enable_memory(function);
    let transport = Mmio {
        function,
        caps,
        notify: 0,
        observed: Some(observed),
        start_ticks: 0,
        start_tsc: 0,
    };
    let mut driver = Driver::start(transport, &RING)
        .map_err(|refusal| refused(function, Refusal::Init(refusal)))?;
    let serial = match driver.identify() {
        Ok(serial) => serial,
        Err(error) => {
            driver.quarantine();
            return Err(refused(function, Refusal::Identify(error)));
        }
    };
    if !ahci_command::serial_matches(&serial, selection.serial) {
        driver.quarantine();
        return Err(refused(function, Refusal::NotSelected));
    }
    // Writable only when selected for writing, in a build that writes, on a
    // device that is not read-only and can make writes stable (FLUSH).
    let writable = selection.writable
        && crate::block::WRITES_BUILT
        && !driver.read_only()
        && driver.flush_supported();
    let identity = Identity {
        pci: function,
        device,
        serial,
        sectors: driver.capacity(),
        writable,
        device_read_only: driver.read_only(),
        flush: driver.flush_supported(),
    };
    unsafe {
        *addr_of_mut!(BACKEND) = Some(Backend {
            driver,
            function,
            writable,
        });
    }
    Ok(identity)
}

/// Quarantine after a failed proving read; the ring stays pinned.
pub fn withdraw_failed_probe() {
    if let Some(found) = backend() {
        found.driver.quarantine();
        pci::disable_dma(found.function);
    }
}

fn with_backend(
    op: impl FnOnce(&mut Driver<'static, Mmio>, bool) -> Result<(), virtio_blk::Error>,
) -> Result<(), VirtioError> {
    let found = backend().ok_or(VirtioError::Absent)?;
    let result = op(&mut found.driver, found.writable);
    if found.driver.failed() {
        // Bus mastering off after any quarantine (a fault in this call).
        pci::disable_dma(found.function);
    }
    result.map_err(|error| match error {
        virtio_blk::Error::OutOfRange => VirtioError::OutOfRange,
        virtio_blk::Error::ReadOnly | virtio_blk::Error::NoFlush => VirtioError::ReadOnly,
        virtio_blk::Error::Device(status) => VirtioError::Device(status),
        virtio_blk::Error::Fault(_) | virtio_blk::Error::Failed => VirtioError::Failed,
    })
}

pub fn read_sectors(lba: u64, buffer: &mut [u8]) -> Result<(), VirtioError> {
    with_backend(|driver, _| driver.read(lba, buffer))
}

pub fn read_sector(lba: u64, buffer: &mut [u8; BLOCK_SECTOR_BYTES]) -> Result<(), VirtioError> {
    read_sectors(lba, buffer)
}

pub fn write_sectors(lba: u64, buffer: &[u8]) -> Result<(), VirtioError> {
    with_backend(|driver, writable| {
        if !writable {
            return Err(virtio_blk::Error::ReadOnly);
        }
        driver.write(lba, buffer)
    })
}

pub fn write_sector(lba: u64, buffer: &[u8; BLOCK_SECTOR_BYTES]) -> Result<(), VirtioError> {
    write_sectors(lba, buffer)
}

pub fn flush() -> Result<(), VirtioError> {
    with_backend(|driver, writable| {
        if !writable {
            return Err(virtio_blk::Error::ReadOnly);
        }
        driver.flush()
    })
}
