//! virtio-blk over the modern VirtIO 1.x PCI transport (VirtIO 1.2 sections
//! 2.7, 3.1, 4.1 and 5.2): the device-facing half of the block backend,
//! host-tested against a simulated device (the tests below) that reads the
//! rings this code writes. The kernel glue (src/virtio_blk_pci.rs) finds the
//! PCI function, maps the capability regions, implements [`Transport`] with
//! MMIO and arms DMA; everything that decides what to believe of the device
//! is here.
//!
//! One split virtqueue of [`QUEUE_ENTRIES`] entries, one request at a time,
//! polled with interrupts off (no MSI-X vector, available-ring
//! NO_INTERRUPT). A request is a fixed chain: descriptor 0 the 16-byte
//! header, descriptor 1 the one-page bounce buffer (absent for FLUSH),
//! descriptor 2 the status byte. Transfers are one to [`MAX_SECTORS`]
//! 512-byte sectors.
//!
//! What is believed: a request succeeds only when the device returned the
//! published head, advanced the used index by exactly one, reported a used
//! length equal to the chain's whole device-writable length (data plus
//! status), and wrote status OK. IOERR and UNSUPP fail that request only.
//! Anything else (a short or long used length, a foreign head, a jump in the
//! used index, an undefined status, DEVICE_NEEDS_RESET or FAILED in the
//! device status, a wait past its bound) quarantines the driver: FAILED is
//! added to the device status, the device is reset (status 0, waited for
//! within the bound), every later call is refused without touching the
//! device, and the ring stays pinned for the rest of the boot (the glue
//! clears bus mastering; nothing is reused).
//!
//! Features: only VERSION_1 (required), and RO and FLUSH when offered, are
//! ever written back; an offered ACCESS_PLATFORM is refused (this driver
//! hands the device physical addresses), as is a device without VERSION_1
//! (legacy). The driver features are read back and must equal what was
//! written, and the device must keep FEATURES_OK.

use core::cell::UnsafeCell;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

pub const SECTOR_BYTES: usize = 512;
pub const MAX_SECTORS: usize = 8;
const DATA_BYTES: usize = SECTOR_BYTES * MAX_SECTORS;
/// Entries in queue 0. A power of two (split rings, VirtIO 1.2 2.7) that
/// holds one three-descriptor chain.
pub const QUEUE_ENTRIES: u16 = 4;
const N: usize = QUEUE_ENTRIES as usize;
/// Bytes of a GET_ID reply (VirtIO 1.2 5.2.6).
pub const ID_BYTES: usize = 20;

pub const F_RO: u64 = 1 << 5;
pub const F_BLK_SIZE: u64 = 1 << 6;
pub const F_FLUSH: u64 = 1 << 9;
pub const F_VERSION_1: u64 = 1 << 32;
pub const F_ACCESS_PLATFORM: u64 = 1 << 33;
/// Offered bits this driver may accept. Everything else is never written.
const ACCEPTABLE: u64 = F_VERSION_1 | F_RO | F_FLUSH;

pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_NEEDS_RESET: u8 = 0x40;
pub const STATUS_FAILED: u8 = 0x80;

/// Common configuration offsets (VirtIO 1.2 4.1.4.3).
pub mod common {
    pub const DEVICE_FEATURE_SELECT: u16 = 0;
    pub const DEVICE_FEATURE: u16 = 4;
    pub const DRIVER_FEATURE_SELECT: u16 = 8;
    pub const DRIVER_FEATURE: u16 = 12;
    pub const MSIX_CONFIG: u16 = 16;
    pub const NUM_QUEUES: u16 = 18;
    pub const DEVICE_STATUS: u16 = 20;
    pub const CONFIG_GENERATION: u16 = 21;
    pub const QUEUE_SELECT: u16 = 22;
    pub const QUEUE_SIZE: u16 = 24;
    pub const QUEUE_MSIX_VECTOR: u16 = 26;
    pub const QUEUE_ENABLE: u16 = 28;
    pub const QUEUE_NOTIFY_OFF: u16 = 30;
    pub const QUEUE_DESC: u16 = 32;
    pub const QUEUE_DRIVER: u16 = 40;
    pub const QUEUE_DEVICE: u16 = 48;
}
/// virtio-blk device configuration offsets (VirtIO 1.2 5.2.4).
const CONFIG_CAPACITY: u16 = 0;
const CONFIG_BLK_SIZE: u16 = 20;
const NO_VECTOR: u16 = 0xffff;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const T_GET_ID: u32 = 8;
pub const S_OK: u8 = 0;
pub const S_IOERR: u8 = 1;
pub const S_UNSUPP: u8 = 2;

const DESC_NEXT: u16 = 1;
const DESC_WRITE: u16 = 2;
const AVAIL_NO_INTERRUPT: u16 = 1;
/// Waiting polls between device-status reads.
const STATUS_POLL_INTERVAL: u32 = 64;

/// Register access and waiting, supplied by the kernel glue (MMIO) or a host
/// model. Common-configuration offsets are those in [`common`]; the glue
/// bounds them to the mapped capability regions.
pub trait Transport {
    fn read8(&mut self, offset: u16) -> u8;
    fn read16(&mut self, offset: u16) -> u16;
    fn read32(&mut self, offset: u16) -> u32;
    fn write8(&mut self, offset: u16, value: u8);
    fn write16(&mut self, offset: u16, value: u16);
    fn write32(&mut self, offset: u16, value: u32);
    /// A 32-bit read of the device-specific configuration.
    fn config_read32(&mut self, offset: u16) -> u32;
    /// Record queue 0's notify offset; false if it lies outside the notify
    /// region.
    fn set_notify(&mut self, notify_off: u16) -> bool;
    /// Notify queue 0 at the recorded address.
    fn notify(&mut self);
    /// Admit bus mastering through the DMA seam; false if refused.
    fn arm_dma(&mut self) -> bool;
    /// Start the bound of one wait.
    fn start_wait(&mut self);
    /// One polling step: false once the bound started by `start_wait` is
    /// spent.
    fn keep_waiting(&mut self) -> bool;
}

/// Why initialization refused the device. The driver wrote FAILED.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The device did not read back status 0 after reset within the bound.
    ResetTimeout,
    /// VERSION_1 not offered: a legacy-only device.
    Legacy,
    /// An offered feature this driver cannot ignore (ACCESS_PLATFORM).
    Feature(u64),
    /// The driver features read back differ from those written.
    FeatureEcho {
        written: u64,
        read: u64,
    },
    /// The device cleared FEATURES_OK.
    FeaturesRejected(u8),
    NoQueue,
    /// Queue 0's maximum size is zero (unavailable) or below [`QUEUE_ENTRIES`].
    QueueSize(u16),
    /// Queue 0's size read back after the driver wrote [`QUEUE_ENTRIES`]
    /// is something else: the device would index rings of another size.
    QueueSizeEcho(u16),
    /// Queue 0 reads enabled right after a reset.
    QueueEnabled,
    /// The notify offset is outside the notify region.
    Notify,
    /// The configuration generation changed on every bounded attempt.
    ConfigUnstable,
    /// BLK_SIZE offered with a logical block size other than 512.
    BlockSize(u32),
    Capacity,
    /// The DMA seam refused bus mastering.
    Dma,
    /// Device status after DRIVER_OK lacks it or has NEEDS_RESET/FAILED.
    DeviceStatus(u8),
}

/// Device behaviour that quarantines the driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    /// The used index moved by other than one for one published chain.
    UsedIndex { consumed: u16, observed: u16 },
    /// The used element names a head other than the published one.
    UsedId(u32),
    /// The used length is not the chain's whole device-writable length.
    UsedLength { expected: u32, reported: u32 },
    /// A status byte VirtIO does not define.
    Status(u8),
    /// NEEDS_RESET or FAILED set, or DRIVER_OK clear.
    DeviceStatus(u8),
    /// No completion within the wait bound.
    Timeout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not a whole number of sectors, more than [`MAX_SECTORS`], or past
    /// the capacity.
    OutOfRange,
    /// RO negotiated: the device refuses writes.
    ReadOnly,
    /// FLUSH was not offered.
    NoFlush,
    /// The device reported IOERR or UNSUPP for this request only.
    Device(u8),
    /// This call quarantined the driver.
    Fault(Fault),
    /// An earlier fault quarantined the driver.
    Failed,
}

/// Negotiation over the offered feature bits: the bits to write back.
pub fn negotiate(offered: u64) -> Result<u64, Refusal> {
    if offered & F_VERSION_1 == 0 {
        return Err(Refusal::Legacy);
    }
    if offered & F_ACCESS_PLATFORM != 0 {
        return Err(Refusal::Feature(F_ACCESS_PLATFORM));
    }
    Ok(offered & ACCEPTABLE)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Descriptor {
    address: u64,
    length: u32,
    flags: u16,
    next: u16,
}
#[repr(C)]
struct Available {
    flags: u16,
    index: u16,
    ring: [u16; N],
    used_event: u16,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct UsedElement {
    id: u32,
    length: u32,
}
#[repr(C, align(4))]
struct Used {
    flags: u16,
    index: u16,
    ring: [UsedElement; N],
    avail_event: u16,
}
#[repr(C)]
struct Header {
    kind: u32,
    reserved: u32,
    sector: u64,
}
#[repr(C, align(4096))]
struct Page([u8; DATA_BYTES]);
#[repr(C, align(4096))]
struct Memory {
    data: Page,
    descriptors: [Descriptor; N],
    available: Available,
    used: Used,
    header: Header,
    status: u8,
}

/// The device-shared memory of one queue: rings, header, status byte and the
/// bounce page. Interior mutable, never behind an exclusive reference: the
/// device writes it. The kernel keeps one in a static (identity-mapped, so
/// its address is the bus address) and serializes access on the BSP.
#[repr(C, align(4096))]
pub struct Ring(UnsafeCell<Memory>);

// The kernel's one static Ring is reached only from the BSP under the block
// layer's device-access assertion, like every other driver's DMA statics.
unsafe impl Sync for Ring {}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

impl Ring {
    pub const fn new() -> Self {
        Ring(UnsafeCell::new(Memory {
            data: Page([0; DATA_BYTES]),
            descriptors: [Descriptor {
                address: 0,
                length: 0,
                flags: 0,
                next: 0,
            }; N],
            available: Available {
                flags: 0,
                index: 0,
                ring: [0; N],
                used_event: 0,
            },
            used: Used {
                flags: 0,
                index: 0,
                ring: [UsedElement { id: 0, length: 0 }; N],
                avail_event: 0,
            },
            header: Header {
                kind: 0,
                reserved: 0,
                sector: 0,
            },
            status: 0,
        }))
    }

    fn memory(&self) -> *mut Memory {
        self.0.get()
    }

    /// (descriptor table, available ring, used ring) addresses.
    pub fn queue_addresses(&self) -> (u64, u64, u64) {
        let m = self.memory();
        unsafe {
            (
                addr_of!((*m).descriptors) as u64,
                addr_of!((*m).available) as u64,
                addr_of!((*m).used) as u64,
            )
        }
    }

    /// The whole region the device may reach: start and length in bytes.
    pub fn extent(&self) -> (u64, usize) {
        (self.memory() as u64, core::mem::size_of::<Memory>())
    }

    /// Zero the rings for a fresh queue; called before the device is given
    /// their addresses.
    fn clear(&self) {
        let m = self.memory();
        unsafe {
            for i in 0..N {
                write_volatile(
                    addr_of_mut!((*m).descriptors[i]),
                    Descriptor {
                        address: 0,
                        length: 0,
                        flags: 0,
                        next: 0,
                    },
                );
                write_volatile(addr_of_mut!((*m).available.ring[i]), 0);
                write_volatile(
                    addr_of_mut!((*m).used.ring[i]),
                    UsedElement { id: 0, length: 0 },
                );
            }
            write_volatile(addr_of_mut!((*m).available.flags), AVAIL_NO_INTERRUPT);
            write_volatile(addr_of_mut!((*m).available.index), 0);
            write_volatile(addr_of_mut!((*m).available.used_event), 0);
            write_volatile(addr_of_mut!((*m).used.flags), 0);
            write_volatile(addr_of_mut!((*m).used.index), 0);
        }
        fence(Ordering::SeqCst);
    }
}

pub struct Driver<'r, T: Transport> {
    transport: T,
    ring: &'r Ring,
    published: u16,
    consumed: u16,
    features: u64,
    capacity: u64,
    reset_confirmed: Option<bool>,
}

impl<'r, T: Transport> Driver<'r, T> {
    /// Device initialization, VirtIO 1.2 3.1.1. On refusal FAILED has been
    /// written; the caller clears bus mastering and keeps `ring` pinned.
    pub fn start(mut transport: T, ring: &'r Ring) -> Result<Self, Refusal> {
        match Self::initialize(&mut transport, ring) {
            Ok((features, capacity)) => Ok(Driver {
                transport,
                ring,
                published: 0,
                consumed: 0,
                features,
                capacity,
                reset_confirmed: None,
            }),
            Err(refusal) => {
                stop(&mut transport);
                Err(refusal)
            }
        }
    }

    fn initialize(t: &mut T, ring: &Ring) -> Result<(u64, u64), Refusal> {
        use common::*;
        t.write8(DEVICE_STATUS, 0);
        t.start_wait();
        while t.read8(DEVICE_STATUS) != 0 {
            if !t.keep_waiting() {
                return Err(Refusal::ResetTimeout);
            }
        }
        t.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE);
        let mut status = STATUS_ACKNOWLEDGE | STATUS_DRIVER;
        t.write8(DEVICE_STATUS, status);
        t.write32(DEVICE_FEATURE_SELECT, 0);
        let low = t.read32(DEVICE_FEATURE);
        t.write32(DEVICE_FEATURE_SELECT, 1);
        let high = t.read32(DEVICE_FEATURE);
        let offered = u64::from(low) | (u64::from(high) << 32);
        let accepted = negotiate(offered)?;
        t.write32(DRIVER_FEATURE_SELECT, 0);
        t.write32(DRIVER_FEATURE, accepted as u32);
        t.write32(DRIVER_FEATURE_SELECT, 1);
        t.write32(DRIVER_FEATURE, (accepted >> 32) as u32);
        t.write32(DRIVER_FEATURE_SELECT, 0);
        let low = t.read32(DRIVER_FEATURE);
        t.write32(DRIVER_FEATURE_SELECT, 1);
        let read = u64::from(low) | (u64::from(t.read32(DRIVER_FEATURE)) << 32);
        if read != accepted {
            return Err(Refusal::FeatureEcho {
                written: accepted,
                read,
            });
        }
        status |= STATUS_FEATURES_OK;
        t.write8(DEVICE_STATUS, status);
        let observed = t.read8(DEVICE_STATUS);
        if observed & STATUS_FEATURES_OK == 0 {
            return Err(Refusal::FeaturesRejected(observed));
        }
        if observed & (STATUS_NEEDS_RESET | STATUS_FAILED) != 0 {
            return Err(Refusal::DeviceStatus(observed));
        }

        if t.read16(NUM_QUEUES) == 0 {
            return Err(Refusal::NoQueue);
        }
        t.write16(MSIX_CONFIG, NO_VECTOR);
        t.write16(QUEUE_SELECT, 0);
        let size = t.read16(QUEUE_SIZE);
        if size < QUEUE_ENTRIES {
            return Err(Refusal::QueueSize(size));
        }
        if t.read16(QUEUE_ENABLE) != 0 {
            return Err(Refusal::QueueEnabled);
        }
        t.write16(QUEUE_SIZE, QUEUE_ENTRIES);
        let echoed = t.read16(QUEUE_SIZE);
        if echoed != QUEUE_ENTRIES {
            return Err(Refusal::QueueSizeEcho(echoed));
        }
        t.write16(QUEUE_MSIX_VECTOR, NO_VECTOR);
        ring.clear();
        let (descriptors, available, used) = ring.queue_addresses();
        for (offset, address) in [
            (QUEUE_DESC, descriptors),
            (QUEUE_DRIVER, available),
            (QUEUE_DEVICE, used),
        ] {
            t.write32(offset, address as u32);
            t.write32(offset + 4, (address >> 32) as u32);
        }
        let notify_off = t.read16(QUEUE_NOTIFY_OFF);
        if !t.set_notify(notify_off) {
            return Err(Refusal::Notify);
        }
        t.write16(QUEUE_ENABLE, 1);

        // Read only when offered; never negotiated (requests stay in
        // 512-byte units), but a device with larger logical blocks is refused.
        if offered & F_BLK_SIZE != 0 {
            let size = stable(t, |t| u64::from(t.config_read32(CONFIG_BLK_SIZE)))? as u32;
            if size != SECTOR_BYTES as u32 {
                return Err(Refusal::BlockSize(size));
            }
        }
        let capacity = stable(t, |t| {
            u64::from(t.config_read32(CONFIG_CAPACITY))
                | (u64::from(t.config_read32(CONFIG_CAPACITY + 4)) << 32)
        })?;
        if capacity == 0 {
            return Err(Refusal::Capacity);
        }

        if !t.arm_dma() {
            return Err(Refusal::Dma);
        }
        status |= STATUS_DRIVER_OK;
        t.write8(DEVICE_STATUS, status);
        let observed = t.read8(DEVICE_STATUS);
        if observed & STATUS_DRIVER_OK == 0 || observed & (STATUS_NEEDS_RESET | STATUS_FAILED) != 0
        {
            return Err(Refusal::DeviceStatus(observed));
        }
        Ok((accepted, capacity))
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn features(&self) -> u64 {
        self.features
    }

    /// RO negotiated: the device reports itself read-only.
    pub fn read_only(&self) -> bool {
        self.features & F_RO != 0
    }

    pub fn flush_supported(&self) -> bool {
        self.features & F_FLUSH != 0
    }

    pub fn failed(&self) -> bool {
        self.reset_confirmed.is_some()
    }

    /// Quarantine for the rest of the boot (also the glue's withdrawal):
    /// FAILED, then a device reset as the defined stop. The driver is never
    /// reused, whatever the reset does. True if the reset was observed.
    pub fn quarantine(&mut self) -> bool {
        *self
            .reset_confirmed
            .get_or_insert_with(|| stop(&mut self.transport))
    }

    fn fault(&mut self, fault: Fault) -> Error {
        self.quarantine();
        Error::Fault(fault)
    }

    fn sectors(&self, lba: u64, bytes: usize) -> Result<(), Error> {
        if bytes == 0 || !bytes.is_multiple_of(SECTOR_BYTES) || bytes > DATA_BYTES {
            return Err(Error::OutOfRange);
        }
        let end = lba
            .checked_add((bytes / SECTOR_BYTES) as u64)
            .ok_or(Error::OutOfRange)?;
        if end > self.capacity {
            return Err(Error::OutOfRange);
        }
        Ok(())
    }

    pub fn read(&mut self, lba: u64, buffer: &mut [u8]) -> Result<(), Error> {
        if self.failed() {
            return Err(Error::Failed);
        }
        self.sectors(lba, buffer.len())?;
        self.request(T_IN, lba, buffer.len(), true)?;
        let m = self.ring.memory();
        unsafe {
            core::ptr::copy_nonoverlapping(
                addr_of!((*m).data).cast::<u8>(),
                buffer.as_mut_ptr(),
                buffer.len(),
            );
        }
        Ok(())
    }

    pub fn write(&mut self, lba: u64, buffer: &[u8]) -> Result<(), Error> {
        if self.failed() {
            return Err(Error::Failed);
        }
        self.sectors(lba, buffer.len())?;
        if self.read_only() {
            return Err(Error::ReadOnly);
        }
        let m = self.ring.memory();
        unsafe {
            core::ptr::copy_nonoverlapping(
                buffer.as_ptr(),
                addr_of_mut!((*m).data).cast::<u8>(),
                buffer.len(),
            );
        }
        self.request(T_OUT, lba, buffer.len(), false)
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        if self.failed() {
            return Err(Error::Failed);
        }
        if !self.flush_supported() {
            return Err(Error::NoFlush);
        }
        self.request(T_FLUSH, 0, 0, false)
    }

    /// The device's serial (GET_ID), NUL padded.
    pub fn identify(&mut self) -> Result<[u8; ID_BYTES], Error> {
        if self.failed() {
            return Err(Error::Failed);
        }
        self.request(T_GET_ID, 0, ID_BYTES, true)?;
        let m = self.ring.memory();
        Ok(core::array::from_fn(|i| unsafe {
            read_volatile(addr_of!((*m).data.0[i]))
        }))
    }

    fn device_status_fault(&mut self) -> Result<(), Error> {
        let status = self.transport.read8(common::DEVICE_STATUS);
        if status & STATUS_DRIVER_OK == 0 || status & (STATUS_NEEDS_RESET | STATUS_FAILED) != 0 {
            return Err(self.fault(Fault::DeviceStatus(status)));
        }
        Ok(())
    }

    /// One chain, published and waited for. `data` bytes of the bounce page
    /// go out (`device_writes` false) or come back (true).
    fn request(
        &mut self,
        kind: u32,
        sector: u64,
        data: usize,
        device_writes: bool,
    ) -> Result<(), Error> {
        self.device_status_fault()?;
        let m = self.ring.memory();
        unsafe {
            write_volatile(
                addr_of_mut!((*m).header),
                Header {
                    kind,
                    reserved: 0,
                    sector,
                },
            );
            write_volatile(addr_of_mut!((*m).status), 0xff);
            let status = Descriptor {
                address: addr_of!((*m).status) as u64,
                length: 1,
                flags: DESC_WRITE,
                next: 0,
            };
            let header_address = addr_of!((*m).header) as u64;
            let header = |next| Descriptor {
                address: header_address,
                length: core::mem::size_of::<Header>() as u32,
                flags: DESC_NEXT,
                next,
            };
            if data == 0 {
                write_volatile(addr_of_mut!((*m).descriptors[0]), header(2));
                write_volatile(
                    addr_of_mut!((*m).descriptors[1]),
                    Descriptor {
                        address: 0,
                        length: 0,
                        flags: 0,
                        next: 0,
                    },
                );
            } else {
                write_volatile(addr_of_mut!((*m).descriptors[0]), header(1));
                write_volatile(
                    addr_of_mut!((*m).descriptors[1]),
                    Descriptor {
                        address: addr_of!((*m).data) as u64,
                        length: data as u32,
                        flags: DESC_NEXT | if device_writes { DESC_WRITE } else { 0 },
                        next: 2,
                    },
                );
            }
            write_volatile(addr_of_mut!((*m).descriptors[2]), status);
            write_volatile(
                addr_of_mut!((*m).available.ring[self.published as usize % N]),
                0,
            );
            fence(Ordering::Release);
            self.published = self.published.wrapping_add(1);
            write_volatile(addr_of_mut!((*m).available.index), self.published);
        }
        fence(Ordering::SeqCst);
        self.transport.notify();

        self.transport.start_wait();
        let mut polls = 0u32;
        let observed = loop {
            let index = unsafe { read_volatile(addr_of!((*m).used.index)) };
            if index != self.consumed {
                break index;
            }
            // A device that gave up on the chain (NEEDS_RESET) is refused
            // without spending the whole bound.
            polls = polls.wrapping_add(1);
            if polls.is_multiple_of(STATUS_POLL_INTERVAL) {
                self.device_status_fault()?;
            }
            if !self.transport.keep_waiting() {
                return Err(self.fault(Fault::Timeout));
            }
        };
        fence(Ordering::Acquire);
        if observed.wrapping_sub(self.consumed) != 1 {
            return Err(self.fault(Fault::UsedIndex {
                consumed: self.consumed,
                observed,
            }));
        }
        let element =
            unsafe { read_volatile(addr_of!((*m).used.ring[self.consumed as usize % N])) };
        self.consumed = observed;
        if element.id != 0 {
            return Err(self.fault(Fault::UsedId(element.id)));
        }
        let expected = if device_writes { data as u32 } else { 0 } + 1;
        if element.length != expected {
            return Err(self.fault(Fault::UsedLength {
                expected,
                reported: element.length,
            }));
        }
        let status = unsafe { read_volatile(addr_of!((*m).status)) };
        self.device_status_fault()?;
        match status {
            S_OK => Ok(()),
            S_IOERR | S_UNSUPP => Err(Error::Device(status)),
            other => Err(self.fault(Fault::Status(other))),
        }
    }
}

/// Give up on the device: FAILED added to the bits it already shows (status
/// bits are only ever added; VirtIO 1.2 2.1.2), then a reset (status 0), the
/// one defined way to make a device stop using its queues, waited for within
/// the bound. True if status 0 was read back. Nothing is reused afterwards:
/// the caller keeps the ring pinned and clears bus mastering either way.
fn stop<T: Transport>(t: &mut T) -> bool {
    let current = t.read8(common::DEVICE_STATUS);
    // NEEDS_RESET is the device's bit, never written by the driver.
    t.write8(
        common::DEVICE_STATUS,
        (current & !STATUS_NEEDS_RESET) | STATUS_FAILED,
    );
    t.write8(common::DEVICE_STATUS, 0);
    t.start_wait();
    while t.read8(common::DEVICE_STATUS) != 0 {
        if !t.keep_waiting() {
            return false;
        }
    }
    true
}

/// The takeover of a function guest firmware left mastering (Codex
/// bind-migrate r3 #5): a reset (status 0, VirtIO 1.2 2.1.2, the one
/// defined way to make a device stop using its queues) acknowledged within
/// the bound, and only then `clear` (Bus Master Enable). Without the
/// acknowledgement the bit is left as found and the takeover refused.
pub fn handoff<T: Transport>(t: &mut T, clear: impl FnOnce()) -> bool {
    // Mutant: the bit is cleared before the reset is acknowledged.
    let mut clear = Some(clear);
    if cfg!(absd_mutant_virtio_clear_before_reset)
        && let Some(clear) = clear.take()
    {
        clear();
    }
    t.write8(common::DEVICE_STATUS, 0);
    t.start_wait();
    while t.read8(common::DEVICE_STATUS) != 0 {
        if !t.keep_waiting() {
            return false;
        }
    }
    if let Some(clear) = clear {
        clear();
    }
    true
}

/// A device-configuration read bracketed by an unchanged generation
/// (VirtIO 1.2 4.1.4.3.1), at most four attempts.
fn stable<T: Transport>(t: &mut T, mut read: impl FnMut(&mut T) -> u64) -> Result<u64, Refusal> {
    for _ in 0..4 {
        let before = t.read8(common::CONFIG_GENERATION);
        let value = read(t);
        if t.read8(common::CONFIG_GENERATION) == before {
            return Ok(value);
        }
    }
    Err(Refusal::ConfigUnstable)
}

const _: () = {
    assert!(core::mem::size_of::<Descriptor>() == 16);
    assert!(core::mem::size_of::<UsedElement>() == 8);
    assert!(core::mem::size_of::<Header>() == 16);
    assert!(QUEUE_ENTRIES.is_power_of_two() && N >= 3);
};

#[cfg(test)]
mod tests;
