//! A simulated modern virtio-blk PCI device. It implements the register
//! file of the common configuration, and on notification it reads the
//! descriptor table and available ring at the addresses the driver
//! programmed (here host pointers, as the kernel's are identity-mapped bus
//! addresses), validates each chain the way a device must (VirtIO 1.2
//! 2.7.5.2, 5.2.6), performs the request against a RAM disk, and writes the
//! status byte and used ring. Knobs make it lie.

use super::*;
use std::boxed::Box;
use std::cell::RefCell;
use std::rc::Rc;
use std::vec;
use std::vec::Vec;

const SERIAL: &[u8] = b"absd";
const SEG_MAX: u64 = 1 << 2;
const GEOMETRY: u64 = 1 << 4;
const TOPOLOGY: u64 = 1 << 10;
const INDIRECT: u64 = 1 << 28;
const EVENT_IDX: u64 = 1 << 29;
/// What QEMU's virtio-blk-pci offers by default, roughly.
const QEMU_LIKE: u64 =
    F_VERSION_1 | F_FLUSH | F_BLK_SIZE | SEG_MAX | GEOMETRY | TOPOLOGY | INDIRECT | EVENT_IDX;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Lie {
    None,
    /// Report this used length instead of the true one.
    Length(u32),
    /// Report this head.
    Id(u32),
    /// Advance the used index by two for one chain.
    DoubleIndex,
    /// Write this status byte.
    Status(u8),
    /// Never complete.
    Silent,
    /// Complete, then set DEVICE_NEEDS_RESET.
    NeedsResetAfter,
    /// Complete with the true used length but never write the status byte.
    NoStatus,
}

#[derive(Clone)]
struct Knobs {
    offered: u64,
    num_queues: u16,
    max_queue: u16,
    capacity: u64,
    blk_size: u32,
    reset_stuck: bool,
    queue_enabled_after_reset: bool,
    /// The device ignores the driver's QUEUE_SIZE write (keeps its maximum).
    ignore_queue_size: bool,
    /// XORed into the driver-feature readback.
    echo_flip: u64,
    reject_features: bool,
    /// Status bits the device adds once DRIVER_OK is written.
    after_driver_ok: u8,
    generation_unstable: bool,
    notify_ok: bool,
    arm_ok: bool,
    /// The lie applied to the request with this ordinal (0-based), or every
    /// request when `None`.
    lie: Lie,
    lie_at: Option<u32>,
    /// Sector whose access fails with this status (IOERR or UNSUPP).
    error_sector: Option<(u64, u8)>,
    /// Treat the next chain as malformed (as a device would on a bad chain).
    reject_chain: bool,
    /// After each completion, scribble over the descriptor table.
    scribble: bool,
    wait_budget: u32,
}

impl Default for Knobs {
    fn default() -> Self {
        Knobs {
            offered: QEMU_LIKE,
            num_queues: 1,
            max_queue: 256,
            capacity: 64,
            blk_size: 512,
            reset_stuck: false,
            queue_enabled_after_reset: false,
            ignore_queue_size: false,
            echo_flip: 0,
            reject_features: false,
            after_driver_ok: 0,
            generation_unstable: false,
            notify_ok: true,
            arm_ok: true,
            lie: Lie::None,
            lie_at: None,
            error_sector: None,
            reject_chain: false,
            scribble: false,
            wait_budget: 100,
        }
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
struct Request {
    kind: u32,
    sector: u64,
    bytes: usize,
}

#[derive(Default)]
struct Model {
    knobs: Knobs,
    disk: Vec<u8>,
    status: u8,
    device_select: u32,
    driver_select: u32,
    driver_features: u64,
    msix_config: u16,
    queue_select: u16,
    queue_size: u16,
    queue_msix: u16,
    queue_enable: u16,
    queue_regs: [u32; 6],
    generation: u8,
    last_avail: u16,
    used_index: u16,
    notified: u32,
    pending: bool,
    budget: u32,
    armed: bool,
    /// DRIVER_OK was written while armed was false (must never happen).
    driver_ok_before_arm: bool,
    /// The queue configuration at arm time (enabled, size).
    queue_at_arm: Option<(u16, u16)>,
    chain_errors: u32,
    /// FAILED was written, and later a reset (the quarantine's stop).
    failed_written: bool,
    reset_after_failed: bool,
    requests: Vec<Request>,
    completions: u32,
}

impl Model {
    fn new(knobs: Knobs) -> Self {
        let disk = vec![0u8; knobs.capacity as usize * SECTOR_BYTES];
        Model {
            knobs,
            disk,
            status: 0x0f,
            queue_enable: 0,
            ..Default::default()
        }
    }

    fn reset(&mut self) {
        self.status = if self.knobs.reset_stuck { 1 } else { 0 };
        self.driver_features = 0;
        self.queue_size = self.knobs.max_queue;
        self.queue_enable = u16::from(self.knobs.queue_enabled_after_reset);
        self.queue_regs = [0; 6];
        self.last_avail = 0;
        self.used_index = 0;
        self.pending = false;
    }

    fn address(&self, offset: u16) -> u64 {
        let i = usize::from((offset - common::QUEUE_DESC) / 4);
        u64::from(self.queue_regs[i & !1]) | (u64::from(self.queue_regs[i | 1]) << 32)
    }

    /// Process every newly available chain, as a device would.
    fn process(&mut self) {
        if self.queue_enable == 0 || self.status & STATUS_DRIVER_OK == 0 {
            return;
        }
        assert!(self.armed, "device saw a notification before bus mastering");
        let size = self.queue_size;
        let desc = self.address(common::QUEUE_DESC);
        let avail = self.address(common::QUEUE_DRIVER);
        let used = self.address(common::QUEUE_DEVICE);
        let index = unsafe { core::ptr::read_volatile((avail + 2) as *const u16) };
        while self.last_avail != index {
            let ordinal = self.requests.len() as u32;
            let lie = match self.knobs.lie_at {
                Some(at) if at != ordinal => Lie::None,
                _ => self.knobs.lie,
            };
            let slot = u64::from(self.last_avail % size);
            let head = unsafe { core::ptr::read_volatile((avail + 4 + 2 * slot) as *const u16) };
            self.last_avail = self.last_avail.wrapping_add(1);
            let Some((readable, writable)) = self.chain(desc, size, head) else {
                self.chain_errors += 1;
                self.status |= STATUS_NEEDS_RESET;
                return;
            };
            if std::mem::take(&mut self.knobs.reject_chain) {
                self.chain_errors += 1;
                self.status |= STATUS_NEEDS_RESET;
                return;
            }
            let Some((written, status)) = self.execute(&readable, &writable) else {
                self.chain_errors += 1;
                self.status |= STATUS_NEEDS_RESET;
                return;
            };
            if lie == Lie::Silent {
                continue;
            }
            let (status_address, _) = *writable.last().unwrap();
            let status = match lie {
                Lie::Status(s) => s,
                _ => status,
            };
            if lie != Lie::NoStatus {
                unsafe { core::ptr::write_volatile(status_address as *mut u8, status) };
            }
            let (id, length) = match lie {
                Lie::Length(l) => (u32::from(head), l),
                Lie::Id(i) => (i, written),
                _ => (u32::from(head), written),
            };
            let entry = used + 4 + 8 * u64::from(self.used_index % size);
            unsafe {
                core::ptr::write_volatile(entry as *mut u32, id);
                core::ptr::write_volatile((entry + 4) as *mut u32, length);
            }
            self.used_index =
                self.used_index
                    .wrapping_add(if lie == Lie::DoubleIndex { 2 } else { 1 });
            unsafe { core::ptr::write_volatile((used + 2) as *mut u16, self.used_index) };
            self.completions += 1;
            if lie == Lie::NeedsResetAfter {
                self.status |= STATUS_NEEDS_RESET;
            }
            if self.knobs.scribble {
                for i in 0..u64::from(size) {
                    let d = desc + 16 * i;
                    unsafe {
                        core::ptr::write_volatile(d as *mut u64, 0xdead_beef_0000);
                        core::ptr::write_volatile((d + 8) as *mut u32, u32::MAX);
                        core::ptr::write_volatile((d + 12) as *mut u16, 0xffff);
                        core::ptr::write_volatile((d + 14) as *mut u16, i as u16);
                    }
                }
            }
        }
    }

    /// Walk a chain: bounded, in range, no loop, readable before writable.
    #[allow(clippy::type_complexity)]
    fn chain(&self, desc: u64, size: u16, head: u16) -> Option<(Vec<(u64, u32)>, Vec<(u64, u32)>)> {
        let mut readable = Vec::new();
        let mut writable = Vec::new();
        let mut seen = vec![false; usize::from(size)];
        let mut i = head;
        loop {
            if i >= size || seen[usize::from(i)] {
                return None;
            }
            seen[usize::from(i)] = true;
            let d = desc + 16 * u64::from(i);
            let (address, length, flags, next) = unsafe {
                (
                    core::ptr::read_volatile(d as *const u64),
                    core::ptr::read_volatile((d + 8) as *const u32),
                    core::ptr::read_volatile((d + 12) as *const u16),
                    core::ptr::read_volatile((d + 14) as *const u16),
                )
            };
            if length == 0 || flags & !(DESC_NEXT | DESC_WRITE) != 0 {
                return None;
            }
            if flags & DESC_WRITE != 0 {
                writable.push((address, length));
            } else if !writable.is_empty() {
                return None;
            } else {
                readable.push((address, length));
            }
            if flags & DESC_NEXT == 0 {
                break;
            }
            i = next;
        }
        Some((readable, writable))
    }

    /// The request: (bytes written into device-writable buffers, status).
    fn execute(&mut self, readable: &[(u64, u32)], writable: &[(u64, u32)]) -> Option<(u32, u8)> {
        let (header, header_len) = *readable.first()?;
        let (status_address, status_len) = *writable.last()?;
        if header_len != 16 || status_len != 1 {
            return None;
        }
        let _ = status_address;
        let kind = unsafe { core::ptr::read_volatile(header as *const u32) };
        let sector = unsafe { core::ptr::read_volatile((header + 8) as *const u64) };
        let data_in = &writable[..writable.len() - 1];
        let data_out = &readable[1..];
        let in_bytes: u32 = data_in.iter().map(|d| d.1).sum();
        let out_bytes: u32 = data_out.iter().map(|d| d.1).sum();
        let written = in_bytes + 1;
        let bytes = (in_bytes + out_bytes) as usize;
        self.requests.push(Request {
            kind,
            sector,
            bytes,
        });
        let in_range = |model: &Model, n: usize| {
            n.is_multiple_of(SECTOR_BYTES)
                && sector
                    .checked_add((n / SECTOR_BYTES) as u64)
                    .is_some_and(|end| end <= model.knobs.capacity)
        };
        let failing = |model: &Model, n: usize| {
            model.knobs.error_sector.and_then(|(bad, status)| {
                (sector <= bad && bad < sector + (n / SECTOR_BYTES) as u64).then_some(status)
            })
        };
        let status = match kind {
            T_IN if out_bytes == 0 && in_bytes > 0 => {
                let n = in_bytes as usize;
                if let Some(status) = failing(self, n) {
                    status
                } else if !in_range(self, n) {
                    S_IOERR
                } else {
                    let mut at = sector as usize * SECTOR_BYTES;
                    for &(address, length) in data_in {
                        for k in 0..length as usize {
                            unsafe {
                                core::ptr::write_volatile(
                                    (address + k as u64) as *mut u8,
                                    self.disk[at + k],
                                )
                            };
                        }
                        at += length as usize;
                    }
                    S_OK
                }
            }
            T_OUT if in_bytes == 0 && out_bytes > 0 => {
                let n = out_bytes as usize;
                if self.driver_features & F_RO != 0 {
                    S_IOERR
                } else if let Some(status) = failing(self, n) {
                    status
                } else if !in_range(self, n) {
                    S_IOERR
                } else {
                    let mut at = sector as usize * SECTOR_BYTES;
                    for &(address, length) in data_out {
                        for k in 0..length as usize {
                            self.disk[at + k] = unsafe {
                                core::ptr::read_volatile((address + k as u64) as *const u8)
                            };
                        }
                        at += length as usize;
                    }
                    S_OK
                }
            }
            T_FLUSH if in_bytes == 0 && out_bytes == 0 => S_OK,
            T_GET_ID if out_bytes == 0 && in_bytes == ID_BYTES as u32 => {
                let (address, _) = data_in[0];
                for k in 0..ID_BYTES {
                    let byte = SERIAL.get(k).copied().unwrap_or(0);
                    unsafe { core::ptr::write_volatile((address + k as u64) as *mut u8, byte) };
                }
                S_OK
            }
            T_IN | T_OUT | T_FLUSH | T_GET_ID => return None,
            _ => S_UNSUPP,
        };
        Some((written, status))
    }
}

#[derive(Clone)]
struct Sim(Rc<RefCell<Model>>);

impl Transport for Sim {
    fn read8(&mut self, offset: u16) -> u8 {
        let mut m = self.0.borrow_mut();
        match offset {
            common::DEVICE_STATUS => m.status,
            common::CONFIG_GENERATION => {
                if m.knobs.generation_unstable {
                    m.generation = m.generation.wrapping_add(1);
                }
                m.generation
            }
            _ => panic!("read8 {offset}"),
        }
    }
    fn read16(&mut self, offset: u16) -> u16 {
        let m = self.0.borrow();
        match offset {
            common::NUM_QUEUES => m.knobs.num_queues,
            common::QUEUE_SIZE => {
                assert_eq!(m.queue_select, 0);
                m.queue_size
            }
            common::QUEUE_ENABLE => m.queue_enable,
            common::QUEUE_NOTIFY_OFF => 3,
            common::MSIX_CONFIG => m.msix_config,
            common::QUEUE_MSIX_VECTOR => m.queue_msix,
            _ => panic!("read16 {offset}"),
        }
    }
    fn read32(&mut self, offset: u16) -> u32 {
        let m = self.0.borrow();
        match offset {
            common::DEVICE_FEATURE => match m.device_select {
                0 => m.knobs.offered as u32,
                1 => (m.knobs.offered >> 32) as u32,
                _ => 0,
            },
            common::DRIVER_FEATURE => {
                let echoed = m.driver_features ^ m.knobs.echo_flip;
                match m.driver_select {
                    0 => echoed as u32,
                    1 => (echoed >> 32) as u32,
                    _ => 0,
                }
            }
            _ => panic!("read32 {offset}"),
        }
    }
    fn write8(&mut self, offset: u16, value: u8) {
        let mut m = self.0.borrow_mut();
        assert_eq!(offset, common::DEVICE_STATUS);
        if value == 0 {
            if m.failed_written {
                m.reset_after_failed = true;
            }
            m.reset();
            return;
        }
        // Status bits are only ever added, except by a reset (VirtIO 1.2
        // 2.1.2); NEEDS_RESET is the device's own bit.
        assert_eq!(value & STATUS_NEEDS_RESET, 0, "driver wrote NEEDS_RESET");
        assert_eq!(
            value & m.status,
            m.status & !STATUS_NEEDS_RESET,
            "status bit cleared: wrote {value:#x} over {:#x}",
            m.status
        );
        if value & STATUS_FAILED != 0 {
            m.failed_written = true;
        }
        let mut value = value;
        if value & STATUS_FEATURES_OK != 0 {
            let accepted = m.driver_features & !m.knobs.offered == 0;
            if m.knobs.reject_features || !accepted {
                value &= !STATUS_FEATURES_OK;
            }
        }
        if value & STATUS_DRIVER_OK != 0 && m.status & STATUS_DRIVER_OK == 0 {
            if !m.armed {
                m.driver_ok_before_arm = true;
            }
            value |= m.knobs.after_driver_ok;
        }
        m.status = value | (m.status & STATUS_NEEDS_RESET);
    }
    fn write16(&mut self, offset: u16, value: u16) {
        let mut m = self.0.borrow_mut();
        match offset {
            common::MSIX_CONFIG => m.msix_config = value,
            common::QUEUE_SELECT => m.queue_select = value,
            common::QUEUE_SIZE => {
                assert!(value <= m.knobs.max_queue && value.is_power_of_two());
                if !m.knobs.ignore_queue_size {
                    m.queue_size = value;
                }
            }
            common::QUEUE_MSIX_VECTOR => m.queue_msix = value,
            common::QUEUE_ENABLE => {
                assert_eq!(value, 1);
                assert!(m.queue_regs.iter().any(|r| *r != 0));
                m.queue_enable = 1;
            }
            _ => panic!("write16 {offset}"),
        }
    }
    fn write32(&mut self, offset: u16, value: u32) {
        let mut m = self.0.borrow_mut();
        match offset {
            common::DEVICE_FEATURE_SELECT => m.device_select = value,
            common::DRIVER_FEATURE_SELECT => m.driver_select = value,
            common::DRIVER_FEATURE => {
                assert_eq!(
                    m.status & STATUS_FEATURES_OK,
                    0,
                    "features after FEATURES_OK"
                );
                match m.driver_select {
                    0 => m.driver_features = (m.driver_features & !0xffff_ffff) | u64::from(value),
                    1 => {
                        m.driver_features =
                            (m.driver_features & 0xffff_ffff) | (u64::from(value) << 32)
                    }
                    _ => {}
                }
            }
            o if (common::QUEUE_DESC..common::QUEUE_DEVICE + 8).contains(&o) => {
                assert_eq!(m.queue_enable, 0, "queue address while enabled");
                m.queue_regs[usize::from((o - common::QUEUE_DESC) / 4)] = value;
            }
            _ => panic!("write32 {offset}"),
        }
    }
    fn config_read32(&mut self, offset: u16) -> u32 {
        let m = self.0.borrow();
        match offset {
            0 => m.knobs.capacity as u32,
            4 => (m.knobs.capacity >> 32) as u32,
            20 => {
                assert!(
                    m.knobs.offered & F_BLK_SIZE != 0,
                    "blk_size read without the feature"
                );
                m.knobs.blk_size
            }
            _ => panic!("config {offset}"),
        }
    }
    fn set_notify(&mut self, notify_off: u16) -> bool {
        assert_eq!(notify_off, 3);
        self.0.borrow().knobs.notify_ok
    }
    fn notify(&mut self) {
        let mut m = self.0.borrow_mut();
        m.notified += 1;
        m.pending = true;
    }
    fn arm_dma(&mut self) -> bool {
        let mut m = self.0.borrow_mut();
        let at_arm = (m.queue_enable, m.queue_size);
        m.queue_at_arm = Some(at_arm);
        m.armed = m.knobs.arm_ok;
        m.knobs.arm_ok
    }
    fn start_wait(&mut self) {
        let mut m = self.0.borrow_mut();
        m.budget = m.knobs.wait_budget;
    }
    fn keep_waiting(&mut self) -> bool {
        let mut m = self.0.borrow_mut();
        if std::mem::take(&mut m.pending) {
            m.process();
        }
        if m.budget == 0 {
            return false;
        }
        m.budget -= 1;
        true
    }
}

fn device(knobs: Knobs) -> (Sim, Box<Ring>) {
    (
        Sim(Rc::new(RefCell::new(Model::new(knobs)))),
        Box::new(Ring::new()),
    )
}

fn started(knobs: Knobs) -> (Sim, Box<Ring>) {
    let (sim, ring) = device(knobs);
    {
        let _ = Driver::start(sim.clone(), &ring).expect("start");
    }
    (sim, ring)
}

fn refused(knobs: Knobs) -> (Refusal, Sim) {
    let (sim, ring) = device(knobs);
    let refusal = Driver::start(sim.clone(), &ring)
        .err()
        .expect("must refuse");
    assert_stopped(&sim);
    (refusal, sim)
}

/// The quarantine wrote FAILED (added to the bits already set) and then
/// reset the device, which now reads status 0.
fn assert_stopped(sim: &Sim) {
    let m = sim.0.borrow();
    assert!(m.failed_written, "FAILED written");
    assert!(m.reset_after_failed, "reset after FAILED");
    if !m.knobs.reset_stuck {
        assert_eq!(m.status, 0);
    }
    if !m.knobs.queue_enabled_after_reset {
        assert_eq!(m.queue_enable, 0);
    }
}

fn pattern(seed: u8, bytes: usize) -> Vec<u8> {
    (0..bytes)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

#[test]
fn start_negotiates_only_known_features_and_configures_queue_zero() {
    let (sim, ring) = device(Knobs::default());
    let driver = Driver::start(sim.clone(), &ring).unwrap();
    assert_eq!(driver.features(), F_VERSION_1 | F_FLUSH);
    assert_eq!(driver.capacity(), 64);
    assert!(!driver.read_only());
    let m = sim.0.borrow();
    assert_eq!(m.driver_features, F_VERSION_1 | F_FLUSH);
    assert_eq!(
        m.status,
        STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK
    );
    assert_eq!((m.queue_size, m.queue_enable), (QUEUE_ENTRIES, 1));
    assert_eq!((m.msix_config, m.queue_msix), (0xffff, 0xffff));
    assert_eq!(
        m.queue_at_arm,
        Some((1, QUEUE_ENTRIES)),
        "armed after queue setup"
    );
    assert!(!m.driver_ok_before_arm);
    let (d, a, u) = ring.queue_addresses();
    assert_eq!(
        (
            m.address(common::QUEUE_DESC),
            m.address(common::QUEUE_DRIVER),
            m.address(common::QUEUE_DEVICE)
        ),
        (d, a, u)
    );
    assert_eq!(d % 16, 0);
    assert_eq!(u % 4, 0);
    // Available ring asks for no interrupts.
    assert_eq!(
        unsafe { core::ptr::read_volatile(a as *const u16) },
        AVAIL_NO_INTERRUPT
    );
    let (start, length) = ring.extent();
    assert_eq!(start % 4096, 0);
    assert!(length <= 2 * 4096);
}

#[test]
fn read_write_flush_and_identify_round_trip_through_the_rings() {
    let (sim, ring) = device(Knobs::default());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    for (lba, sectors, seed) in [(0u64, 1usize, 1u8), (3, 8, 2), (63, 1, 3), (48, 8, 4)] {
        let data = pattern(seed, sectors * SECTOR_BYTES);
        driver.write(lba, &data).unwrap();
        let disk = &sim.0.borrow().disk;
        let at = lba as usize * SECTOR_BYTES;
        assert_eq!(&disk[at..at + data.len()], &data[..]);
    }
    for (lba, sectors, seed) in [(3u64, 8usize, 2u8), (0, 1, 1), (63, 1, 3)] {
        let mut back = vec![0u8; sectors * SECTOR_BYTES];
        driver.read(lba, &mut back).unwrap();
        let expected = pattern(seed, sectors * SECTOR_BYTES);
        assert_eq!(back, expected);
    }
    driver.flush().unwrap();
    let id = driver.identify().unwrap();
    assert_eq!(&id[..4], SERIAL);
    assert!(id[4..].iter().all(|b| *b == 0));
    let m = sim.0.borrow();
    assert_eq!(m.chain_errors, 0);
    assert_eq!(m.requests.len(), 9);
    assert_eq!(
        m.requests[1],
        Request {
            kind: T_OUT,
            sector: 3,
            bytes: 4096
        }
    );
    assert_eq!(
        m.requests[7],
        Request {
            kind: T_FLUSH,
            sector: 0,
            bytes: 0
        }
    );
    assert_eq!(m.requests[8].kind, T_GET_ID);
    assert!(!driver.failed());
}

#[test]
fn indices_wrap_without_losing_the_one_chain() {
    let (sim, ring) = device(Knobs::default());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    let mut sector = [0u8; SECTOR_BYTES];
    for _ in 0..65_540 {
        driver.read(1, &mut sector).unwrap();
    }
    assert_eq!(sim.0.borrow().completions, 65_540);
    assert_eq!(sim.0.borrow().chain_errors, 0);
}

#[test]
fn malformed_transfers_never_reach_the_device() {
    let (sim, ring) = device(Knobs::default());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    let mut big = vec![0u8; (MAX_SECTORS + 1) * SECTOR_BYTES];
    let mut odd = vec![0u8; SECTOR_BYTES + 1];
    let mut one = vec![0u8; SECTOR_BYTES];
    let mut two = vec![0u8; 2 * SECTOR_BYTES];
    assert_eq!(driver.read(0, &mut []), Err(Error::OutOfRange));
    assert_eq!(driver.read(0, &mut big), Err(Error::OutOfRange));
    assert_eq!(driver.read(0, &mut odd), Err(Error::OutOfRange));
    assert_eq!(driver.read(64, &mut one), Err(Error::OutOfRange));
    assert_eq!(driver.read(63, &mut two), Err(Error::OutOfRange));
    assert_eq!(driver.read(u64::MAX, &mut one), Err(Error::OutOfRange));
    assert_eq!(driver.write(64, &one), Err(Error::OutOfRange));
    assert_eq!(sim.0.borrow().notified, 0);
    assert!(!driver.failed());
}

#[test]
fn read_only_and_flushless_devices_refuse_by_name() {
    let (sim, ring) = device(Knobs {
        offered: F_VERSION_1 | F_RO,
        ..Knobs::default()
    });
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    assert!(driver.read_only());
    assert!(!driver.flush_supported());
    let one = [0u8; SECTOR_BYTES];
    assert_eq!(driver.write(0, &one), Err(Error::ReadOnly));
    assert_eq!(driver.flush(), Err(Error::NoFlush));
    let mut back = [0u8; SECTOR_BYTES];
    driver.read(0, &mut back).unwrap();
    assert_eq!(sim.0.borrow().notified, 1);
    assert_eq!(sim.0.borrow().driver_features, F_VERSION_1 | F_RO);
}

#[test]
fn device_reported_errors_fail_only_that_request() {
    for status in [S_IOERR, S_UNSUPP] {
        let (sim, ring) = device(Knobs {
            error_sector: Some((5, status)),
            ..Knobs::default()
        });
        let mut driver = Driver::start(sim.clone(), &ring).unwrap();
        let mut run = vec![0u8; 4 * SECTOR_BYTES];
        assert_eq!(driver.read(3, &mut run), Err(Error::Device(status)));
        assert_eq!(
            driver.write(5, &[1u8; SECTOR_BYTES]),
            Err(Error::Device(status))
        );
        assert!(!driver.failed());
        driver.read(6, &mut run).unwrap();
        driver.write(0, &[7u8; SECTOR_BYTES]).unwrap();
        assert_eq!(sim.0.borrow().disk[0], 7);
    }
}

/// Every hostile completion quarantines: FAILED is written and no later call
/// reaches the device.
fn quarantined(knobs: Knobs, op: impl Fn(&mut Driver<Sim>) -> Result<(), Error>, expected: Error) {
    let (sim, ring) = device(knobs);
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    assert_eq!(op(&mut driver), Err(expected));
    assert!(driver.failed());
    assert_stopped(&sim);
    let notified = sim.0.borrow().notified;
    let mut one = [0u8; SECTOR_BYTES];
    assert_eq!(driver.read(0, &mut one), Err(Error::Failed));
    assert_eq!(driver.write(0, &one), Err(Error::Failed));
    assert_eq!(driver.flush(), Err(Error::Failed));
    assert_eq!(driver.identify(), Err(Error::Failed));
    assert_eq!(sim.0.borrow().notified, notified);
}

fn read8(driver: &mut Driver<Sim>) -> Result<(), Error> {
    let mut buffer = [0u8; 8 * SECTOR_BYTES];
    driver.read(0, &mut buffer)
}

fn write1(driver: &mut Driver<Sim>) -> Result<(), Error> {
    driver.write(0, &[9u8; SECTOR_BYTES])
}

#[test]
fn a_lying_used_length_is_refused() {
    let full = 8 * SECTOR_BYTES as u32 + 1;
    for reported in [0, 1, full - 1, 8 * SECTOR_BYTES as u32, full + 1, u32::MAX] {
        quarantined(
            Knobs {
                lie: Lie::Length(reported),
                ..Knobs::default()
            },
            read8,
            Error::Fault(Fault::UsedLength {
                expected: full,
                reported,
            }),
        );
    }
    // A write's device-writable part is the status byte alone.
    for reported in [0, 2, SECTOR_BYTES as u32 + 1] {
        quarantined(
            Knobs {
                lie: Lie::Length(reported),
                ..Knobs::default()
            },
            write1,
            Error::Fault(Fault::UsedLength {
                expected: 1,
                reported,
            }),
        );
    }
}

#[test]
fn a_short_read_never_reaches_the_caller() {
    let (sim, ring) = device(Knobs {
        lie: Lie::Length(SECTOR_BYTES as u32),
        lie_at: Some(1),
        ..Knobs::default()
    });
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    driver.write(0, &[0x5a; SECTOR_BYTES]).unwrap();
    let mut back = [0u8; SECTOR_BYTES];
    assert!(matches!(
        driver.read(0, &mut back),
        Err(Error::Fault(Fault::UsedLength { .. }))
    ));
    assert_eq!(back, [0u8; SECTOR_BYTES], "no byte copied out");
}

#[test]
fn a_foreign_head_or_index_jump_is_refused() {
    for id in [1, 2, 3, 4, 99, u32::MAX] {
        quarantined(
            Knobs {
                lie: Lie::Id(id),
                ..Knobs::default()
            },
            read8,
            Error::Fault(Fault::UsedId(id)),
        );
    }
    quarantined(
        Knobs {
            lie: Lie::DoubleIndex,
            ..Knobs::default()
        },
        write1,
        Error::Fault(Fault::UsedIndex {
            consumed: 0,
            observed: 2,
        }),
    );
}

#[test]
fn undefined_status_and_device_status_failures_are_refused() {
    for status in [3, 0x7f, 0xff] {
        quarantined(
            Knobs {
                lie: Lie::Status(status),
                ..Knobs::default()
            },
            read8,
            Error::Fault(Fault::Status(status)),
        );
    }
    let ok = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK;
    quarantined(
        Knobs {
            lie: Lie::NeedsResetAfter,
            ..Knobs::default()
        },
        write1,
        Error::Fault(Fault::DeviceStatus(ok | STATUS_NEEDS_RESET)),
    );
    // NEEDS_RESET raised between requests: refused before publishing.
    let (sim, ring) = device(Knobs::default());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    sim.0.borrow_mut().status |= STATUS_NEEDS_RESET;
    assert_eq!(
        write1(&mut driver),
        Err(Error::Fault(Fault::DeviceStatus(ok | STATUS_NEEDS_RESET)))
    );
    assert_eq!(sim.0.borrow().notified, 0);
}

/// The driver presets the status byte to 0xff, a value VirtIO never
/// defines, so a completion that left it unwritten cannot read as OK.
#[test]
fn a_completion_without_a_status_write_is_refused() {
    for op in [read8, write1] {
        quarantined(
            Knobs {
                lie: Lie::NoStatus,
                ..Knobs::default()
            },
            op,
            Error::Fault(Fault::Status(0xff)),
        );
    }
    // Also after a successful request left status OK in the byte.
    quarantined(
        Knobs {
            lie: Lie::NoStatus,
            lie_at: Some(1),
            ..Knobs::default()
        },
        |driver| {
            write1(driver).unwrap();
            read8(driver)
        },
        Error::Fault(Fault::Status(0xff)),
    );
}

#[test]
fn a_silent_device_times_out_and_a_rejected_chain_is_not_waited_out() {
    quarantined(
        Knobs {
            lie: Lie::Silent,
            ..Knobs::default()
        },
        read8,
        Error::Fault(Fault::Timeout),
    );
    // The device rejects the chain (as a device does a bad one) and sets
    // NEEDS_RESET: refused on the next status poll, before the bound.
    let ok = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK;
    let knobs = Knobs {
        reject_chain: true,
        wait_budget: 10_000,
        ..Knobs::default()
    };
    let (sim, ring) = device(knobs.clone());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    assert_eq!(
        read8(&mut driver),
        Err(Error::Fault(Fault::DeviceStatus(ok | STATUS_NEEDS_RESET)))
    );
    assert!(sim.0.borrow().budget > 10_000 - 2 * STATUS_POLL_INTERVAL);
    quarantined(
        knobs,
        read8,
        Error::Fault(Fault::DeviceStatus(ok | STATUS_NEEDS_RESET)),
    );
}

#[test]
fn a_scribbled_descriptor_table_is_rebuilt_for_every_chain() {
    let (sim, ring) = device(Knobs {
        scribble: true,
        ..Knobs::default()
    });
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    let data = pattern(9, 2 * SECTOR_BYTES);
    driver.write(4, &data).unwrap();
    driver.flush().unwrap();
    let mut back = vec![0u8; 2 * SECTOR_BYTES];
    driver.read(4, &mut back).unwrap();
    assert_eq!(back, data);
    assert_eq!(sim.0.borrow().chain_errors, 0);
}

#[test]
fn feature_negotiation_refusals() {
    assert_eq!(negotiate(QEMU_LIKE), Ok(F_VERSION_1 | F_FLUSH));
    assert_eq!(negotiate(!F_ACCESS_PLATFORM), Ok(ACCEPTABLE));
    let (refusal, sim) = refused(Knobs {
        offered: QEMU_LIKE & !F_VERSION_1,
        ..Knobs::default()
    });
    assert_eq!(refusal, Refusal::Legacy);
    assert!(!sim.0.borrow().armed);
    let (refusal, sim) = refused(Knobs {
        offered: QEMU_LIKE | F_ACCESS_PLATFORM,
        ..Knobs::default()
    });
    assert_eq!(refusal, Refusal::Feature(F_ACCESS_PLATFORM));
    assert_eq!(sim.0.borrow().driver_features, 0, "nothing written back");
    let (refusal, _) = refused(Knobs {
        echo_flip: 1 << 2,
        ..Knobs::default()
    });
    assert_eq!(
        refusal,
        Refusal::FeatureEcho {
            written: F_VERSION_1 | F_FLUSH,
            read: F_VERSION_1 | F_FLUSH | (1 << 2)
        }
    );
    let (refusal, sim) = refused(Knobs {
        reject_features: true,
        ..Knobs::default()
    });
    assert_eq!(
        refusal,
        Refusal::FeaturesRejected(STATUS_ACKNOWLEDGE | STATUS_DRIVER)
    );
    assert!(!sim.0.borrow().armed);
}

#[test]
fn queue_and_configuration_refusals_happen_before_bus_mastering() {
    for (knobs, expected) in [
        (
            Knobs {
                max_queue: 0,
                ..Knobs::default()
            },
            Refusal::QueueSize(0),
        ),
        (
            Knobs {
                max_queue: 2,
                ..Knobs::default()
            },
            Refusal::QueueSize(2),
        ),
        (
            Knobs {
                ignore_queue_size: true,
                ..Knobs::default()
            },
            Refusal::QueueSizeEcho(256),
        ),
        (
            Knobs {
                num_queues: 0,
                ..Knobs::default()
            },
            Refusal::NoQueue,
        ),
        (
            Knobs {
                queue_enabled_after_reset: true,
                ..Knobs::default()
            },
            Refusal::QueueEnabled,
        ),
        (
            Knobs {
                notify_ok: false,
                ..Knobs::default()
            },
            Refusal::Notify,
        ),
        (
            Knobs {
                blk_size: 4096,
                ..Knobs::default()
            },
            Refusal::BlockSize(4096),
        ),
        (
            Knobs {
                capacity: 0,
                ..Knobs::default()
            },
            Refusal::Capacity,
        ),
        (
            Knobs {
                generation_unstable: true,
                ..Knobs::default()
            },
            Refusal::ConfigUnstable,
        ),
        (
            Knobs {
                reset_stuck: true,
                ..Knobs::default()
            },
            Refusal::ResetTimeout,
        ),
    ] {
        let (refusal, sim) = refused(knobs);
        assert_eq!(refusal, expected);
        let m = sim.0.borrow();
        assert!(m.queue_at_arm.is_none(), "{expected:?}: armed");
        assert_eq!(m.status & STATUS_DRIVER_OK, 0, "{expected:?}: DRIVER_OK");
        assert_eq!(m.notified, 0);
    }
}

#[test]
fn a_refused_arm_or_failed_driver_ok_is_refused() {
    let (refusal, sim) = refused(Knobs {
        arm_ok: false,
        ..Knobs::default()
    });
    assert_eq!(refusal, Refusal::Dma);
    assert_eq!(sim.0.borrow().status & STATUS_DRIVER_OK, 0);
    let ok = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK;
    for extra in [STATUS_NEEDS_RESET, STATUS_FAILED] {
        let (refusal, _) = refused(Knobs {
            after_driver_ok: extra,
            ..Knobs::default()
        });
        assert_eq!(refusal, Refusal::DeviceStatus(ok | extra));
    }
}

#[test]
fn a_restart_over_the_same_ring_starts_from_clean_indices() {
    let (sim, ring) = started(Knobs::default());
    let mut driver = Driver::start(sim.clone(), &ring).unwrap();
    driver.write(2, &[3u8; SECTOR_BYTES]).unwrap();
    let mut back = [0u8; SECTOR_BYTES];
    driver.read(2, &mut back).unwrap();
    assert_eq!(back, [3u8; SECTOR_BYTES]);
}

/// Codex bind-migrate r3 #5: an inherited master's Bus Master Enable is
/// cleared only after its reset was acknowledged; a reset that never
/// completes leaves it. At 6cb1e9d0 the probe cleared it right after the
/// claim (`handoff` does not exist there).
#[test]
fn an_inherited_queue_is_reset_before_its_bus_mastering_is_cleared() {
    let (mut sim, _ring) = device(Knobs::default());
    let model = sim.0.clone();
    let mut status_at_clear = None;
    assert!(handoff(&mut sim, || status_at_clear = Some(model.borrow().status)));
    assert_eq!(
        status_at_clear,
        Some(0),
        "cleared before the reset completed"
    );
    let (mut stuck, _ring) = device(Knobs {
        reset_stuck: true,
        ..Knobs::default()
    });
    let mut cleared = false;
    assert!(!handoff(&mut stuck, || cleared = true));
    assert!(!cleared, "cleared without an acknowledged reset");
}

#[test]
fn timeout_retains_the_first_reset_witness_for_the_pci_fence() {
    for reset_stuck in [false, true] {
        let (sim, ring) = device(Knobs {
            lie: Lie::Silent,
            ..Knobs::default()
        });
        let mut driver = Driver::start(sim.clone(), &ring).unwrap();
        sim.0.borrow_mut().knobs.reset_stuck = reset_stuck;
        assert_eq!(read8(&mut driver), Err(Error::Fault(Fault::Timeout)));
        assert!(driver.failed());

        // A later MMIO observation cannot replace the original reset result.
        sim.0.borrow_mut().knobs.reset_stuck = !reset_stuck;
        assert_eq!(driver.quarantine(), !reset_stuck);
        assert_eq!(read8(&mut driver), Err(Error::Failed));
    }
}
