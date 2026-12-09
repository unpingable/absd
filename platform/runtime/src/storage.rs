//! What `std::fs` reaches on ABSD: the file server when the process holds
//! a channel to one (`crate::fsd`), else the mounted ABSD filesystem when a
//! program mounts it, otherwise the one-name `ledger` append region.
//!
//! The filesystem is a library linked into this process and owns the
//! layout's filesystem region through the block handle init gave it. Init
//! hands that handle to one process at a time, so this process's memory is
//! the complete lock and open-handle state; nothing volatile is persisted.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

use absd_fs::{Attr, Device, Error, Fs, Kind, OpenFlags, SECTOR};

use crate::cwd::{normalize, resolve};
use crate::layout::{self, Layout, Region};
use crate::wire_kind::WireKind;
use crate::{BLOCK, ledger};

/// One layout region as a filesystem device. Every access is bounded by
/// the region before the kernel sees it.
pub struct RegionDevice {
    block: u64,
    region: Region,
}

static WRITES: AtomicU64 = AtomicU64::new(0);
static STOP_AT: AtomicU64 = AtomicU64::new(0);
static STOP_CODE: AtomicU64 = AtomicU64::new(0);
/// Zero: the trigger stops the machine. Nonzero: only this process exits
/// with that status (the kernel, init, and the device carry on).
static EXIT_STATUS: AtomicU64 = AtomicU64::new(0);

/// Sector writes this process has issued to the filesystem region.
pub fn device_writes() -> u64 {
    WRITES.load(Ordering::Relaxed)
}

/// Stops the machine immediately before the filesystem's write number
/// `count + 1` (so exactly `count` more writes are acknowledged): the crash
/// matrix enumerates every point of an operation with this.
pub fn stop_after_writes(count: u64, code: u64) {
    STOP_CODE.store(code, Ordering::Relaxed);
    EXIT_STATUS.store(0, Ordering::Relaxed);
    STOP_AT.store(device_writes() + count + 1, Ordering::Relaxed);
}

/// As [`stop_after_writes`], but only this process dies (with `status`):
/// its memory, locks, and open handles vanish while the machine runs on.
pub fn exit_after_writes(count: u64, status: u64) {
    EXIT_STATUS.store(status, Ordering::Relaxed);
    STOP_AT.store(device_writes() + count + 1, Ordering::Relaxed);
}

static FLUSHES: AtomicU64 = AtomicU64::new(0);
/// `WRITES` when the last flush completed.
static FLUSHED_AT: AtomicU64 = AtomicU64::new(0);
static FAIL_FLUSH_AT: AtomicU64 = AtomicU64::new(0);

/// Flushes this process has issued (or failed) on the filesystem region.
pub fn device_flushes() -> u64 {
    FLUSHES.load(Ordering::Relaxed)
}

/// The filesystem flush number `count` from now fails as a device error
/// without reaching the device: the device law then promises nothing
/// about the writes it would have covered.
pub fn fail_flush(count: u64) {
    FAIL_FLUSH_AT.store(device_flushes() + count, Ordering::Relaxed);
}

/// Whether the mounted filesystem stopped after a device failure.
pub fn poisoned() -> bool {
    with_fs(|fs| fs.poisoned()).unwrap_or(false)
}

pub fn disarm() {
    STOP_AT.store(0, Ordering::Relaxed);
}

/// The power-loss device law (`docs/POWER-LOSS.md`) applied below the
/// filesystem. While armed, every write becomes a new image of its aligned
/// unit of `unit` sectors (the unit's device content is read first, so the
/// state at arming counts as stable); a completed flush makes every unit
/// stable and forgets the images. The cut resolves each unit written since
/// the last completed flush to one of its images by `seed`: 0 keeps the
/// stable image (every unflushed write lost), 1 the latest (nothing lost),
/// any other seed chooses per unit by xorshift. The chosen images are
/// written raw, flushed, and the machine stops with `code`.
struct PowerCut {
    unit: u64,
    seed: u64,
    /// The write number the cut precedes (`at_flush` false), or the write
    /// count after which the next flush is cut instead of completing.
    at: u64,
    at_flush: bool,
    code: u64,
    /// Region-relative unit -> its images: the stable one, then one per write.
    history: BTreeMap<u64, Vec<Vec<[u8; SECTOR]>>>,
}

struct CutSlot(UnsafeCell<Option<PowerCut>>);
// Single-threaded process; the device hooks never re-enter.
unsafe impl Sync for CutSlot {}
static POWER_CUT: CutSlot = CutSlot(UnsafeCell::new(None));

fn power_cut() -> &'static mut Option<PowerCut> {
    unsafe { &mut *POWER_CUT.0.get() }
}

/// Arms a power cut after `count` more filesystem writes (before write
/// `count + 1`), or, with `at_flush`, at the first flush issued after them
/// (the flush never completes). Replaces any armed machine stop.
pub fn arm_power_cut(count: u64, unit: u64, seed: u64, at_flush: bool, code: u64) {
    // The model takes the device state at arming as stable, which is true
    // only right after a completed flush.
    assert_eq!(
        FLUSHED_AT.load(Ordering::Relaxed),
        device_writes(),
        "power cut armed with unflushed writes"
    );
    disarm();
    *power_cut() = Some(PowerCut {
        unit: unit.max(1),
        seed,
        at: device_writes() + count + 1,
        at_flush,
        code,
        history: BTreeMap::new(),
    });
}

fn code(result: i64) -> Error {
    Error::Device(result)
}

impl RegionDevice {
    fn unit_image(&self, cut: &PowerCut, unit: u64) -> Result<Vec<[u8; SECTOR]>, Error> {
        let mut image = vec![[0u8; SECTOR]; cut.unit as usize];
        for (k, sector) in image.iter_mut().enumerate() {
            let lba = unit * cut.unit + k as u64;
            if lba < self.region.sectors {
                layout::read_raw(self.block, self.region.first + lba, sector).map_err(code)?;
            }
        }
        Ok(image)
    }

    fn record(&self, cut: &mut PowerCut, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        let unit = sector / cut.unit;
        if !cut.history.contains_key(&unit) {
            let stable = self.unit_image(cut, unit)?;
            cut.history.insert(unit, vec![stable]);
        }
        let history = cut.history.get_mut(&unit).unwrap();
        let mut image = history.last().unwrap().clone();
        image[(sector % cut.unit) as usize] = *buffer;
        history.push(image);
        Ok(())
    }

    /// Resolves every dirty unit by the policy, makes the result stable,
    /// and stops the machine.
    fn perform_cut(&self, cut: PowerCut) -> ! {
        let mut state = cut.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for (unit, images) in &cut.history {
            let pick = match cut.seed {
                0 => 0,
                1 => images.len() - 1,
                _ => {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state % images.len() as u64) as usize
                }
            };
            for (k, sector) in images[pick].iter().enumerate() {
                let lba = unit * cut.unit + k as u64;
                if lba < self.region.sectors {
                    let _ = layout::write_raw(self.block, self.region.first + lba, sector);
                }
            }
        }
        let _ = layout::flush(self.block);
        crate::stop(cut.code);
        crate::__absd_std_exit(cut.code as i32)
    }
}

// Every whole-block run the library issues must fit one kernel request.
const _: () = assert!(absd_fs::MAX_RUN_SECTORS <= layout::MAX_RUN_SECTORS);
// And every extent the longest read the kernel takes anywhere.
const _: () = assert!(absd_fs::MAX_EXTENT_SECTORS <= layout::MAX_EXTENT_SECTORS);

impl RegionDevice {
    /// Region-relative `sector` for `bytes` of run, or the span is refused.
    fn span(&self, sector: u64, bytes: usize) -> Result<(), Error> {
        let sectors = (bytes / SECTOR) as u64;
        if bytes == 0 || !bytes.is_multiple_of(SECTOR) || sectors > layout::MAX_RUN_SECTORS {
            return Err(Error::Invalid);
        }
        match sector.checked_add(sectors) {
            Some(end) if end <= self.region.sectors => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
}

impl Device for RegionDevice {
    fn sectors(&self) -> u64 {
        self.region.sectors
    }

    fn read_run(&mut self, sector: u64, buffer: &mut [u8]) -> Result<(), Error> {
        self.span(sector, buffer.len())?;
        layout::read_run_raw(self.block, self.region.first + sector, buffer).map_err(code)
    }

    /// One kernel request for the whole extent, or `Ok(false)` where the
    /// kernel's backend takes no read longer than a run.
    fn read_extent(&mut self, sector: u64, buffer: &mut [u8]) -> Result<bool, Error> {
        let sectors = (buffer.len() / SECTOR) as u64;
        if !buffer.len().is_multiple_of(SECTOR) || sectors > layout::MAX_EXTENT_SECTORS {
            return Err(Error::Invalid);
        }
        match sector.checked_add(sectors) {
            Some(end) if end <= self.region.sectors => {}
            _ => return Err(Error::Invalid),
        }
        layout::read_extent_raw(self.block, self.region.first + sector, buffer).map_err(code)
    }

    /// One kernel request for the whole run, unless an armed machine stop,
    /// process exit, or power cut falls inside it: then the run goes sector
    /// by sector through `write`, so every trigger still fires exactly
    /// before the write it was armed for and the crash sweeps keep their
    /// sector-granular points. A power cut's history records each sector
    /// of the run separately, so the cut resolves each unit of it on its
    /// own, as for single writes. The count and the history are advanced
    /// for the whole run before the request: after a device error the
    /// count may exceed the sectors the device took, which only a poisoned
    /// mount ever observes (the matrices inject no write errors).
    fn write_run(&mut self, sector: u64, buffer: &[u8]) -> Result<(), Error> {
        self.span(sector, buffer.len())?;
        let sectors = (buffer.len() / SECTOR) as u64;
        let base = WRITES.load(Ordering::Relaxed);
        let inside = |at: u64| at > base && at <= base + sectors;
        let stop_inside = inside(STOP_AT.load(Ordering::Relaxed));
        let cut_inside = power_cut()
            .as_ref()
            .is_some_and(|cut| !cut.at_flush && inside(cut.at));
        if stop_inside || cut_inside {
            for (index, chunk) in buffer.chunks_exact(SECTOR).enumerate() {
                self.write(sector + index as u64, chunk.try_into().unwrap())?;
            }
            return Ok(());
        }
        WRITES.fetch_add(sectors, Ordering::Relaxed);
        if let Some(cut) = power_cut() {
            for (index, chunk) in buffer.chunks_exact(SECTOR).enumerate() {
                self.record(cut, sector + index as u64, chunk.try_into().unwrap())?;
            }
        }
        layout::write_run_raw(self.block, self.region.first + sector, buffer).map_err(code)
    }

    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
        if sector >= self.region.sectors {
            return Err(Error::Invalid);
        }
        layout::read_raw(self.block, self.region.first + sector, buffer).map_err(code)
    }

    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        if sector >= self.region.sectors {
            return Err(Error::Invalid);
        }
        let number = WRITES.fetch_add(1, Ordering::Relaxed) + 1;
        if STOP_AT.load(Ordering::Relaxed) == number {
            match EXIT_STATUS.load(Ordering::Relaxed) {
                0 => {
                    crate::stop(STOP_CODE.load(Ordering::Relaxed));
                }
                status => crate::__absd_std_exit(status as i32),
            }
        }
        if let Some(cut) = power_cut() {
            if number >= cut.at && !cut.at_flush {
                let cut = power_cut().take().unwrap();
                self.perform_cut(cut);
            }
            self.record(cut, sector, buffer)?;
        }
        layout::write_raw(self.block, self.region.first + sector, buffer).map_err(code)
    }

    fn flush(&mut self) -> Result<(), Error> {
        let number = FLUSHES.fetch_add(1, Ordering::Relaxed) + 1;
        if FAIL_FLUSH_AT.load(Ordering::Relaxed) == number {
            return Err(Error::Device(-5));
        }
        if let Some(cut) = power_cut()
            && cut.at_flush && device_writes() + 1 >= cut.at {
                let cut = power_cut().take().unwrap();
                self.perform_cut(cut);
            }
        layout::flush(self.block).map_err(code)?;
        FLUSHED_AT.store(device_writes(), Ordering::Relaxed);
        if let Some(cut) = power_cut() {
            cut.history.clear();
        }
        Ok(())
    }
}

// One process-wide static slot; boxing the filesystem would add a heap hop on every storage hook.
#[allow(clippy::large_enum_variant)]
enum Backend {
    None,
    Ledger(ledger::Ledger),
    Fs(Fs<RegionDevice>),
}

struct Slot(UnsafeCell<Backend>);
// ABSD runs this process single-threaded and the hooks never re-enter.
unsafe impl Sync for Slot {}
static BACKEND: Slot = Slot(UnsafeCell::new(Backend::None));

fn backend() -> &'static mut Backend {
    unsafe { &mut *BACKEND.0.get() }
}

/// The mounted filesystem, for direct users (the SQLite VFS).
pub fn with_fs<R>(f: impl FnOnce(&mut Fs<RegionDevice>) -> R) -> Option<R> {
    match backend() {
        Backend::Fs(fs) => Some(f(fs)),
        _ => None,
    }
}

pub fn errno(error: Error) -> i64 {
    match error {
        Error::NotFound => -2,
        Error::Exists => -17,
        Error::NotDir => -20,
        Error::IsDir => -21,
        Error::NotEmpty => -39,
        Error::NoSpace => -28,
        Error::ReadOnlyFs => -30,
        Error::Denied => -13,
        Error::Invalid => -22,
        Error::WouldBlock => -11,
        Error::BadHandle => -9,
        Error::Device(-1) => -1,
        Error::Device(_) => -5,
        Error::Poisoned => -116,
        Error::Unformatted => -2,
        Error::NotBlank => -17,
        Error::Corrupt(_) => -74,
        Error::UnsupportedFormat => -95,
    }
}

fn rdrand() -> u64 {
    let mut value = 0u64;
    for _ in 0..64 {
        if unsafe { core::arch::x86_64::_rdrand64_step(&mut value) } == 1 && value != 0 {
            return value;
        }
    }
    // The runner pins a CPU with RDRAND; without it the identity would not
    // be random, so refuse to invent one.
    crate::__absd_std_exit(104)
}

#[derive(Clone, Copy, Debug)]
pub struct Mounted {
    pub formatted: bool,
    pub fs_id: u64,
    pub sequence: u64,
}

/// Mounts the layout's filesystem region. `format` permits formatting a
/// blank device and a blank region; `writable` says whether this mount may
/// write (a read-only mount refuses every mutation).
pub fn mount(format: bool, writable: bool) -> Result<Mounted, Error> {
    mount_handle(BLOCK.load(Ordering::Relaxed), format, writable)
}

/// Takes the filesystem [`mount`] mounted out of `std::fs`'s reach, for a
/// process that serves it to others (the file server): afterwards this
/// process's own `std::fs` has no filesystem.
pub fn take_mounted() -> Option<Fs<RegionDevice>> {
    match core::mem::replace(backend(), Backend::None) {
        Backend::Fs(fs) => Some(fs),
        other => {
            *backend() = other;
            None
        }
    }
}

/// Mounts through a read-only duplicate of the block handle: the kernel,
/// not only this library, then refuses every write this process issues.
/// (A read-only mount; the name predates the terminology in the kernel's
/// `docs/TERMINOLOGY.md` and is kept because patched applications call it.)
pub fn mount_read_only_authority() -> Result<(Mounted, u64), Error> {
    let block = BLOCK.load(Ordering::Relaxed);
    let reader = crate::duplicate(block, crate::RIGHT_READ).map_err(Error::Device)?;
    Ok((mount_handle(reader, false, false)?, reader))
}

/// Gives up write access for the rest of this process: mounts the
/// filesystem read-only through a read-only duplicate of the block handle,
/// makes that duplicate this process's block handle (so children started
/// later get views of it), and closes the writable handle. Returns the
/// mount and the handle; afterwards the kernel refuses every write.
pub fn relinquish_write() -> Result<(Mounted, u64), Error> {
    let block = BLOCK.load(Ordering::Relaxed);
    let reader = crate::duplicate(block, crate::RIGHT_READ).map_err(Error::Device)?;
    let mounted = mount_handle(reader, false, false)?;
    BLOCK.store(reader, Ordering::Relaxed);
    crate::close(block).map_err(Error::Device)?;
    Ok((mounted, reader))
}

fn mount_handle(block: u64, format: bool, writable: bool) -> Result<Mounted, Error> {
    if block == 0 {
        return Err(Error::NotFound);
    }
    let mut device_scanned = false;
    let layout = match Layout::open(block) {
        Ok(layout) => layout,
        Err(layout::UNFORMATTED) if format => {
            // Layout format reads every sector of the device and refuses
            // any nonzero byte, so the filesystem region is known blank.
            device_scanned = true;
            Layout::format(block).map_err(code)?
        }
        Err(layout::UNFORMATTED) => return Err(Error::Unformatted),
        Err(other) => return Err(Error::Device(other)),
    };
    let region = layout
        .first_of_kind(layout::KIND_FS)
        .ok_or(Error::NotFound)?;
    let device = || RegionDevice { block, region };
    let mut formatted = false;
    let fs = match Fs::mount(device(), writable) {
        Err(Error::Unformatted) if format => {
            if device_scanned {
                absd_fs::format_verified_blank(&mut device(), rdrand())?;
            } else {
                absd_fs::format(&mut device(), rdrand())?;
            }
            formatted = true;
            Fs::mount(device(), writable)?
        }
        other => other?,
    };
    let mounted = Mounted {
        formatted,
        fs_id: fs.fs_id(),
        sequence: fs.sequence(),
    };
    *backend() = Backend::Fs(fs);
    Ok(mounted)
}

/// Mounts the filesystem read-only through `handle`, a block handle the
/// startup record gave this process for exactly that (role `FS`). A mount
/// that fails leaves the process unmounted: `std::fs` then reports
/// not-found, as for a process without a filesystem.
pub(crate) fn mount_view(handle: u64) -> Result<Mounted, Error> {
    mount_handle(handle, false, false)
}

/// The kind of the object at `path` (already resolved): `None` when this
/// process has no filesystem at all. A file server kind outside 1..=2 is
/// refused with -5 (SPEC A21).
pub(crate) fn stat_kind(path: &[u8]) -> Option<Result<Kind, i64>> {
    if crate::fsd::active() {
        return Some(crate::fsd::stat(path).and_then(|attr| {
            Ok(match crate::fsd::kind(&attr)? {
                WireKind::File => Kind::File,
                WireKind::Dir => Kind::Dir,
            })
        }));
    }
    with_fs(|fs| fs.stat(path).map(|attr| attr.kind).map_err(errno))
}

/// An executable open on one filesystem object for the whole staged load.
/// Owning the handle also closes it on header/read/syscall refusal.
pub(crate) struct ImageFile {
    handle: u64,
    length: u64,
}

impl ImageFile {
    pub(crate) fn open(path: &[u8]) -> Result<Self, i64> {
        if !crate::fsd::active() && !matches!(backend(), Backend::Fs(_)) {
            return Err(-2);
        }
        let handle = unsafe { __absd_std_fs_open(path.as_ptr(), path.len(), 1) };
        if handle < 0 {
            return Err(handle);
        }
        let mut file = Self {
            handle: handle as u64,
            length: 0,
        };
        let mut attr = RawAttr::default();
        let result = unsafe { __absd_std_fs_fstat(file.handle, &mut attr) };
        if result < 0 {
            return Err(result);
        }
        if attr.kind != 1 {
            return Err(-21);
        }
        if attr.size > crate::staged_image::MAX_IMAGE_BYTES {
            return Err(-27);
        }
        file.length = attr.size;
        Ok(file)
    }
}

impl crate::staged_image::Reader for ImageFile {
    fn length(&self) -> u64 {
        self.length
    }
    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> Result<usize, i64> {
        let count =
            unsafe { __absd_std_fs_read_at(self.handle, offset, bytes.as_mut_ptr(), bytes.len()) };
        if count < 0 {
            Err(count as i64)
        } else {
            Ok(count as usize)
        }
    }
}

impl Drop for ImageFile {
    fn drop(&mut self) {
        let _ = __absd_std_fs_close(self.handle);
    }
}

/// The fixed maintenance-identity record for `handle` (syscall 47).
pub fn maintenance_record(handle: u64) -> Result<[u8; 256], i64> {
    const SYS_BLOCK_MAINTENANCE_INFO: u64 = 47;
    let mut bytes = [0u8; 256];
    let raw = unsafe {
        crate::syscall3(
            SYS_BLOCK_MAINTENANCE_INFO,
            handle,
            bytes.as_mut_ptr() as u64,
            0,
        )
    };
    if raw < 0 {
        return Err(raw);
    }
    Ok(bytes)
}

/// The layout's filesystem region as a read-only maintenance device.
pub fn maintenance_device(handle: u64) -> Result<RegionDevice, Error> {
    let layout = Layout::open(handle).map_err(code)?;
    let region = layout
        .first_of_kind(layout::KIND_FS)
        .ok_or(Error::NotFound)?;
    Ok(RegionDevice {
        block: handle,
        region,
    })
}

/// Checks the committed filesystem state without mounting it.
pub fn inspect() -> Result<(u64, u64, usize), Error> {
    let block = BLOCK.load(Ordering::Relaxed);
    let layout = Layout::open(block).map_err(code)?;
    let region = layout
        .first_of_kind(layout::KIND_FS)
        .ok_or(Error::NotFound)?;
    absd_fs::inspect(&mut RegionDevice { block, region })
}

const LEDGER_FILE: u64 = 1 << 62;
const LEDGER_DIR: u64 = (1 << 62) + 1;
const LEDGER_NAME: &[u8] = b"ledger";

fn ledger_open(create_new: bool) -> Result<&'static mut ledger::Ledger, i64> {
    let block = BLOCK.load(Ordering::Relaxed);
    if block == 0 {
        return Err(-2);
    }
    if let Backend::None = backend() {
        // A brand-new journal on an unformatted device formats the layout;
        // every other open only reads it, so recovery stays read-only.
        let layout = match Layout::open(block) {
            Ok(layout) => layout,
            Err(layout::UNFORMATTED) if create_new => Layout::format(block)?,
            Err(code) => return Err(code),
        };
        let region = layout.first_of_kind(layout::KIND_LEDGER).ok_or(-2i64)?;
        *backend() = Backend::Ledger(ledger::Ledger::open(block, layout, region)?);
    }
    match backend() {
        Backend::Ledger(opened) => Ok(opened),
        _ => Err(-2),
    }
}

fn ledger() -> Result<&'static mut ledger::Ledger, i64> {
    match backend() {
        Backend::Ledger(opened) => Ok(opened),
        _ => Err(-2),
    }
}

fn result(outcome: Result<(), Error>) -> i64 {
    match outcome {
        Ok(()) => 0,
        Err(error) => errno(error),
    }
}

unsafe fn slice<'a>(bytes: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(bytes, length) }
    }
}

/// V1 metadata ABI used by the existing C kit. Its 40-byte layout is fixed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawAttr {
    kind: u32,
    readonly: u32,
    size: u64,
    filesystem: u64,
    serial: u64,
    links: u64,
}

/// Internal metadata ABI V2. The extra word is whole UTC Unix seconds;
/// zero means unknown. Only the explicitly suffixed hooks write this layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawAttrV2 {
    kind: u32,
    readonly: u32,
    size: u64,
    filesystem: u64,
    serial: u64,
    links: u64,
    mtime: u64,
}

impl From<RawAttrV2> for RawAttr {
    fn from(raw: RawAttrV2) -> Self {
        Self {
            kind: raw.kind,
            readonly: raw.readonly,
            size: raw.size,
            filesystem: raw.filesystem,
            serial: raw.serial,
            links: raw.links,
        }
    }
}

fn fill<T: From<RawAttrV2>>(out: *mut T, attr: Attr) {
    let raw = RawAttrV2 {
        kind: match attr.kind {
            Kind::File => 1,
            Kind::Dir => 2,
        },
        readonly: u32::from(attr.readonly),
        size: attr.size,
        filesystem: attr.fs_id,
        serial: attr.serial,
        links: u64::from(attr.links),
        mtime: attr.mtime,
    };
    unsafe { out.write(raw.into()) };
}

fn ledger_attr<T: From<RawAttrV2>>(out: *mut T, directory: bool, size: u64) {
    unsafe {
        out.write(
            RawAttrV2 {
                kind: if directory { 2 } else { 1 },
                readonly: 0,
                size,
                filesystem: 0,
                serial: 0,
                links: 1,
                mtime: 0,
            }
            .into(),
        )
    };
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_open(path: *const u8, length: usize, flags: u32) -> i64 {
    let path = unsafe { slice(path, length) };
    let raw_flags = flags;
    let flags = OpenFlags {
        read: flags & 1 != 0,
        write: flags & 2 != 0,
        create: flags & 8 != 0,
        create_new: flags & 16 != 0,
        truncate: flags & 32 != 0,
    };
    if crate::fsd::active() {
        return crate::fsd::open(&resolve(path), raw_flags);
    }
    if let Backend::Fs(fs) = backend() {
        return match fs.open(&normalize(path), flags) {
            Ok(handle) => handle as i64,
            Err(error) => errno(error),
        };
    }
    match path {
        LEDGER_NAME => {
            if flags.truncate {
                return -95;
            }
            match ledger_open(flags.create_new) {
                Ok(opened) if flags.create_new && opened.len() != 0 => -17,
                Ok(_) => LEDGER_FILE as i64,
                Err(code) => code,
            }
        }
        b"" | b"." => {
            if flags.write || flags.truncate || flags.create_new {
                -22
            } else {
                LEDGER_DIR as i64
            }
        }
        _ => -2,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_fs_close(handle: u64) -> i64 {
    if crate::fsd::active() {
        return crate::fsd::close(handle);
    }
    match backend() {
        Backend::Fs(fs) => result(fs.close(handle)),
        _ => 0,
    }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_read_at(
    handle: u64,
    offset: u64,
    bytes: *mut u8,
    length: usize,
) -> isize {
    let buffer = unsafe { core::slice::from_raw_parts_mut(bytes, length) };
    if crate::fsd::active() {
        return crate::fsd::read_at(handle, offset, buffer);
    }
    let outcome = match backend() {
        Backend::Fs(fs) => fs.read_at(handle, offset, buffer).map_err(errno),
        _ if handle == LEDGER_FILE => {
            ledger().and_then(|opened| opened.read_at(offset, buffer))
        }
        _ => Err(-21),
    };
    match outcome {
        Ok(count) => count as isize,
        Err(code) => code as isize,
    }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_write_at(
    handle: u64,
    offset: u64,
    bytes: *const u8,
    length: usize,
) -> isize {
    let data = unsafe { slice(bytes, length) };
    if crate::fsd::active() {
        return crate::fsd::write_at(handle, offset, data);
    }
    let outcome = match backend() {
        Backend::Fs(fs) => fs.write_at(handle, offset, data).map_err(errno),
        _ if handle == LEDGER_FILE => ledger().and_then(|opened| {
            // The region only grows at its end.
            if offset != opened.len() {
                return Err(-22);
            }
            opened.append(data).map(|()| data.len())
        }),
        _ => Err(-21),
    };
    match outcome {
        Ok(count) => count as isize,
        Err(code) => code as isize,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_fs_set_len(handle: u64, length: u64) -> i64 {
    if crate::fsd::active() {
        return crate::fsd::set_len(handle, length);
    }
    match backend() {
        Backend::Fs(fs) => result(fs.set_len(handle, length)),
        _ => -95,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_fs_sync(handle: u64) -> i64 {
    if crate::fsd::active() {
        return crate::fsd::sync(handle);
    }
    match backend() {
        Backend::Fs(fs) => result(fs.sync()),
        Backend::Ledger(opened) => match opened.flush() {
            Ok(()) => 0,
            Err(code) => code,
        },
        Backend::None => -2,
    }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_fstat(handle: u64, out: *mut RawAttr) -> i64 {
    unsafe { fstat(handle, out) }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_fstat_v2(handle: u64, out: *mut RawAttrV2) -> i64 {
    unsafe { fstat(handle, out) }
}

unsafe fn fstat<T: From<RawAttrV2>>(handle: u64, out: *mut T) -> i64 {
    if crate::fsd::active() {
        return remote_attr(crate::fsd::fstat(handle), out);
    }
    match backend() {
        Backend::Fs(fs) => match fs.fstat(handle) {
            Ok(attr) => {
                fill(out, attr);
                0
            }
            Err(error) => errno(error),
        },
        Backend::Ledger(opened) if handle == LEDGER_FILE => {
            ledger_attr(out, false, opened.len());
            0
        }
        _ if handle == LEDGER_DIR => {
            ledger_attr(out, true, 0);
            0
        }
        _ => -9,
    }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_stat(
    path: *const u8,
    length: usize,
    out: *mut RawAttr,
) -> i64 {
    unsafe { stat(path, length, out) }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_stat_v2(
    path: *const u8,
    length: usize,
    out: *mut RawAttrV2,
) -> i64 {
    unsafe { stat(path, length, out) }
}

unsafe fn stat<T: From<RawAttrV2>>(path: *const u8, length: usize, out: *mut T) -> i64 {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return remote_attr(crate::fsd::stat(&resolve(path)), out);
    }
    match backend() {
        Backend::Fs(fs) => match fs.stat(&normalize(path)) {
            Ok(attr) => {
                fill(out, attr);
                0
            }
            Err(error) => errno(error),
        },
        _ => match path {
            LEDGER_NAME => match ledger() {
                Ok(opened) => {
                    ledger_attr(out, false, opened.len());
                    0
                }
                Err(code) => code,
            },
            b"" | b"." => {
                ledger_attr(out, true, 0);
                0
            }
            _ => -2,
        },
    }
}

/// A file server's attribute record for one object (stat, fstat). A kind
/// outside 1..=2 is refused with -5 and nothing is written (SPEC A21).
fn remote_attr<T: From<RawAttrV2>>(
    attr: Result<[u8; absd_fsd::proto::ATTR_BYTES], i64>,
    out: *mut T,
) -> i64 {
    match attr {
        Ok(bytes) => {
            let kind = match crate::wire_kind::of_attr(&bytes) {
                Ok(kind) => crate::wire_kind::word(kind),
                Err(code) => return code,
            };
            write_attr(&bytes, kind, out);
            0
        }
        Err(code) => code,
    }
}

/// A directory listing entry's attribute record: a kind outside 1..=2 is
/// marked unknown (`wire_kind::ENTRY_UNKNOWN`), never a file or a
/// directory, and the listing goes on (SPEC A21).
fn entry_attr<T: From<RawAttrV2>>(bytes: &[u8; absd_fsd::proto::ATTR_BYTES], out: *mut T) {
    write_attr(bytes, crate::wire_kind::entry_word(bytes), out);
}

/// The single wire decoder for both versions. V1 projects the first six
/// fields; V2 also preserves mtime. The caller supplies the decoded kind.
fn write_attr<T: From<RawAttrV2>>(
    bytes: &[u8; absd_fsd::proto::ATTR_BYTES],
    kind: u32,
    out: *mut T,
) {
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let half = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let raw = RawAttrV2 {
        kind,
        readonly: half(4),
        size: word(8),
        filesystem: word(16),
        serial: word(24),
        links: word(32),
        mtime: word(40),
    };
    unsafe { out.write(raw.into()) };
}

fn with_mounted(f: impl FnOnce(&mut Fs<RegionDevice>) -> Result<(), Error>) -> i64 {
    match backend() {
        Backend::Fs(fs) => result(f(fs)),
        _ => -95,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_fs_set_readonly(handle: u64, readonly: u32) -> i64 {
    if crate::fsd::active() {
        return crate::fsd::set_readonly(handle, readonly != 0);
    }
    with_mounted(|fs| fs.set_readonly(handle, readonly != 0))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_set_readonly_path(
    path: *const u8,
    length: usize,
    readonly: u32,
) -> i64 {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return crate::fsd::set_readonly_path(&resolve(path), readonly != 0);
    }
    with_mounted(|fs| fs.set_readonly_path(&normalize(path), readonly != 0))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_mkdir(path: *const u8, length: usize) -> i64 {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return crate::fsd::path_op(absd_fsd::proto::op::MKDIR, &resolve(path));
    }
    with_mounted(|fs| fs.mkdir(&normalize(path)))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_rmdir(path: *const u8, length: usize) -> i64 {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return crate::fsd::path_op(absd_fsd::proto::op::RMDIR, &resolve(path));
    }
    with_mounted(|fs| fs.rmdir(&normalize(path)))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_unlink(path: *const u8, length: usize) -> i64 {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return crate::fsd::path_op(absd_fsd::proto::op::UNLINK, &resolve(path));
    }
    with_mounted(|fs| fs.unlink(&normalize(path)))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_rename(
    from: *const u8,
    from_length: usize,
    to: *const u8,
    to_length: usize,
    noreplace: u32,
) -> i64 {
    let (from, to) = unsafe { (slice(from, from_length), slice(to, to_length)) };
    if crate::fsd::active() {
        return crate::fsd::rename(&resolve(from), &resolve(to), noreplace != 0);
    }
    with_mounted(|fs| fs.rename(&normalize(from), &normalize(to), noreplace != 0))
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_readdir(
    path: *const u8,
    length: usize,
    index: u64,
    name: *mut u8,
    capacity: usize,
    out: *mut RawAttr,
) -> isize {
    unsafe { readdir(path, length, index, name, capacity, out) }
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_readdir_v2(
    path: *const u8,
    length: usize,
    index: u64,
    name: *mut u8,
    capacity: usize,
    out: *mut RawAttrV2,
) -> isize {
    unsafe { readdir(path, length, index, name, capacity, out) }
}

unsafe fn readdir<T: From<RawAttrV2>>(
    path: *const u8,
    length: usize,
    index: u64,
    name: *mut u8,
    capacity: usize,
    out: *mut T,
) -> isize {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return match crate::fsd::read_dir_entry(&resolve(path), index) {
            Ok(Some((entry, attr))) => {
                if entry.len() > capacity {
                    return -22;
                }
                unsafe { core::ptr::copy_nonoverlapping(entry.as_ptr(), name, entry.len()) };
                entry_attr(&attr, out);
                entry.len() as isize
            }
            Ok(None) => 0,
            Err(code) => code as isize,
        };
    }
    let Backend::Fs(fs) = backend() else {
        return -95;
    };
    let entries: Vec<_> = match fs.read_dir(&normalize(path)) {
        Ok(entries) => entries,
        Err(error) => return errno(error) as isize,
    };
    let Some((entry, attr)) = entries.get(index as usize) else {
        return 0;
    };
    if entry.len() > capacity {
        return -22;
    }
    unsafe { core::ptr::copy_nonoverlapping(entry.as_ptr(), name, entry.len()) };
    fill(out, *attr);
    entry.len() as isize
}

// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_fs_canonical(
    path: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
) -> isize {
    let path = unsafe { slice(path, length) };
    if crate::fsd::active() {
        return match crate::fsd::canonical(&resolve(path)) {
            Ok(canonical) if canonical.len() <= capacity => {
                unsafe { core::ptr::copy_nonoverlapping(canonical.as_ptr(), out, canonical.len()) };
                canonical.len() as isize
            }
            Ok(_) => -22,
            Err(code) => code as isize,
        };
    }
    let Backend::Fs(fs) = backend() else {
        return -95;
    };
    match fs.canonical(&normalize(path)) {
        Ok(canonical) if canonical.len() <= capacity => {
            unsafe { core::ptr::copy_nonoverlapping(canonical.as_ptr(), out, canonical.len()) };
            canonical.len() as isize
        }
        Ok(_) => -22,
        Err(error) => errno(error) as isize,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_fs_lock(handle: u64, mode: u32) -> i64 {
    if crate::fsd::active() {
        return crate::fsd::lock(handle, mode);
    }
    with_mounted(|fs| match mode {
        0 => fs.unlock(handle),
        1 => fs.try_lock(handle, false),
        2 => fs.try_lock(handle, true),
        _ => Err(Error::Invalid),
    })
}
