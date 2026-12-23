//! Experimental ABSD filesystem: the durable naming, identity, installation,
//! and sync semantics one real workload (SQLite in WAL mode under AG's store)
//! demands, over one bounded region, entirely in userspace.
//!
//! Durability model: every namespace operation (create, mkdir, unlink,
//! rmdir, tree removal, rename, rename-no-clobber, read-only change)
//! commits a new whole metadata image before it returns. File data is
//! written through in place; size and block-map changes become durable at
//! the next commit, which any `sync` of any object performs. The single
//! linearization and durability point of a commit is one superblock sector
//! write. Mount never rolls back: it uses the newest superblock or refuses.
//!
//! Identity: an object is `(fs_id, serial)`. Serials are allocated from a
//! persisted counter and never reused, so a replacement object can never
//! validate as the object it replaced, whatever storage it lands on.
//!
//! Locks and open handles are volatile process state and are never written.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod cache;
mod image;
#[cfg(test)]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

pub use cache::ReadCacheStats;
pub use image::{BLOCK, Geometry, MAX_NAME, OBJECT_BUDGET};
use image::{
    HEADER_BYTES, Image, ROOT, Record, SECTORS_PER_BLOCK, Superblock, record_bytes, sha256,
    valid_name,
};

pub const SECTOR: usize = 512;
/// Largest run a device sees in one `read_run`/`write_run`: one block, the
/// unit every data address and both metadata halves are laid out in.
pub const MAX_RUN_SECTORS: u64 = SECTORS_PER_BLOCK;
const MAX_RUN_BYTES: usize = MAX_RUN_SECTORS as usize * SECTOR;
/// The longest contiguous extent a read hands the device in one request
/// (`Device::read_extent`): sixteen blocks.
pub const MAX_EXTENT_SECTORS: u64 = 128;
const MAX_EXTENT_BYTES: usize = MAX_EXTENT_SECTORS as usize * SECTOR;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    File,
    Dir,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    NoSpace,
    /// The mount has no write authority.
    ReadOnlyFs,
    /// The object is read-only or the handle lacks the access.
    Denied,
    Invalid,
    WouldBlock,
    BadHandle,
    Device(i64),
    /// An earlier device failure left memory ahead of the device.
    Poisoned,
    Unformatted,
    /// Format found bytes it would destroy.
    NotBlank,
    Corrupt(&'static str),
    /// The region holds a filesystem of another format version. It is
    /// never read, repaired, or formatted over; a host-side migration
    /// (`docs/FILESYSTEM.md`, "Format 2") is the only way forward.
    UnsupportedFormat,
}

/// One bounded run of 512-byte sectors, addressed from zero. Writes are
/// acknowledged in issue order; `flush` is the device barrier.
///
/// The run methods move `1..=MAX_RUN_SECTORS` consecutive sectors in one
/// request. Data runs stay inside one block and image runs inside one
/// metadata half; only format's blank scan reads across those lines. A
/// run is not atomic: a failed `write_run` may have put any subset of its
/// sectors on the device (a leading run on the backends qualified so far,
/// as a sequence of single writes that failed part way would), and the
/// library treats every case the same: the
/// mount is poisoned, the superblocks and committed half are untouched,
/// and file bytes rewritten in place are indeterminate per sector until
/// the next commit. A failed `read_run` leaves the buffer unspecified. The
/// defaults issue one sector at a time, so a device that only knows
/// single sectors needs nothing more.
pub trait Device {
    fn sectors(&self) -> u64;
    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error>;
    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error>;
    fn flush(&mut self) -> Result<(), Error>;

    /// Reads `buffer.len() / SECTOR` consecutive sectors from `sector`.
    fn read_run(&mut self, sector: u64, buffer: &mut [u8]) -> Result<(), Error> {
        for (index, chunk) in buffer.chunks_exact_mut(SECTOR).enumerate() {
            self.read(sector + index as u64, chunk.try_into().unwrap())?;
        }
        Ok(())
    }

    /// Reads `buffer.len() / SECTOR` consecutive sectors from `sector`,
    /// more than `MAX_RUN_SECTORS` and at most `MAX_EXTENT_SECTORS`, in one
    /// request, if the device takes requests that long. `Ok(false)` means
    /// it does not: nothing was read, the buffer is unspecified, and the
    /// caller reads the same sectors with `read_run`. The default takes
    /// none. Only file data is read this way, and only sectors the
    /// caller's read asked for.
    fn read_extent(&mut self, _sector: u64, _buffer: &mut [u8]) -> Result<bool, Error> {
        Ok(false)
    }

    /// Writes `buffer.len() / SECTOR` consecutive sectors from `sector`,
    /// in order.
    fn write_run(&mut self, sector: u64, buffer: &[u8]) -> Result<(), Error> {
        for (index, chunk) in buffer.chunks_exact(SECTOR).enumerate() {
            self.write(sector + index as u64, chunk.try_into().unwrap())?;
        }
        Ok(())
    }
}

/// Checks a run the library is about to issue: whole sectors, within the
/// bound, and within the device.
fn run_checked<D: Device>(device: &D, sector: u64, bytes: usize) -> Result<(), Error> {
    if bytes == 0 || !bytes.is_multiple_of(SECTOR) || bytes > MAX_RUN_BYTES {
        return Err(Error::Invalid);
    }
    match sector.checked_add((bytes / SECTOR) as u64) {
        Some(end) if end <= device.sectors() => Ok(()),
        _ => Err(Error::Invalid),
    }
}

fn read_run<D: Device>(device: &mut D, sector: u64, buffer: &mut [u8]) -> Result<(), Error> {
    run_checked(device, sector, buffer.len())?;
    device.read_run(sector, buffer)
}

/// One extent request, checked like a run: whole sectors, longer than a
/// run, within the extent bound and the device.
fn read_extent<D: Device>(device: &mut D, sector: u64, buffer: &mut [u8]) -> Result<bool, Error> {
    let bytes = buffer.len();
    if !bytes.is_multiple_of(SECTOR) || bytes <= MAX_RUN_BYTES || bytes > MAX_EXTENT_BYTES {
        return Err(Error::Invalid);
    }
    match sector.checked_add((bytes / SECTOR) as u64) {
        Some(end) if end <= device.sectors() => device.read_extent(sector, buffer),
        _ => Err(Error::Invalid),
    }
}

fn write_run<D: Device>(device: &mut D, sector: u64, buffer: &[u8]) -> Result<(), Error> {
    run_checked(device, sector, buffer.len())?;
    device.write_run(sector, buffer)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attr {
    pub kind: Kind,
    pub size: u64,
    pub readonly: bool,
    pub fs_id: u64,
    pub serial: u64,
    /// 1 while the object has a name, 0 once unlinked but still open.
    pub links: u32,
    /// Seconds since the Unix epoch of the last change to the object's
    /// content or size (files) or entries (directories); 0 is unknown.
    pub mtime: u64,
}

#[derive(Clone, Debug)]
struct Object {
    parent: u64,
    name: Vec<u8>,
    kind: Kind,
    readonly: bool,
    size: u64,
    blocks: Vec<u32>,
    linked: bool,
    mtime: u64,
}

#[derive(Clone, Copy, Debug)]
struct Open {
    serial: u64,
    read: bool,
    write: bool,
}

#[derive(Default)]
struct LockState {
    exclusive: Option<u64>,
    shared: BTreeSet<u64>,
}

struct Bits(Vec<u64>);

impl Bits {
    fn new(count: u32) -> Self {
        Self(vec![0; (count as usize).div_ceil(64)])
    }
    fn clear(&mut self) {
        self.0.fill(0);
    }
    fn get(&self, bit: u32) -> bool {
        self.0[bit as usize / 64] & (1 << (bit % 64)) != 0
    }
    fn copy_from(&mut self, other: &Bits) {
        self.0.copy_from_slice(&other.0);
    }
    fn set(&mut self, bit: u32, value: bool) {
        let word = &mut self.0[bit as usize / 64];
        if value {
            *word |= 1 << (bit % 64)
        } else {
            *word &= !(1 << (bit % 64))
        }
    }
}

/// What commits cost on the device, for write-amplification accounting;
/// data writes are the caller's own and are not counted here.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WriteStats {
    /// Commits since mount.
    pub commits: u64,
    /// Metadata image bytes those commits wrote (whole sectors).
    pub image_bytes: u64,
    /// Superblock sectors those commits wrote (one per commit).
    pub superblock_sectors: u64,
}

/// Image runs one [`Fs::step_cycle`] writes at most: 2 x 4 KiB.
pub const RUNS_PER_STEP: usize = 2;

/// What [`Fs::begin_cycle`] started.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CycleKind {
    /// A new metadata image (memory was dirty).
    Image,
    /// A device flush alone (nothing in metadata changed).
    Flush,
}

/// What one [`Fs::step_cycle`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Wrote image runs; the cycle goes on.
    Wrote,
    /// Flushed the device ahead of the superblock; the cycle goes on.
    Flushed,
    /// Wrote the superblock; the cycle goes on.
    Superblock,
    /// The cycle completed: its final flush returned and, for an image,
    /// the new image is the durable one.
    Completed { cycle: u64, seq: u64 },
}

/// Whether `n` more data blocks can be allocated, now or after the
/// commits that release blocks the durable or in-flight images still hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Space {
    Now,
    /// After the in-flight image installs (it frees durable \ (in-flight | live)).
    AfterInflight,
    /// After the next image commit too (it frees everything not live).
    AfterNext,
    /// Not even then: only live blocks remain.
    Never,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Write,
    Flush1,
    Superblock,
    Flush2,
}

/// The commit cycle in flight; at most one.
enum Cycle {
    Image { number: u64, seq: u64, bytes: Vec<u8>, digest: [u8; 32], next_run: usize, phase: Phase },
    Flush { number: u64 },
}

pub struct Fs<D: Device> {
    device: D,
    geometry: Geometry,
    fs_id: u64,
    seq: u64,
    /// The selected superblock's digest of the committed metadata image.
    digest: [u8; 32],
    next_serial: u64,
    objects: BTreeMap<u64, Object>,
    children: BTreeMap<(u64, Vec<u8>), u64>,
    /// Blocks the last durable image references.
    durable: Bits,
    /// Blocks the image being written references (empty with no image
    /// cycle in flight). Never allocatable while that cycle is in flight:
    /// a crash after its superblock write selects it.
    inflight: Bits,
    cycle: Option<Cycle>,
    cycles_begun: u64,
    cycles_completed: u64,
    /// Namespace changes leave the commit to the caller's cycle instead of
    /// committing before they return (`set_deferred_commits`).
    defer: bool,
    /// Blocks the last failed allocation wanted (`take_shortfall`).
    shortfall: Option<usize>,
    /// Blocks current memory references, including unlinked open objects.
    live: Bits,
    cursor: u32,
    object_bytes: usize,
    /// Object-record bytes ordinary creation may not use (`set_reserve`).
    reserve: usize,
    dirty: bool,
    poisoned: bool,
    writable: bool,
    handles: BTreeMap<u64, Open>,
    next_handle: u64,
    open_counts: BTreeMap<u64, u32>,
    locks: BTreeMap<u64, LockState>,
    stats: WriteStats,
    /// What `mtime` records for a change now (`set_clock`); 0 is unknown.
    clock: u64,
    read_cache: cache::ReadCache,
    read_ahead: ReadAhead,
}

/// Sequential read-ahead state (`Fs::set_read_ahead`). The buffer is the
/// only memory it owns: one window, allocated when the window is set.
#[derive(Default)]
struct ReadAhead {
    /// One window of blocks; empty when read-ahead is off.
    buffer: Vec<u8>,
    /// Where the next read of a file continues one that just ended:
    /// `(serial, offset)` of the most recent reads, newest last.
    streams: [(u64, u64); READ_AHEAD_STREAMS],
    stats: ReadAheadStats,
}

/// Files whose sequential reads are followed at once.
const READ_AHEAD_STREAMS: usize = 4;
/// The largest read-ahead window: one extent.
pub const MAX_READ_AHEAD_BLOCKS: usize = MAX_EXTENT_BYTES / BLOCK;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReadAheadStats {
    /// Blocks in a window; zero when read-ahead is off.
    pub window: usize,
    /// Device requests issued ahead of a reader.
    pub requests: u64,
    /// Blocks those requests put in the cache.
    pub blocks: u64,
    /// Requests that failed; nothing of them was kept or reported.
    pub failures: u64,
}

fn components(path: &[u8]) -> Result<Vec<&[u8]>, Error> {
    if path.first() != Some(&b'/') {
        return Err(Error::Invalid);
    }
    let mut parts = Vec::new();
    for part in path.split(|byte| *byte == b'/') {
        if part.is_empty() {
            continue;
        }
        if !valid_name(part) {
            return Err(Error::Invalid);
        }
        parts.push(part);
    }
    Ok(parts)
}

fn write_image<D: Device>(
    device: &mut D,
    geometry: &Geometry,
    fs_id: u64,
    seq: u64,
    bytes: &[u8],
) -> Result<(), Error> {
    let first = geometry.half_first(seq % 2);
    let mut run = [0u8; MAX_RUN_BYTES];
    for (index, chunk) in bytes.chunks(MAX_RUN_BYTES).enumerate() {
        let sectors = chunk.len().div_ceil(SECTOR);
        run[..chunk.len()].copy_from_slice(chunk);
        run[chunk.len()..sectors * SECTOR].fill(0);
        write_run(device, first + (index * MAX_RUN_SECTORS as usize) as u64, &run[..sectors * SECTOR])?;
    }
    device.flush()?;
    let superblock = Superblock {
        fs_id,
        seq,
        image_len: bytes.len() as u32,
        digest: sha256(bytes),
        geometry: *geometry,
    };
    device.write(seq % 2, &superblock.encode())?;
    device.flush()
}

/// Formats a region that holds no bytes at all. Anything nonzero is
/// refused: format never destroys storage it cannot account for. The one
/// exception is an interrupted format, which can only have written the
/// superblock slots and metadata halves and committed nothing.
pub fn format<D: Device>(device: &mut D, fs_id: u64) -> Result<(), Error> {
    let geometry = Geometry::for_region(device.sectors())?;
    let first = match select(device) {
        Err(Error::Unformatted) => geometry.data_first,
        _ => 0,
    };
    let mut run = [0u8; MAX_RUN_BYTES];
    let mut lba = first;
    while lba < device.sectors() {
        let sectors = (device.sectors() - lba).min(MAX_RUN_SECTORS) as usize;
        read_run(device, lba, &mut run[..sectors * SECTOR])?;
        if run[..sectors * SECTOR].iter().any(|byte| *byte != 0) {
            return Err(Error::NotBlank);
        }
        lba += sectors as u64;
    }
    format_verified_blank(device, fs_id)
}

/// Formats a region the caller has itself just read back as all zero (the
/// layout format scans the whole device first); skips the second scan.
pub fn format_verified_blank<D: Device>(device: &mut D, fs_id: u64) -> Result<(), Error> {
    let geometry = Geometry::for_region(device.sectors())?;
    let root = Record {
        serial: ROOT,
        parent: 0,
        name: Vec::new(),
        kind: Kind::Dir,
        readonly: false,
        size: 0,
        blocks: Vec::new(),
        mtime: 0,
    };
    for seq in 0..2 {
        let image = Image {
            fs_id,
            seq,
            next_serial: ROOT + 1,
            geometry,
            records: vec![root.clone()],
        };
        write_image(device, &geometry, fs_id, seq, &image.encode())?;
    }
    Ok(())
}

/// Reads and checks the committed state without building a mount: the
/// selected superblock and its decoded image.
pub fn inspect<D: Device>(device: &mut D) -> Result<(u64, u64, usize), Error> {
    let (superblock, image) = select(device)?;
    Ok((superblock.fs_id, superblock.seq, image.records.len()))
}

fn select<D: Device>(device: &mut D) -> Result<(Superblock, Image), Error> {
    let geometry = Geometry::for_region(device.sectors())?;
    let mut slots = [None, None];
    for slot in 0..2u64 {
        let mut sector = [0u8; SECTOR];
        device.read(slot, &mut sector)?;
        slots[slot as usize] = Superblock::decode(&sector, slot)?;
    }
    let (zero, one) = match slots {
        [None, None] => return Err(Error::Unformatted),
        // Format writes slot 0 (sequence 0) before slot 1, and nothing is
        // committed until both exist: this is an interrupted format.
        [Some(zero), None] if zero.seq == 0 => return Err(Error::Unformatted),
        [Some(zero), Some(one)] => (zero, one),
        _ => return Err(Error::Corrupt("one superblock slot is blank")),
    };
    if zero.fs_id != one.fs_id || zero.geometry != geometry || one.geometry != geometry {
        return Err(Error::Corrupt("superblocks disagree with the region"));
    }
    let newest = if zero.seq.checked_add(1) == Some(one.seq) {
        one
    } else if one.seq.checked_add(1) == Some(zero.seq) {
        zero
    } else {
        return Err(Error::Corrupt("superblock sequences are not consecutive"));
    };
    let length = newest.image_len as usize;
    if length > (geometry.half_sectors as usize) * SECTOR {
        return Err(Error::Corrupt("image longer than its half"));
    }
    let first = geometry.half_first(newest.seq % 2);
    let mut bytes = vec![0u8; length.next_multiple_of(SECTOR)];
    for (index, chunk) in bytes.chunks_mut(MAX_RUN_BYTES).enumerate() {
        read_run(device, first + (index * MAX_RUN_SECTORS as usize) as u64, chunk)?;
    }
    bytes.truncate(length);
    if sha256(&bytes) != newest.digest {
        return Err(Error::Corrupt("image digest"));
    }
    let image = Image::decode(&bytes, &newest)?;
    Ok((newest, image))
}

impl<D: Device> Fs<D> {
    /// Mounts the newest committed state or refuses. `writable` is the
    /// authority the caller holds; without it every mutation is refused.
    pub fn mount(mut device: D, writable: bool) -> Result<Self, Error> {
        // What a writer mounts must already be durable: a superblock still in
        // a volatile device cache (left by a predecessor that died, or whose
        // final flush failed) could vanish at a power cut after this mount
        // had acted on it. A read-only mount cannot flush.
        if writable {
            device.flush()?;
        }
        let (superblock, image) = select(&mut device)?;
        let geometry = superblock.geometry;
        let mut fs = Self {
            device,
            geometry,
            fs_id: superblock.fs_id,
            seq: superblock.seq,
            digest: superblock.digest,
            next_serial: image.next_serial,
            objects: BTreeMap::new(),
            children: BTreeMap::new(),
            durable: Bits::new(geometry.data_blocks),
            inflight: Bits::new(geometry.data_blocks),
            cycle: None,
            cycles_begun: 0,
            cycles_completed: 0,
            defer: false,
            shortfall: None,
            live: Bits::new(geometry.data_blocks),
            cursor: 0,
            object_bytes: HEADER_BYTES,
            reserve: 0,
            dirty: false,
            poisoned: false,
            writable,
            handles: BTreeMap::new(),
            next_handle: 1,
            open_counts: BTreeMap::new(),
            locks: BTreeMap::new(),
            stats: WriteStats::default(),
            clock: 0,
            read_cache: cache::ReadCache::default(),
            read_ahead: ReadAhead::default(),
        };
        for record in image.records {
            for block in &record.blocks {
                fs.durable.set(*block, true);
                fs.live.set(*block, true);
            }
            fs.object_bytes += record_bytes(record.name.len());
            if record.serial != ROOT {
                fs.children
                    .insert((record.parent, record.name.clone()), record.serial);
            }
            fs.objects.insert(
                record.serial,
                Object {
                    parent: record.parent,
                    name: record.name,
                    kind: record.kind,
                    readonly: record.readonly,
                    size: record.size,
                    blocks: record.blocks,
                    linked: true,
                    mtime: record.mtime,
                },
            );
        }
        Ok(fs)
    }

    pub fn fs_id(&self) -> u64 {
        self.fs_id
    }

    pub fn sequence(&self) -> u64 {
        self.seq
    }

    /// The SHA-256 the selected superblock carries for the committed
    /// metadata image (the one `mount` checked): with `fs_id` and
    /// `sequence`, the identity of the committed state an operator's
    /// resume authorization names (`absd-fsd`'s `resume` module).
    pub fn image_digest(&self) -> [u8; 32] {
        self.digest
    }

    pub fn geometry(&self) -> Geometry {
        self.geometry
    }

    pub fn writable(&self) -> bool {
        self.writable
    }

    /// A device operation failed: memory may be ahead of the device, and
    /// whether the last commit reached it is unknown.
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub fn write_stats(&self) -> WriteStats {
        self.stats
    }

    /// Live namespace objects in this mounted image, including the root.
    /// This is read directly from the filesystem table for capacity
    /// qualification, independently of a session's RELEASE report.
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Sets the file data read cache's capacity in blocks. Zero disables it
    /// and drops every entry; shrinking evicts least recently used entries.
    pub fn set_read_cache(&mut self, blocks: usize) {
        self.read_cache.set_capacity(blocks);
    }

    /// Discard only this file's cached data before an independent readback.
    /// Writes populate the cache too. This neither syncs nor bypasses a
    /// device's own cache. Call sync first when verifying a new copy.
    pub fn invalidate_file_cache(&mut self, path: &[u8]) -> Result<(), Error> {
        self.usable()?;
        let serial = self.resolve(path)?;
        let file = &self.objects[&serial];
        if file.kind != Kind::File {
            return Err(Error::IsDir);
        }
        for &block in &file.blocks {
            self.read_cache.remove(block);
        }
        Ok(())
    }

    pub fn read_cache_stats(&self) -> ReadCacheStats {
        self.read_cache.stats()
    }

    /// Sets the sequential read-ahead window in blocks, at most
    /// `MAX_READ_AHEAD_BLOCKS`; zero turns it off and frees the window's
    /// buffer (`blocks * BLOCK` bytes of heap, the only memory read-ahead
    /// takes). Read-ahead fills the read cache, so it does nothing while
    /// the cache holds fewer than two windows.
    ///
    /// When a read smaller than the window continues the previous read of
    /// the same file and the block after it is not cached, the blocks that
    /// follow (of that file, consecutive on the device, not cached, at
    /// most one window) are read in one extent request and cached. These
    /// are sectors the caller has not asked for: a failure of that request
    /// is not reported and poisons nothing, nothing of it is kept, the
    /// read that later asks for those bytes meets the device itself, and
    /// read-ahead stays off for the mount from then on. A device that
    /// takes no extents gets no read-ahead either.
    pub fn set_read_ahead(&mut self, blocks: usize) {
        let blocks = blocks.min(MAX_READ_AHEAD_BLOCKS);
        self.read_ahead.buffer = vec![0; blocks * BLOCK];
        self.read_ahead.streams = [(0, 0); READ_AHEAD_STREAMS];
        self.read_ahead.stats.window = blocks;
    }

    pub fn read_ahead_stats(&self) -> ReadAheadStats {
        self.read_ahead.stats
    }

    pub fn device(&mut self) -> &mut D {
        self.read_cache.clear();
        &mut self.device
    }

    pub fn into_device(self) -> D {
        self.device
    }

    /// Blocks neither memory, the durable image nor an image being
    /// written references.
    pub fn free_blocks(&self) -> u32 {
        (0..self.geometry.data_blocks)
            .filter(|block| self.allocatable(*block))
            .count() as u32
    }

    fn allocatable(&self, block: u32) -> bool {
        !self.durable.get(block) && !self.live.get(block) && !self.inflight.get(block)
    }

    /// Whether `n` blocks can be allocated now, or only after one or two
    /// commit cycles install. With durable `D`, in-flight `I` and live `L`
    /// over all blocks `A`: now `A \ (D|I|L)`; after the in-flight image
    /// installs (`D := I`) `A \ (I|L)`; after one more image, whose
    /// snapshot is linked blocks only, `A \ L`. Nothing frees more.
    pub fn space(&self, n: usize) -> Space {
        let count = |free: &dyn Fn(u32) -> bool| (0..self.geometry.data_blocks).filter(|b| free(*b)).count();
        if n <= count(&|b| self.allocatable(b)) {
            return Space::Now;
        }
        let image = matches!(self.cycle, Some(Cycle::Image { .. }));
        if image && n <= count(&|b| !self.inflight.get(b) && !self.live.get(b)) {
            return Space::AfterInflight;
        }
        if n <= count(&|b| !self.live.get(b)) {
            return Space::AfterNext;
        }
        Space::Never
    }

    /// The block count the last allocation that ran out wanted, once.
    pub fn take_shortfall(&mut self) -> Option<usize> {
        self.shortfall.take()
    }

    /// With `true`, namespace changes (`open` creating, `mkdir`, `rmdir`,
    /// `unlink`, `rename`, `remove_tree`, `set_readonly[_path]`) apply in
    /// memory and leave the commit to a cycle the caller runs
    /// ([`Fs::begin_cycle`]); a success then promises nothing about
    /// durability until a cycle begun after it completes. Only the file
    /// server's request dispatcher sets it.
    pub fn set_deferred_commits(&mut self, defer: bool) {
        self.defer = defer;
    }

    /// Memory differs from the durable image, or a cycle is in flight.
    pub fn pending(&self) -> bool {
        self.dirty || self.cycle.is_some()
    }

    /// The number of the cycle in flight, if any.
    pub fn cycle_in_flight(&self) -> Option<u64> {
        match self.cycle {
            Some(Cycle::Image { number, .. } | Cycle::Flush { number }) => Some(number),
            None => None,
        }
    }

    /// Cycles begun since mount; the next one is numbered this plus one.
    pub fn cycles_begun(&self) -> u64 {
        self.cycles_begun
    }

    /// The highest cycle number completed (cycles complete in order).
    pub fn cycles_completed(&self) -> u64 {
        self.cycles_completed
    }

    /// Begins a commit cycle: a new image if memory is dirty, else a flush.
    /// The image is encoded now, from memory as it is between two
    /// operations; later changes wait for a later cycle. Refused while one
    /// is in flight.
    pub fn begin_cycle(&mut self) -> Result<CycleKind, Error> {
        self.usable()?;
        if self.cycle.is_some() {
            return Err(Error::Invalid);
        }
        let number = self.cycles_begun + 1;
        if !self.dirty {
            self.cycles_begun = number;
            self.cycle = Some(Cycle::Flush { number });
            return Ok(CycleKind::Flush);
        }
        self.mutable()?;
        let seq = self.seq + 1;
        // Encoding borrows this linked namespace. No names or block lists
        // are cloned, and the complete owned buffer precedes device effects.
        let bytes = image::encode_records(self.fs_id, seq, self.next_serial,
                                          self.geometry, self.linked_records());
        if bytes.len() > self.geometry.half_sectors as usize * SECTOR {
            // Impossible by the object budget; refuse rather than overrun.
            self.poisoned = true;
            return Err(Error::Corrupt("image exceeds its half"));
        }
        self.inflight.clear();
        for object in self.objects.values().filter(|object| object.linked) {
            for block in &object.blocks {
                self.inflight.set(*block, true);
            }
        }
        let digest = sha256(&bytes);
        self.dirty = false;
        self.cycles_begun = number;
        self.cycle = Some(Cycle::Image { number, seq, bytes, digest, next_run: 0, phase: Phase::Write });
        Ok(CycleKind::Image)
    }

    /// One bounded piece of the cycle in flight: up to [`RUNS_PER_STEP`]
    /// image runs, or one flush, or the superblock write. The image runs
    /// go to the half not in use; the superblock that selects them is
    /// written only after they are flushed, and the cycle completes only
    /// after the flush that follows it. A device error poisons the mount.
    pub fn step_cycle(&mut self) -> Result<Step, Error> {
        self.usable()?;
        let geometry = self.geometry;
        let fs_id = self.fs_id;
        let writable = self.writable;
        let result = match self.cycle.as_mut() {
            None => return Err(Error::Invalid),
            Some(Cycle::Flush { number }) => {
                let number = *number;
                if writable {
                    let result = self.device.flush();
                    self.device_result(result)?;
                }
                self.cycle = None;
                self.cycles_completed = number;
                return Ok(Step::Completed { cycle: number, seq: self.seq });
            }
            Some(Cycle::Image { seq, bytes, digest, next_run, phase, .. }) => match phase {
                Phase::Write => {
                    let first = geometry.half_first(*seq % 2);
                    let runs = bytes.len().div_ceil(MAX_RUN_BYTES);
                    let mut run = [0u8; MAX_RUN_BYTES];
                    let mut result = Ok(Step::Wrote);
                    let end = (*next_run + RUNS_PER_STEP).min(runs);
                    while *next_run < end {
                        let index = *next_run;
                        let chunk = &bytes[index * MAX_RUN_BYTES..((index + 1) * MAX_RUN_BYTES).min(bytes.len())];
                        let sectors = chunk.len().div_ceil(SECTOR);
                        run[..chunk.len()].copy_from_slice(chunk);
                        run[chunk.len()..sectors * SECTOR].fill(0);
                        if let Err(error) = write_run(&mut self.device,
                                first + (index * MAX_RUN_SECTORS as usize) as u64, &run[..sectors * SECTOR]) {
                            result = Err(error);
                            break;
                        }
                        *next_run += 1;
                    }
                    if *next_run >= runs {
                        *phase = Phase::Flush1;
                    }
                    result
                }
                Phase::Flush1 => {
                    *phase = Phase::Superblock;
                    self.device.flush().map(|()| Step::Flushed)
                }
                Phase::Superblock => {
                    let superblock = Superblock {
                        fs_id,
                        seq: *seq,
                        image_len: bytes.len() as u32,
                        digest: *digest,
                        geometry,
                    };
                    *phase = Phase::Flush2;
                    self.device.write(*seq % 2, &superblock.encode()).map(|()| Step::Superblock)
                }
                Phase::Flush2 => self.device.flush().map(|()| Step::Completed { cycle: 0, seq: 0 }),
            },
        };
        let step = self.device_result(result)?;
        if let Step::Completed { .. } = step {
            return Ok(self.install());
        }
        Ok(step)
    }

    /// The image cycle's final flush returned: its image is the durable
    /// one. Blocks only it references stay unallocatable (now as durable);
    /// blocks only the previous image referenced become allocatable.
    fn install(&mut self) -> Step {
        let Some(Cycle::Image { number, seq, bytes, digest, .. }) = self.cycle.take() else {
            unreachable!("install without an image cycle");
        };
        self.stats.commits += 1;
        self.stats.image_bytes += bytes.len().next_multiple_of(SECTOR) as u64;
        self.stats.superblock_sectors += 1;
        self.seq = seq;
        self.digest = digest;
        // The snapshot's blocks, not memory's now: memory may have freed or
        // allocated blocks since the snapshot was taken.
        self.durable.copy_from(&self.inflight);
        self.inflight.clear();
        self.cycles_completed = number;
        Step::Completed { cycle: number, seq }
    }

    /// Drives the cycle in flight, if any, to completion.
    pub fn finish_cycle(&mut self) -> Result<(), Error> {
        while self.cycle.is_some() {
            self.step_cycle()?;
        }
        Ok(())
    }

    fn usable(&self) -> Result<(), Error> {
        if self.poisoned {
            Err(Error::Poisoned)
        } else {
            Ok(())
        }
    }

    fn mutable(&self) -> Result<(), Error> {
        self.usable()?;
        if self.writable {
            Ok(())
        } else {
            Err(Error::ReadOnlyFs)
        }
    }

    fn device_result<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.read_cache.clear();
            self.poisoned = true;
        }
        result
    }

    fn walk(&self, parts: &[&[u8]]) -> Result<u64, Error> {
        let mut cursor = ROOT;
        for part in parts {
            if self.objects[&cursor].kind != Kind::Dir {
                return Err(Error::NotDir);
            }
            cursor = *self
                .children
                .get(&(cursor, part.to_vec()))
                .ok_or(Error::NotFound)?;
        }
        Ok(cursor)
    }

    fn resolve(&self, path: &[u8]) -> Result<u64, Error> {
        self.walk(&components(path)?)
    }

    fn resolve_parent<'p>(&self, path: &'p [u8]) -> Result<(u64, &'p [u8]), Error> {
        let parts = components(path)?;
        let (name, parents) = parts.split_last().ok_or(Error::Invalid)?;
        let parent = self.walk(parents)?;
        if self.objects[&parent].kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        Ok((parent, name))
    }

    fn budget(&self, added: usize, removed: usize) -> Result<(), Error> {
        self.budget_keeping(added, removed, self.reserve)
    }

    fn budget_keeping(&self, added: usize, removed: usize, reserve: usize) -> Result<(), Error> {
        if self.object_bytes + added - removed > OBJECT_BUDGET.saturating_sub(reserve) {
            Err(Error::NoSpace)
        } else {
            Ok(())
        }
    }

    /// Keeps `bytes` of the object budget back from ordinary creation
    /// (`open` with create, `mkdir`, `rename` into a longer name), so that
    /// [`Fs::mkdir_reserved`] can still make a directory on a filesystem
    /// its users have filled. This mount's policy, not the format's: a
    /// fresh mount starts with no reserve.
    /// The wall clock, in Unix seconds, for the changes that follow until
    /// the next call; `None` (unavailable or refused) records 0, which
    /// means unknown. The caller sets it before each operation: the
    /// library never reads a clock itself. A fresh mount starts at `None`.
    pub fn set_clock(&mut self, now: Option<u64>) {
        self.clock = now.unwrap_or(0);
    }

    /// The object changed now: content or size (a file), entries (a
    /// directory). Only a linked object's change needs a commit.
    fn touch(&mut self, serial: u64) {
        let clock = self.clock;
        let object = self.objects.get_mut(&serial).unwrap();
        if object.mtime != clock {
            object.mtime = clock;
            if object.linked {
                self.dirty = true;
            }
        }
    }

    pub fn set_reserve(&mut self, bytes: usize) {
        self.reserve = bytes;
    }

    fn attr(&self, serial: u64) -> Attr {
        let object = &self.objects[&serial];
        Attr {
            kind: object.kind,
            size: object.size,
            readonly: object.readonly,
            fs_id: self.fs_id,
            serial,
            links: u32::from(object.linked),
            mtime: object.mtime,
        }
    }

    fn linked_records(&self) -> impl Iterator<Item = image::RecordRef<'_>> + Clone + '_ {
        self.objects.iter().filter(|(_, object)| object.linked).map(|(serial, object)| image::RecordRef {
            serial: *serial,
            parent: object.parent,
            name: &object.name,
            kind: object.kind,
            readonly: object.readonly,
            size: object.size,
            blocks: &object.blocks,
            mtime: object.mtime,
        })
    }

    /// Writes the whole namespace as the next image and switches the
    /// superblock to it, before returning: a cycle in flight completes
    /// first, then one more runs whole. Blocks the previous image
    /// referenced and this one does not become allocatable only after this
    /// returns. With deferred commits set, only marks memory dirty.
    fn commit(&mut self) -> Result<(), Error> {
        self.mutable()?;
        self.dirty = true;
        if self.defer {
            return Ok(());
        }
        self.finish_cycle()?;
        self.begin_cycle()?;
        self.finish_cycle()
    }

    /// Makes every completed operation durable: completes a cycle in
    /// flight, then runs one more (an image if memory is dirty, else a
    /// flush) to completion.
    pub fn sync(&mut self) -> Result<(), Error> {
        self.usable()?;
        self.finish_cycle()?;
        if !self.dirty && !self.writable {
            return Ok(());
        }
        self.begin_cycle()?;
        self.finish_cycle()
    }

    /// Transitions a preallocated one-sector owner marker without writing
    /// filesystem metadata. The caller must keep the file's allocation and
    /// name fixed for its lifetime. No allocation, resize or mtime update
    /// occurs; the exact old sector must match before the write. This is
    /// for the file server's startup guard, not ordinary file I/O.
    /// Public because the owner protocol lives in the separate fsd crate;
    /// it requires an existing full-write Fs and grants no new device or
    /// session authority. Callers must reserve a private fixed owner file
    /// and follow that protocol. It is not an atomic ordinary-file update.
    pub fn transition_sector_marker(
        &mut self,
        path: &[u8],
        expected: &[u8; SECTOR],
        next: &[u8; SECTOR],
    ) -> Result<(), Error> {
        self.mutable()?;
        if self.dirty || self.cycle.is_some() {
            return Err(Error::Invalid);
        }
        let object = &self.objects[&self.resolve(path)?];
        if object.kind != Kind::File || object.readonly
            || object.size != SECTOR as u64 || object.blocks.len() != 1 {
            return Err(Error::Invalid);
        }
        let block = object.blocks[0];
        let sector = self.geometry.block_sector(block);
        let mut current = [0u8; SECTOR];
        let read = self.device.read(sector, &mut current);
        self.device_result(read)?;
        if &current != expected {
            return Err(Error::Invalid);
        }
        let write = self.device.write(sector, next);
        if write.is_err() {
            self.read_cache.remove(block);
        }
        self.device_result(write)?;
        self.read_cache.write(block, 0, next);
        let flush = self.device.flush();
        self.device_result(flush)
    }

    fn handle(&self, handle: u64) -> Result<Open, Error> {
        self.handles.get(&handle).copied().ok_or(Error::BadHandle)
    }

    pub fn open(&mut self, path: &[u8], flags: OpenFlags) -> Result<u64, Error> {
        self.usable()?;
        let wants_write = flags.write || flags.truncate;
        let parts = components(path)?;
        let serial = match parts.split_last() {
            None => {
                if wants_write || flags.create_new {
                    return Err(Error::IsDir);
                }
                ROOT
            }
            Some((name, parents)) => {
                let parent = self.walk(parents)?;
                if self.objects[&parent].kind != Kind::Dir {
                    return Err(Error::NotDir);
                }
                match self.children.get(&(parent, name.to_vec())).copied() {
                    Some(serial) => {
                        if flags.create_new {
                            return Err(Error::Exists);
                        }
                        let object = &self.objects[&serial];
                        if object.kind == Kind::Dir && wants_write {
                            return Err(Error::IsDir);
                        }
                        if wants_write {
                            self.mutable()?;
                            if object.readonly {
                                return Err(Error::Denied);
                            }
                        }
                        if flags.truncate {
                            self.resize(serial, 0)?;
                        }
                        serial
                    }
                    None => {
                        if !(flags.create || flags.create_new) {
                            return Err(Error::NotFound);
                        }
                        self.mutable()?;
                        self.budget(record_bytes(name.len()), 0)?;
                        let serial = self.insert(parent, name, Kind::File);
                        self.commit()?;
                        serial
                    }
                }
            }
        };
        let handle = self.next_handle;
        self.next_handle += 1;
        self.handles.insert(
            handle,
            Open {
                serial,
                read: flags.read,
                write: flags.write,
            },
        );
        *self.open_counts.entry(serial).or_insert(0) += 1;
        Ok(handle)
    }

    fn insert(&mut self, parent: u64, name: &[u8], kind: Kind) -> u64 {
        let serial = self.next_serial;
        self.next_serial += 1;
        self.objects.insert(
            serial,
            Object {
                parent,
                name: name.to_vec(),
                kind,
                readonly: false,
                size: 0,
                blocks: Vec::new(),
                linked: true,
                mtime: self.clock,
            },
        );
        self.children.insert((parent, name.to_vec()), serial);
        self.object_bytes += record_bytes(name.len());
        self.dirty = true;
        self.touch(parent);
        serial
    }

    /// Removes the name. An object still open lives on unnamed until its
    /// last handle closes; its blocks stay reserved until then.
    fn detach(&mut self, serial: u64) {
        let object = self.objects.get_mut(&serial).unwrap();
        let parent = object.parent;
        self.children.remove(&(parent, object.name.clone()));
        object.linked = false;
        self.object_bytes -= record_bytes(object.name.len());
        self.dirty = true;
        self.touch(parent);
        if self.open_counts.get(&serial).copied().unwrap_or(0) == 0 {
            self.drop_object(serial);
        }
    }

    fn drop_object(&mut self, serial: u64) {
        let object = self.objects.remove(&serial).unwrap();
        for block in object.blocks {
            self.live.set(block, false);
        }
        self.locks.remove(&serial);
    }

    pub fn close(&mut self, handle: u64) -> Result<(), Error> {
        let open = self.handles.remove(&handle).ok_or(Error::BadHandle)?;
        self.release(open.serial, handle);
        let count = self.open_counts.get_mut(&open.serial).unwrap();
        *count -= 1;
        if *count == 0 {
            self.open_counts.remove(&open.serial);
            if !self.objects[&open.serial].linked {
                self.drop_object(open.serial);
            }
        }
        Ok(())
    }

    /// Publish complete replacement bytes using a fresh sibling, sync, and
    /// replacing rename. If the old file was synced, a crash exposes its
    /// complete bytes or the complete new bytes, under the device flush law.
    /// Open readers retain the old object. This needs space for both versions;
    /// a crash may leave a private temporary. Device failures remain uncertain
    /// and poison the mount; this never repairs or retries them. It does not
    /// make arbitrary in-place writes atomic or serialize external writers.
    pub fn replace_file(&mut self, path: &[u8], bytes: &[u8]) -> Result<(), Error> {
        self.mutable()?;
        match self.stat(path) {
            Ok(attr) if attr.kind == Kind::Dir => return Err(Error::IsDir),
            Ok(attr) if attr.readonly => return Err(Error::Denied),
            Ok(_) | Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
        let parts = components(path)?;
        let (name, parents) = parts.split_last().ok_or(Error::IsDir)?;
        let mut parent = vec![b'/'];
        for part in parents {
            parent.extend_from_slice(part);
            parent.push(b'/');
        }
        for index in 0..64 {
            let temporary_name = alloc::format!(".absd-replace-{index:04}");
            if temporary_name.as_bytes() == *name {
                continue;
            }
            let mut temporary = parent.clone();
            temporary.extend_from_slice(temporary_name.as_bytes());
            let handle = match self.open(&temporary, OpenFlags {
                write: true, create_new: true, ..Default::default()
            }) {
                Ok(handle) => handle,
                Err(Error::Exists) => continue,
                Err(error) => return Err(error),
            };
            let written = self.write_at(handle, 0, bytes).and_then(|count| {
                if count == bytes.len() { self.sync() } else { Err(Error::NoSpace) }
            });
            let closed = self.close(handle);
            let result = written.and(closed).and_then(|()| self.rename(&temporary, path, false));
            if result.is_err() {
                // Only the sibling created by this call is disposable. A
                // poisoned mount refuses cleanup, retaining uncertain state.
                let _ = self.unlink(&temporary);
            }
            return result;
        }
        Err(Error::Exists)
    }

    pub fn stat(&self, path: &[u8]) -> Result<Attr, Error> {
        self.usable()?;
        Ok(self.attr(self.resolve(path)?))
    }

    /// Whether the object `serial` has a name now: false once it is
    /// unlinked (open or not) or gone. Reads nothing from the device.
    pub fn linked(&self, serial: u64) -> bool {
        self.objects.get(&serial).is_some_and(|object| object.linked)
    }

    pub fn fstat(&self, handle: u64) -> Result<Attr, Error> {
        self.usable()?;
        Ok(self.attr(self.handle(handle)?.serial))
    }

    /// Current name of the object behind an open handle, for policy checks
    /// during this request only. A displaced object has no name even if a
    /// replacement now occupies its old path. This does not grant access.
    pub fn linked_path(&self, handle: u64) -> Result<Option<Vec<u8>>, Error> {
        self.usable()?;
        let mut serial = self.handle(handle)?.serial;
        let mut path = Vec::new();
        for _ in 0..self.objects.len() {
            if serial == ROOT {
                if path.is_empty() {
                    path.push(b'/');
                }
                path.reverse();
                return Ok(Some(path));
            }
            let object = self.objects.get(&serial).ok_or(Error::Corrupt("missing parent"))?;
            if !object.linked {
                return Ok(None);
            }
            path.extend(object.name.iter().rev().copied());
            path.push(b'/');
            serial = object.parent;
        }
        Err(Error::Corrupt("cyclic parent chain"))
    }

    /// The normalized path of an existing object. There are no links and
    /// no dot components, so this is the path itself once it resolves.
    pub fn canonical(&self, path: &[u8]) -> Result<Vec<u8>, Error> {
        self.usable()?;
        let parts = components(path)?;
        self.walk(&parts)?;
        if parts.is_empty() {
            return Ok(b"/".to_vec());
        }
        let mut out = Vec::new();
        for part in parts {
            out.push(b'/');
            out.extend_from_slice(part);
        }
        Ok(out)
    }

    /// Entries of a directory in name order.
    pub fn read_dir(&self, path: &[u8]) -> Result<Vec<(Vec<u8>, Attr)>, Error> {
        self.usable()?;
        let serial = self.resolve(path)?;
        if self.objects[&serial].kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        Ok(self
            .children
            .range((serial, Vec::new())..)
            .take_while(|((parent, _), _)| *parent == serial)
            .map(|((_, name), child)| (name.clone(), self.attr(*child)))
            .collect())
    }

    pub fn mkdir(&mut self, path: &[u8]) -> Result<(), Error> {
        self.mkdir_keeping(path, self.reserve)
    }

    /// `mkdir` that may use the reserve (`set_reserve`): for the directory
    /// a service must be able to make however full its users left the
    /// filesystem.
    pub fn mkdir_reserved(&mut self, path: &[u8]) -> Result<(), Error> {
        self.mkdir_keeping(path, 0)
    }

    fn mkdir_keeping(&mut self, path: &[u8], reserve: usize) -> Result<(), Error> {
        self.mutable()?;
        let (parent, name) = self.resolve_parent(path)?;
        if self.children.contains_key(&(parent, name.to_vec())) {
            return Err(Error::Exists);
        }
        self.budget_keeping(record_bytes(name.len()), 0, reserve)?;
        self.insert(parent, name, Kind::Dir);
        self.commit()
    }

    pub fn rmdir(&mut self, path: &[u8]) -> Result<(), Error> {
        self.mutable()?;
        let serial = self.resolve(path)?;
        if serial == ROOT {
            return Err(Error::Invalid);
        }
        if self.objects[&serial].kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        if self
            .children
            .range((serial, Vec::new())..)
            .next()
            .is_some_and(|((p, _), _)| *p == serial)
        {
            return Err(Error::NotEmpty);
        }
        self.detach(serial);
        self.commit()
    }

    pub fn unlink(&mut self, path: &[u8]) -> Result<(), Error> {
        self.mutable()?;
        let serial = self.resolve(path)?;
        if self.objects[&serial].kind == Kind::Dir {
            return Err(Error::IsDir);
        }
        self.detach(serial);
        self.commit()
    }

    /// Removes everything below the directory `path`, and `path` itself
    /// when `and_self`, in one commit: the whole subtree or none of it is
    /// what a crash can expose. The walk keeps its own stack, so depth
    /// costs memory, not call frames. Returns how many objects it removed.
    pub fn remove_tree(&mut self, path: &[u8], and_self: bool) -> Result<usize, Error> {
        self.mutable()?;
        let top = self.resolve(path)?;
        if self.objects[&top].kind != Kind::Dir {
            return Err(Error::NotDir);
        }
        if and_self && top == ROOT {
            return Err(Error::Invalid);
        }
        // Every object below `top`, each after its directory.
        let mut order = Vec::new();
        let mut pending = vec![top];
        while let Some(dir) = pending.pop() {
            for ((_, _), child) in self
                .children
                .range((dir, Vec::new())..)
                .take_while(|((p, _), _)| *p == dir)
            {
                order.push(*child);
                if self.objects[child].kind == Kind::Dir {
                    pending.push(*child);
                }
            }
        }
        if and_self {
            order.insert(0, top);
        }
        let removed = order.len();
        if removed == 0 {
            return Ok(0);
        }
        // Children before their directories.
        for serial in order.into_iter().rev() {
            self.detach(serial);
        }
        self.commit()?;
        Ok(removed)
    }

    /// Moves `from` to `to` in one commit. A file may replace a file unless
    /// `noreplace`; nothing else is replaced. The old and new namespaces are
    /// the only states a crash can expose.
    pub fn rename(&mut self, from: &[u8], to: &[u8], noreplace: bool) -> Result<(), Error> {
        self.mutable()?;
        let source = self.resolve(from)?;
        if source == ROOT {
            return Err(Error::Invalid);
        }
        let (parent, name) = self.resolve_parent(to)?;
        let kind = self.objects[&source].kind;
        if kind == Kind::Dir {
            let mut cursor = parent;
            while cursor != 0 {
                if cursor == source {
                    return Err(Error::Invalid);
                }
                cursor = self.objects[&cursor].parent;
            }
        }
        let existing = self.children.get(&(parent, name.to_vec())).copied();
        if existing == Some(source) {
            return Ok(());
        }
        if let Some(target) = existing {
            if noreplace {
                return Err(Error::Exists);
            }
            if self.objects[&target].kind == Kind::Dir {
                return Err(Error::IsDir);
            }
            if kind == Kind::Dir {
                return Err(Error::NotDir);
            }
        }
        let old_len = self.objects[&source].name.len();
        let replaced = existing.map_or(0, |target| record_bytes(self.objects[&target].name.len()));
        self.budget(name.len(), old_len + replaced)?;
        if let Some(target) = existing {
            self.detach(target);
        }
        let object = self.objects.get_mut(&source).unwrap();
        let old_parent = object.parent;
        self.children.remove(&(old_parent, object.name.clone()));
        object.parent = parent;
        object.name = name.to_vec();
        self.children.insert((parent, name.to_vec()), source);
        self.object_bytes = self.object_bytes + name.len() - old_len;
        self.dirty = true;
        // Both directories' entries changed; the moved object's own mtime
        // is about its content, which did not.
        self.touch(old_parent);
        self.touch(parent);
        self.commit()
    }

    pub fn set_readonly(&mut self, handle: u64, readonly: bool) -> Result<(), Error> {
        let serial = self.handle(handle)?.serial;
        self.set_readonly_serial(serial, readonly)
    }

    pub fn set_readonly_path(&mut self, path: &[u8], readonly: bool) -> Result<(), Error> {
        let serial = self.resolve(path)?;
        self.set_readonly_serial(serial, readonly)
    }

    fn set_readonly_serial(&mut self, serial: u64, readonly: bool) -> Result<(), Error> {
        self.mutable()?;
        let object = self.objects.get_mut(&serial).unwrap();
        if object.kind == Kind::Dir {
            return Err(Error::IsDir);
        }
        if object.readonly == readonly {
            return Ok(());
        }
        object.readonly = readonly;
        self.dirty = true;
        if object.linked { self.commit() } else { Ok(()) }
    }

    fn allocate(&mut self, count: usize) -> Result<Vec<u32>, Error> {
        let total = self.geometry.data_blocks;
        let mut found = Vec::with_capacity(count);
        let mut probe = self.cursor;
        for _ in 0..total {
            if found.len() == count {
                break;
            }
            if self.allocatable(probe) {
                found.push(probe);
            }
            probe = (probe + 1) % total;
        }
        if found.len() < count {
            self.shortfall = Some(count);
            return Err(Error::NoSpace);
        }
        for block in &found {
            self.live.set(*block, true);
        }
        self.cursor = probe;
        Ok(found)
    }

    /// Writes `[offset, offset + len)` of a file with `data` (or zeros),
    /// one run of whole sectors per block; bytes outside the range keep
    /// their values. With `compare`, returns whether any byte in the range
    /// differed from what the device held: the run is then read first,
    /// until the first difference is found. Without it, the result means
    /// nothing. A run that fails part way leaves the file's bytes in that
    /// block indeterminate per sector until the next commit, as a failing
    /// sequence of single-sector writes already did; the committed
    /// metadata is never touched.
    fn store(
        &mut self,
        serial: u64,
        offset: u64,
        len: u64,
        data: Option<&[u8]>,
        compare: bool,
    ) -> Result<bool, Error> {
        let mut changed = false;
        let mut position = offset;
        let end = offset + len;
        let mut run = [0u8; MAX_RUN_BYTES];
        while position < end {
            let block_index = position / BLOCK as u64;
            let block_end = ((block_index + 1) * BLOCK as u64).min(end);
            let within = (position % BLOCK as u64) as usize;
            let take = (block_end - position) as usize;
            let first_sector = within / SECTOR;
            let last_sector = (within + take - 1) / SECTOR;
            let sectors = last_sector - first_sector + 1;
            let run_offset = within - first_sector * SECTOR;
            let block = self.objects[&serial].blocks[block_index as usize];
            let lba = self.geometry.block_sector(block) + first_sector as u64;
            let bytes = &mut run[..sectors * SECTOR];
            let checking = compare && !changed;
            let whole = run_offset == 0 && take == sectors * SECTOR;
            if !whole || checking {
                let result = read_run(&mut self.device, lba, bytes);
                self.device_result(result)?;
            }
            let source = (position - offset) as usize;
            let range = run_offset..run_offset + take;
            match data {
                Some(new) => {
                    let new = &new[source..source + take];
                    changed |= checking && bytes[range.clone()] != *new;
                    bytes[range].copy_from_slice(new)
                }
                None => {
                    changed |= checking && bytes[range.clone()].iter().any(|byte| *byte != 0);
                    bytes[range].fill(0)
                }
            }
            let result = write_run(&mut self.device, lba, bytes);
            if result.is_err() {
                self.read_cache.remove(block);
            }
            self.device_result(result)?;
            // Geometry puts superblocks at sectors 0 and 1 and both metadata
            // halves between sector 8 and data_first. Only this data-area
            // write and transition_sector_marker (patched there) can change
            // a cached block.
            self.read_cache.write(block, first_sector * SECTOR, bytes);
            position += take as u64;
        }
        Ok(changed)
    }

    /// Sets a file's length. Growth allocates every block first (all or
    /// nothing) and zero-fills the newly exposed range; shrinking releases
    /// blocks to memory only, so the durable image keeps them until commit.
    fn resize(&mut self, serial: u64, size: u64) -> Result<(), Error> {
        let old = self.objects[&serial].size;
        if size == old {
            return Ok(());
        }
        let needed = usize::try_from(size.div_ceil(BLOCK as u64)).map_err(|_| Error::NoSpace)?;
        let have = self.objects[&serial].blocks.len();
        if size < old {
            let object = self.objects.get_mut(&serial).unwrap();
            let released = object.blocks.split_off(needed);
            object.size = size;
            for block in released {
                self.live.set(block, false);
            }
        } else {
            if needed > have {
                if needed - have > self.geometry.data_blocks as usize {
                    return Err(Error::NoSpace);
                }
                let fresh = self.allocate(needed - have)?;
                self.objects.get_mut(&serial).unwrap().blocks.extend(fresh);
            }
            self.objects.get_mut(&serial).unwrap().size = size;
            self.store(serial, old, size - old, None, false)?;
        }
        self.dirty = true;
        self.touch(serial);
        Ok(())
    }

    fn file_for(&self, handle: u64, write: bool) -> Result<u64, Error> {
        let open = self.handle(handle)?;
        if (write && !open.write) || (!write && !open.read) {
            return Err(Error::Denied);
        }
        let object = &self.objects[&open.serial];
        if object.kind == Kind::Dir {
            return Err(Error::IsDir);
        }
        // The right to write is checked against the object as it is now,
        // not as it was when the handle was opened: making an object
        // read-only withdraws it from every open handle too.
        if write && object.readonly {
            return Err(Error::Denied);
        }
        Ok(open.serial)
    }

    pub fn read_at(&mut self, handle: u64, offset: u64, buffer: &mut [u8]) -> Result<usize, Error> {
        self.usable()?;
        let serial = self.file_for(handle, false)?;
        let size = self.objects[&serial].size;
        if offset >= size || buffer.is_empty() {
            return Ok(0);
        }
        let count = (size - offset).min(buffer.len() as u64) as usize;
        let mut done = 0usize;
        let mut run = [0u8; MAX_RUN_BYTES];
        while done < count {
            let position = offset + done as u64;
            let block_index = position / BLOCK as u64;
            let within = (position % BLOCK as u64) as usize;
            let take = (BLOCK - within).min(count - done);
            let first_sector = within / SECTOR;
            let last_sector = (within + take - 1) / SECTOR;
            let sectors = last_sector - first_sector + 1;
            let run_offset = within - first_sector * SECTOR;
            let block = self.objects[&serial].blocks[block_index as usize];
            if self.read_cache.read(block, within, &mut buffer[done..done + take]) {
                done += take;
                continue;
            }
            // A miss that starts a contiguous extent of the caller's own
            // bytes goes to the device as one request, where the device
            // takes requests that long; otherwise block by block below.
            if let Some(bytes) = self.extent_at(serial, block_index as usize, within, count - done) {
                let lba = self.geometry.block_sector(block) + first_sector as u64;
                let result = read_extent(&mut self.device, lba, &mut buffer[done..done + bytes]);
                if self.device_result(result)? {
                    let mut covered = if within == 0 { 0 } else { BLOCK - within };
                    let mut index = block_index as usize + usize::from(within != 0);
                    while covered + BLOCK <= bytes {
                        let whole = self.objects[&serial].blocks[index];
                        if whole != block {
                            self.read_cache.missed();
                        }
                        self.read_cache.insert(whole, &buffer[done + covered..done + covered + BLOCK]);
                        covered += BLOCK;
                        index += 1;
                    }
                    done += bytes;
                    continue;
                }
            }
            // A miss issues exactly the request an uncached mount issues:
            // no sector is read that the caller did not ask for, so the
            // cache cannot turn a fault elsewhere in the block into this
            // read's error (a failed command can also disable a backend).
            // The block is kept only when that request covered all of it.
            let lba = self.geometry.block_sector(block) + first_sector as u64;
            let result = read_run(&mut self.device, lba, &mut run[..sectors * SECTOR]);
            self.device_result(result)?;
            buffer[done..done + take].copy_from_slice(&run[run_offset..run_offset + take]);
            if sectors * SECTOR == BLOCK {
                self.read_cache.insert(block, &run[..BLOCK]);
            }
            done += take;
        }
        self.after_read(serial, offset, count);
        Ok(count)
    }

    /// Notes where a read ended and, when it continued the previous read
    /// of the same file, reads ahead of it (`set_read_ahead`).
    fn after_read(&mut self, serial: u64, offset: u64, count: usize) {
        let window = self.read_ahead.buffer.len();
        if window == 0 {
            return;
        }
        let streams = &mut self.read_ahead.streams;
        let known = streams.iter().position(|stream| stream.0 == serial);
        let sequential = known.is_some_and(|index| streams[index].1 == offset);
        // Newest last; a file not followed yet replaces the oldest.
        let from = known.unwrap_or(0);
        streams.copy_within(from + 1.., from);
        streams[READ_AHEAD_STREAMS - 1] = (serial, offset + count as u64);
        if sequential && count < window && self.read_cache.stats().capacity * BLOCK >= 2 * window {
            self.read_ahead_from(serial, offset + count as u64);
        }
    }

    /// One extent request for the uncached blocks of `serial` that follow
    /// `position`, if the block at `position` is not cached already.
    fn read_ahead_from(&mut self, serial: u64, position: u64) {
        let object = &self.objects[&serial];
        let blocks = &object.blocks;
        let first = (position / BLOCK as u64) as usize;
        let end = (object.size.div_ceil(BLOCK as u64) as usize).min(blocks.len());
        if first >= end || self.read_cache.holds(blocks[first]) {
            return;
        }
        let window = self.read_ahead.buffer.len() / BLOCK;
        let mut count = 1;
        while count < window
            && first + count < end
            && blocks[first + count - 1].checked_add(1) == Some(blocks[first + count])
            && !self.read_cache.holds(blocks[first + count])
        {
            count += 1;
        }
        if count * BLOCK <= MAX_RUN_BYTES {
            return;
        }
        let start = blocks[first];
        let lba = self.geometry.block_sector(start);
        self.read_ahead.stats.requests += 1;
        match read_extent(&mut self.device, lba, &mut self.read_ahead.buffer[..count * BLOCK]) {
            Ok(true) => {
                for index in 0..count {
                    let bytes = &self.read_ahead.buffer[index * BLOCK..(index + 1) * BLOCK];
                    self.read_cache.insert(start + index as u32, bytes);
                }
                self.read_ahead.stats.blocks += count as u64;
            }
            // The device takes no extents: reading ahead in runs would
            // save no command. Off for this mount.
            Ok(false) => {
                self.read_ahead.stats.requests -= 1;
                self.set_read_ahead(0);
            }
            // Not the caller's sectors: not the caller's error. A medium
            // or device that fails a request is not asked for more than
            // readers ask of it: off for this mount.
            Err(_) => {
                self.read_ahead.stats.failures += 1;
                self.set_read_ahead(0);
            }
        }
    }

    /// The bytes of one extent request for a read of `remaining` bytes
    /// that starts `within` block `index` of `serial`, or `None` when the
    /// read is served block by block. An extent starts on a sector, covers
    /// only whole sectors the read asked for, runs over blocks that follow
    /// one another on the device and are not cached, and is longer than
    /// one run and at most `MAX_EXTENT_BYTES`. A read's unaligned head or
    /// last partial sector is left to the block path.
    fn extent_at(&self, serial: u64, index: usize, within: usize, remaining: usize) -> Option<usize> {
        if !within.is_multiple_of(SECTOR) {
            return None;
        }
        let blocks = &self.objects[&serial].blocks;
        let wanted = remaining.min(MAX_EXTENT_BYTES);
        let mut bytes = BLOCK - within;
        let mut last = index;
        while bytes < wanted {
            let next = *blocks.get(last + 1)?;
            if blocks[last].checked_add(1) != Some(next) || self.read_cache.holds(next) {
                break;
            }
            bytes += BLOCK;
            last += 1;
        }
        let bytes = bytes.min(wanted) / SECTOR * SECTOR;
        (bytes > MAX_RUN_BYTES).then_some(bytes)
    }

    /// All or nothing: space for the whole range is allocated before any
    /// byte is written. Changes `mtime` when the write changes the size or
    /// any byte in its range (a rewrite of identical bytes is no change);
    /// the bytes are compared only while `mtime` would actually move.
    pub fn write_at(&mut self, handle: u64, offset: u64, data: &[u8]) -> Result<usize, Error> {
        self.mutable()?;
        let serial = self.file_for(handle, true)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::Invalid)?;
        let size = self.objects[&serial].size;
        if end > size {
            let needed = usize::try_from(end.div_ceil(BLOCK as u64)).map_err(|_| Error::NoSpace)?;
            let have = self.objects[&serial].blocks.len();
            if needed > have {
                if needed - have > self.geometry.data_blocks as usize {
                    return Err(Error::NoSpace);
                }
                let fresh = self.allocate(needed - have)?;
                self.objects.get_mut(&serial).unwrap().blocks.extend(fresh);
            }
            self.objects.get_mut(&serial).unwrap().size = end;
            self.dirty = true;
            self.touch(serial);
            if offset > size {
                self.store(serial, size, offset - size, None, false)?;
            }
        }
        let compare = self.objects[&serial].mtime != self.clock;
        if self.store(serial, offset, data.len() as u64, Some(data), compare)? {
            self.touch(serial);
        }
        Ok(data.len())
    }

    pub fn set_len(&mut self, handle: u64, size: u64) -> Result<(), Error> {
        self.mutable()?;
        let serial = self.file_for(handle, true)?;
        self.resize(serial, size)
    }

    /// flock-shaped advisory locks held by a handle; never persisted.
    pub fn try_lock(&mut self, handle: u64, exclusive: bool) -> Result<(), Error> {
        self.usable()?;
        let serial = self.handle(handle)?.serial;
        let state = self.locks.entry(serial).or_default();
        let others_shared = state.shared.iter().any(|holder| *holder != handle);
        let other_exclusive = state.exclusive.is_some_and(|holder| holder != handle);
        if other_exclusive || (exclusive && others_shared) {
            return Err(Error::WouldBlock);
        }
        state.shared.remove(&handle);
        state.exclusive = None;
        if exclusive {
            state.exclusive = Some(handle);
        } else {
            state.shared.insert(handle);
        }
        Ok(())
    }

    pub fn unlock(&mut self, handle: u64) -> Result<(), Error> {
        let serial = self.handle(handle)?.serial;
        self.release(serial, handle);
        Ok(())
    }

    fn release(&mut self, serial: u64, handle: u64) {
        if let Some(state) = self.locks.get_mut(&serial) {
            state.shared.remove(&handle);
            if state.exclusive == Some(handle) {
                state.exclusive = None;
            }
            if state.exclusive.is_none() && state.shared.is_empty() {
                self.locks.remove(&serial);
            }
        }
    }

    /// Internal consistency, for tests: memory's block references match the
    /// live set exactly and never alias.
    pub fn check(&self) -> Result<(), &'static str> {
        let mut seen = Bits::new(self.geometry.data_blocks);
        for object in self.objects.values() {
            if object.kind == Kind::File
                && object.blocks.len() as u64 != object.size.div_ceil(BLOCK as u64)
            {
                return Err("file blocks do not match size");
            }
            for block in &object.blocks {
                if seen.get(*block) {
                    return Err("block aliased");
                }
                seen.set(*block, true);
            }
        }
        if seen.0 != self.live.0 {
            return Err("live set drifted");
        }
        Ok(())
    }
}
