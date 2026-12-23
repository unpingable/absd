//! Physical-frame ownership and page-table value types for the x86_64 kernel.
//!
//! Every tracked 4 KiB frame has one tag: unavailable, free, or allocated to a
//! specific owner. The built-in table covers `TRACKED_PHYSICAL_LIMIT`; a boot
//! may install a larger table (`extend_tags`) up to `PHYSICAL_TRACKING_BOUND`. Ownership is explicit so the kernel
//! can answer which process owns a frame, whether it backs a page table, user
//! memory, or a kernel stack, and what must be returned when a process ends.

pub const PAGE_SIZE: u64 = 4096;
/// Span of the built-in tag table (256 MiB above the base). Without
/// `extend_tags`, frames at or above it are never tracked or allocated.
pub const TRACKED_PHYSICAL_LIMIT: u64 = MAX_TRACKED_FRAMES as u64 * PAGE_SIZE;
pub const MAX_TRACKED_FRAMES: usize = 65536;
/// Explicit upper bound on tracked physical memory with an installed table:
/// 64 GiB, twice the largest current target (HP Z2 Mini G3, 32 GiB). Usable
/// RAM above it is clipped and disclosed at boot. A full table is 64 MiB.
pub const PHYSICAL_TRACKING_BOUND: u64 = 64 << 30;
pub const MAX_EXTENDED_FRAMES: usize = (PHYSICAL_TRACKING_BOUND / PAGE_SIZE) as usize;
/// Owner identifiers must fit the low 28 bits of a frame tag.
pub const MAX_OWNER_ID: u32 = (1 << 28) - 1;

const TAG_SHIFT: u32 = 28;
const OWNER_MASK: u32 = MAX_OWNER_ID;
const STATE_UNAVAILABLE: u32 = 0;
const STATE_FREE: u32 = 1;
const STATE_KERNEL: u32 = 2;
const STATE_PAGE_TABLE: u32 = 3;
const STATE_USER_PAGE: u32 = 4;
const STATE_KERNEL_STACK: u32 = 5;
#[cfg(feature = "memory-object-experiment")]
const STATE_SHARED_PAGE: u32 = 6;
#[cfg(feature = "delegated-frames")]
const STATE_DELEGATED: u32 = 7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame(pub u64);
impl Frame {
    pub const fn start_address(self) -> u64 {
        self.0
    }
}

/// Who an allocated frame belongs to and what role it plays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameOwner {
    /// Kernel-global memory that is never reclaimed on process exit.
    Kernel,
    /// A page-table level owned exclusively by one process's address space.
    PageTable(u32),
    /// User code, data, or stack backing owned by one process.
    UserPage(u32),
    /// A process's kernel-mode stack.
    KernelStack(u32),
    /// A data or index frame of a memory object, charged to the PID of the
    /// object's custodian. No address space owns it: mappers hold only PTEs.
    #[cfg(feature = "memory-object-experiment")]
    SharedPage(u32),
    /// Backing the kernel lends to the holder of a device authority (the
    /// identifier names the delegation, not a process). Charged to no
    /// process, never kernel-private, and outside the kernel image.
    #[cfg(feature = "delegated-frames")]
    Delegated(u32),
}

impl FrameOwner {
    pub const fn pid(self) -> Option<u32> {
        match self {
            Self::Kernel => None,
            #[cfg(feature = "delegated-frames")]
            Self::Delegated(_) => None,
            Self::PageTable(pid) | Self::UserPage(pid) | Self::KernelStack(pid) => Some(pid),
            #[cfg(feature = "memory-object-experiment")]
            Self::SharedPage(pid) => Some(pid),
        }
    }
    const fn encode(self) -> Option<u32> {
        let (state, owner) = match self {
            Self::Kernel => (STATE_KERNEL, 0),
            Self::PageTable(pid) => (STATE_PAGE_TABLE, pid),
            Self::UserPage(pid) => (STATE_USER_PAGE, pid),
            Self::KernelStack(pid) => (STATE_KERNEL_STACK, pid),
            #[cfg(feature = "memory-object-experiment")]
            Self::SharedPage(pid) => (STATE_SHARED_PAGE, pid),
            #[cfg(feature = "delegated-frames")]
            Self::Delegated(id) => (STATE_DELEGATED, id),
        };
        if owner > MAX_OWNER_ID {
            return None;
        }
        Some((state << TAG_SHIFT) | owner)
    }
    const fn decode(tag: u32) -> Option<Self> {
        let owner = tag & OWNER_MASK;
        match tag >> TAG_SHIFT {
            STATE_KERNEL => Some(Self::Kernel),
            STATE_PAGE_TABLE => Some(Self::PageTable(owner)),
            STATE_USER_PAGE => Some(Self::UserPage(owner)),
            STATE_KERNEL_STACK => Some(Self::KernelStack(owner)),
            #[cfg(feature = "memory-object-experiment")]
            STATE_SHARED_PAGE => Some(Self::SharedPage(owner)),
            #[cfg(feature = "delegated-frames")]
            STATE_DELEGATED => Some(Self::Delegated(owner)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameState {
    Untracked,
    Unavailable,
    Free,
    Allocated(FrameOwner),
}

/// What a frame named by a present user leaf entry may be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserFrameClass {
    /// Charged to this process.
    Private(u32),
    /// Lent under this delegation (`FrameOwner::Delegated`).
    #[cfg(feature = "delegated-frames")]
    Delegated(u32),
    /// Not allocator RAM: device registers.
    Device,
}

/// Why a frame must never be reachable through a user leaf entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelPrivate {
    /// Inside a range the kernel keeps for itself whatever its tag says
    /// (the kernel image, the boot information block), or RAM the allocator
    /// does not hand out (reserved or beyond its tracking).
    Reserved,
    /// Below 1 MiB.
    LowMemory,
    /// Free allocator RAM.
    Free,
    /// Kernel memory, a page table, or a kernel stack.
    Owned(FrameOwner),
}

/// The physical ranges, each `[start, end)`, that decide whether an
/// unallocated frame may be user-mapped as a device page.
#[derive(Clone, Copy, Debug)]
pub struct KernelRanges<'a> {
    /// Never user-mapped whatever the tag says: the kernel image and the
    /// pages of the boot information block.
    pub kept: &'a [(u64, u64)],
    /// RAM by the boot memory map. A frame here that the allocator does not
    /// own (reserved for an allocator table or a boot module, or beyond the
    /// tracked span) is the kernel's, never a device page.
    pub ram: &'a [(u64, u64)],
}

impl KernelRanges<'_> {
    fn holds(ranges: &[(u64, u64)], address: u64) -> bool {
        ranges
            .iter()
            .any(|range| address < range.1 && address.saturating_add(PAGE_SIZE) > range.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    Untracked,
    NotAllocated,
    WrongOwner(FrameOwner),
    InvalidOwner,
}

#[cfg(feature = "frame-admission-core")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    Invalid,
    AlreadyAdmitted,
    NoCapacity,
    NoRecord,
    StillOwned,
}

#[cfg(feature = "frame-admission-core")]
#[derive(Clone, Copy)]
struct Reservation {
    pid: u32,
    total: u32,
    used: u32,
}

#[cfg(feature = "frame-admission-core")]
impl Reservation {
    const EMPTY: Self = Self {
        pid: 0,
        total: 0,
        used: 0,
    };
}

/// Fixed-capacity physical-frame allocator with per-frame ownership tags.
///
/// Frames are marked usable from the Multiboot2 memory map, then reserved
/// ranges (low memory, kernel image, boot information) are removed before any
/// allocation. Allocation and release are O(frames) scans guided by a hint;
/// correctness and visibility matter more than speed at this stage.
/// `frames_owned_by` scans up to a conservative bound on the last live frame;
/// the final process reclamation check tightens that bound.
pub struct FrameAllocator {
    base: u64,
    tags: Tags,
    /// One past the highest potentially live tag; allocation raises it and
    /// the final process reclamation check tightens it from the actual tags.
    high_water: usize,
    hint: usize,
    /// Optional ceiling on `allocated_frames`, used to force exhaustion in
    /// tests without actually running the machine out of memory.
    quota: Option<usize>,
    regions: usize,
    free_frames: usize,
    allocated_frames: usize,
    peak_allocated: usize,
    #[cfg(feature = "regions-measurement")]
    observer: crate::region_observer::Observer,
    #[cfg(feature = "frame-admission-core")]
    reservations: [Reservation; crate::process::MAX_PROCESSES],
    #[cfg(feature = "frame-admission-core")]
    idle_reserved: usize,
    #[cfg(feature = "e24-init-census")]
    census: Census,
    /// E24: the last request a reserved owner made beyond its own
    /// reservation (pid, frames asked, frames left), until reported.
    #[cfg(feature = "e24-headroom")]
    exhausted: Option<(u32, usize, usize)>,
}

#[derive(Clone, Copy, Default)]
pub struct PayerFrames {
    pub pid: u32,
    pub slot: u32,
    pub frames: u64,
    pub user: u32,
    pub shared: u32,
}

/// E24 measurement only: one watched reservation's admission-time and peak
/// ownership. Updated by the allocator; printed by the kernel binary.
#[cfg(feature = "e24-init-census")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Census {
    pub pid: u32,
    pub total: u32,
    pub admitted_used: u32,
    pub peak: u32,
    pub reported: u32,
}

impl FrameAllocator {
    pub const fn new() -> Self {
        Self::with_base(0)
    }

    /// Tracks exactly one bounded 256 MiB physical window.
    pub const fn with_base(base: u64) -> Self {
        assert!(base.is_multiple_of(PAGE_SIZE));
        assert!(base <= u64::MAX - TRACKED_PHYSICAL_LIMIT);
        Self {
            base,
            tags: Tags {
                inline: [STATE_UNAVAILABLE; MAX_TRACKED_FRAMES],
                installed: None,
            },
            high_water: 0,
            hint: 0,
            quota: None,
            regions: 0,
            free_frames: 0,
            allocated_frames: 0,
            peak_allocated: 0,
            #[cfg(feature = "regions-measurement")]
            observer: crate::region_observer::Observer::new(),
            #[cfg(feature = "frame-admission-core")]
            reservations: [Reservation::EMPTY; crate::process::MAX_PROCESSES],
            #[cfg(feature = "frame-admission-core")]
            idle_reserved: 0,
            #[cfg(feature = "e24-headroom")]
            exhausted: None,
            #[cfg(feature = "e24-init-census")]
            census: Census {
                pid: 0,
                total: 0,
                admitted_used: 0,
                peak: 0,
                reported: 0,
            },
        }
    }

    /// Replaces the built-in table with `tags`, one entry per frame from the
    /// base, before any frame is usable. Refuses a table no larger than the
    /// built-in one, one beyond `MAX_EXTENDED_FRAMES`, a second install, or
    /// an allocator that already has usable frames.
    pub fn extend_tags(&mut self, tags: &'static mut [u32]) -> bool {
        if self.tags.installed.is_some()
            || self.regions != 0
            || self.free_frames != 0
            || self.allocated_frames != 0
            || tags.len() <= MAX_TRACKED_FRAMES
            || tags.len() > MAX_EXTENDED_FRAMES
            || self
                .base
                .checked_add(tags.len() as u64 * PAGE_SIZE)
                .is_none()
        {
            return false;
        }
        tags.fill(STATE_UNAVAILABLE);
        self.tags.installed = Some(tags);
        true
    }
    /// Number of frames with a tag, from the base.
    pub fn tracked_frames(&self) -> usize {
        self.tags.len()
    }
    /// Physical end of the tracked span; nothing at or above it is tracked.
    pub fn tracked_limit(&self) -> u64 {
        self.base + self.tags.len() as u64 * PAGE_SIZE
    }

    fn index(&self, frame: Frame) -> Option<usize> {
        let relative = frame.0.checked_sub(self.base)?;
        (relative.is_multiple_of(PAGE_SIZE) && relative < self.tracked_limit() - self.base)
            .then_some((relative / PAGE_SIZE) as usize)
    }
    fn clipped(&self, address: u64) -> u64 {
        address
            .saturating_sub(self.base)
            .min(self.tracked_limit() - self.base)
    }

    /// Marks whole frames inside `[start, end)` free. Returns the number of
    /// newly usable frames; ranges above the tracked limit are clipped.
    pub fn add_usable(&mut self, start: u64, end: u64) -> usize {
        let start = self.clipped(align_up(start));
        let end = self.clipped(align_down(end));
        if start >= end {
            return 0;
        }
        self.regions += 1;
        let mut added = 0;
        for index in (start / PAGE_SIZE) as usize..(end / PAGE_SIZE) as usize {
            if self.tags[index] == STATE_UNAVAILABLE {
                self.tags[index] = STATE_FREE << TAG_SHIFT;
                self.hint = self.hint.min(index);
                added += 1;
            }
        }
        self.free_frames += added;
        added
    }

    /// Removes every frame overlapping `[start, end)` from the free pool.
    /// Returns false if any of those frames was already allocated.
    pub fn reserve(&mut self, start: u64, end: u64) -> bool {
        let start = self.clipped(align_down(start));
        let end = self.clipped(align_up(end));
        if start >= end {
            return true;
        }
        #[cfg(feature = "frame-admission-core")]
        {
            let removed = self.tags[(start / PAGE_SIZE) as usize..(end / PAGE_SIZE) as usize]
                .iter()
                .filter(|&&tag| tag >> TAG_SHIFT == STATE_FREE)
                .count();
            if removed > self.free_frames - self.idle_reserved {
                return false;
            }
        }
        let mut clean = true;
        for index in (start / PAGE_SIZE) as usize..(end / PAGE_SIZE) as usize {
            match self.tags[index] >> TAG_SHIFT {
                STATE_FREE => {
                    self.tags[index] = STATE_UNAVAILABLE;
                    self.free_frames -= 1;
                }
                STATE_UNAVAILABLE => {}
                _ => clean = false,
            }
        }
        clean
    }

    /// Returns frames of `[start, end)` that a caller itself took out with
    /// `reserve` to the free pool, without counting a new usable region.
    /// The caller must name only frames it reserved from free; any other
    /// frame in the range must not be unavailable. Returns the count.
    pub fn unreserve(&mut self, start: u64, end: u64) -> usize {
        let start = self.clipped(align_up(start));
        let end = self.clipped(align_down(end));
        let mut released = 0;
        for index in (start / PAGE_SIZE) as usize..(end / PAGE_SIZE) as usize {
            if self.tags[index] == STATE_UNAVAILABLE {
                self.tags[index] = STATE_FREE << TAG_SHIFT;
                self.hint = self.hint.min(index);
                released += 1;
            }
        }
        self.free_frames += released;
        released
    }

    pub fn usable_regions(&self) -> usize {
        self.regions
    }
    pub fn free_frames(&self) -> usize {
        self.free_frames
    }
    pub fn allocated_frames(&self) -> usize {
        self.allocated_frames
    }
    pub fn peak_allocated(&self) -> usize {
        self.peak_allocated
    }
    /// Restarts the peak at the current allocation, after a boot self-test
    /// that allocated everything on purpose.
    pub fn reset_peak(&mut self) {
        self.peak_allocated = self.allocated_frames;
    }
    /// The ceiling on `allocated_frames`, if one is set.
    pub fn quota(&self) -> Option<usize> {
        self.quota
    }
    /// Refuses allocations that would raise `allocated_frames` above `quota`.
    pub fn set_quota(&mut self, quota: Option<usize>) {
        #[cfg(feature = "frame-admission-core")]
        assert!(quota.is_none_or(|q| q >= self.allocated_frames + self.idle_reserved));
        self.quota = quota;
    }

    /// Total process-owned frames, including page tables and kernel stack.
    /// A successful spawn publishes the promise only after initialization.
    /// Future single-frame allocations have backing; virtual address limits,
    /// page-table slot limits and contiguous allocations remain separate.
    #[cfg(feature = "frame-admission-core")]
    pub fn admit(&mut self, pid: u32, total: usize) -> Result<(), AdmissionError> {
        if pid == 0
            || pid > MAX_OWNER_ID
            || total == 0
            || total > crate::syscall::MAX_FRAME_ADMISSION_FRAMES as usize
        {
            return Err(AdmissionError::Invalid);
        }
        if self.reservation_index(pid).is_some() {
            return Err(AdmissionError::AlreadyAdmitted);
        }
        let used = self.frames_owned_by(pid);
        let idle = total.checked_sub(used).ok_or(AdmissionError::Invalid)?;
        if idle > self.available_frames() - self.idle_reserved {
            return Err(AdmissionError::NoCapacity);
        }
        let slot = self
            .reservations
            .iter_mut()
            .find(|r| r.pid == 0)
            .ok_or(AdmissionError::NoRecord)?;
        *slot = Reservation {
            pid,
            total: total as u32,
            used: used as u32,
        };
        self.idle_reserved += idle;
        #[cfg(feature = "regions-measurement")]
        self.observe_reservation_event(pid);
        Ok(())
    }

    /// Headroom admission (E24): reserve `headroom` frames beyond everything `pid`
    /// owns now (user pages, page tables and kernel stack), measured in the
    /// same allocator borrow as the reservation. Returns the resulting total.
    #[cfg(feature = "e24-headroom")]
    pub fn admit_headroom(&mut self, pid: u32, headroom: usize) -> Result<usize, AdmissionError> {
        if headroom == 0 {
            return Err(AdmissionError::Invalid);
        }
        let total = self
            .frames_owned_by(pid)
            .checked_add(headroom)
            .ok_or(AdmissionError::Invalid)?;
        // admit() recounts ownership in this same borrow and keeps every
        // existing check: pid, record maximum, single admission, capacity.
        self.admit(pid, total)?;
        Ok(total)
    }

    #[cfg(feature = "frame-admission-core")]
    fn available_frames(&self) -> usize {
        self.free_frames.min(
            self.quota
                .map_or(usize::MAX, |q| q.saturating_sub(self.allocated_frames)),
        )
    }

    #[cfg(feature = "frame-admission-core")]
    fn reservation_index(&self, pid: u32) -> Option<usize> {
        self.reservations
            .iter()
            .position(|r| r.pid == pid && pid != 0)
    }

    #[cfg(feature = "frame-admission-core")]
    pub fn reservation(&self, pid: u32) -> Option<(usize, usize)> {
        self.reservation_index(pid).map(|i| {
            let r = self.reservations[i];
            (r.total as usize, r.used as usize)
        })
    }

    #[cfg(feature = "frame-admission-core")]
    pub fn idle_reserved_frames(&self) -> usize {
        self.idle_reserved
    }

    /// E24: takes the last refusal of a reserved owner at its own
    /// reservation (pid, frames asked, frames left), if any.
    #[cfg(feature = "e24-headroom")]
    pub fn take_reservation_exhaustion(&mut self) -> Option<(u32, usize, usize)> {
        self.exhausted.take()
    }

    /// E24 measurement only: watch `pid`'s reservation from now on.
    #[cfg(feature = "e24-init-census")]
    pub fn census_begin(&mut self, pid: u32) {
        if let Some((total, used)) = self.reservation(pid) {
            self.census = Census {
                pid,
                total: total as u32,
                admitted_used: used as u32,
                peak: used as u32,
                reported: used as u32,
            };
        }
    }

    #[cfg(feature = "e24-init-census")]
    pub fn census(&self) -> Census {
        self.census
    }

    #[cfg(feature = "e24-init-census")]
    pub fn census_reported(&mut self, peak: u32) {
        self.census.reported = peak;
    }

    /// Snapshot all records, including fully consumed commitments (idle zero).
    #[cfg(feature = "frame-admission-core")]
    pub fn admission_accounting(&self) -> AdmissionAccounting {
        let mut result = AdmissionAccounting {
            records: 0,
            total: 0,
            used: 0,
            idle: self.idle_reserved as u64,
            consistent: true,
        };
        let mut unused = 0u64;
        for r in self.reservations.iter().filter(|r| r.pid != 0) {
            result.records += 1;
            result.total += u64::from(r.total);
            result.used += u64::from(r.used);
            match r.total.checked_sub(r.used) {
                Some(n) => unused += u64::from(n),
                None => result.consistent = false,
            }
        }
        result.consistent &= unused == result.idle;
        result
    }

    /// Reclamation must return actual frames before retiring the promise.
    #[cfg(feature = "frame-admission-core")]
    pub fn retire_reservation(&mut self, pid: u32) -> Result<(), AdmissionError> {
        if let Some(i) = self.reservation_index(pid) {
            if self.reservations[i].used != 0 {
                return Err(AdmissionError::StillOwned);
            }
            self.idle_reserved -= self.reservations[i].total as usize;
            self.reservations[i] = Reservation::EMPTY;
            #[cfg(feature = "regions-measurement")]
            self.observe_reservation_event(pid);
        }
        Ok(())
    }

    pub fn state(&self, frame: Frame) -> FrameState {
        let Some(index) = self.index(frame) else {
            return FrameState::Untracked;
        };
        let tag = self.tags[index];
        match tag >> TAG_SHIFT {
            STATE_UNAVAILABLE => FrameState::Unavailable,
            STATE_FREE => FrameState::Free,
            _ => match FrameOwner::decode(tag) {
                Some(owner) => FrameState::Allocated(owner),
                None => FrameState::Unavailable,
            },
        }
    }

    /// Classifies the frame a user leaf entry names, or says why no user
    /// entry may name it. A frame is a device page only when the allocator
    /// does not own it and the boot memory map does not call it RAM: an
    /// unavailable or untracked frame alone is not evidence of a device,
    /// because the allocator's own table, boot modules and RAM beyond the
    /// tracked span read the same. Memory the firmware map types reserved
    /// is not RAM here; admitting a device address remains its caller's
    /// decision.
    pub fn user_frame_class(
        &self,
        frame: Frame,
        ranges: &KernelRanges,
    ) -> Result<UserFrameClass, KernelPrivate> {
        let address = frame.start_address();
        if KernelRanges::holds(ranges.kept, address) {
            return Err(KernelPrivate::Reserved);
        }
        match self.state(frame) {
            FrameState::Allocated(FrameOwner::UserPage(pid)) => Ok(UserFrameClass::Private(pid)),
            #[cfg(feature = "delegated-frames")]
            FrameState::Allocated(FrameOwner::Delegated(id)) => Ok(UserFrameClass::Delegated(id)),
            FrameState::Allocated(owner) => Err(KernelPrivate::Owned(owner)),
            FrameState::Free => Err(KernelPrivate::Free),
            FrameState::Untracked | FrameState::Unavailable if address < 0x10_0000 => {
                Err(KernelPrivate::LowMemory)
            }
            FrameState::Untracked | FrameState::Unavailable
                if KernelRanges::holds(ranges.ram, address) =>
            {
                Err(KernelPrivate::Reserved)
            }
            FrameState::Untracked | FrameState::Unavailable => Ok(UserFrameClass::Device),
        }
    }

    /// Counts frames of any role owned by `pid`.
    pub fn frames_owned_by(&self, pid: u32) -> usize {
        self.tags[..self.high_water]
            .iter()
            .filter(|&&tag| FrameOwner::decode(tag).and_then(FrameOwner::pid) == Some(pid))
            .count()
    }

    /// Count the selected, PID-sorted payers in one pass over actual tags.
    /// A zero entry means there is no present frame tagged to that payer.
    pub fn count_payer_frames(&self, payers: &mut [PayerFrames]) {
        let mut previous = None;
        let mut index = None;
        for &tag in &self.tags[..self.high_water] {
            let Some(owner) = FrameOwner::decode(tag) else {
                continue;
            };
            let Some(pid) = owner.pid() else {
                continue;
            };
            if previous != Some(pid) {
                index = payers.binary_search_by_key(&pid, |payer| payer.pid).ok();
                previous = Some(pid);
            }
            if let Some(index) = index {
                let payer = &mut payers[index];
                payer.frames += 1;
                match owner {
                    FrameOwner::UserPage(_) => payer.user += 1,
                    #[cfg(feature = "memory-object-experiment")]
                    FrameOwner::SharedPage(_) => payer.shared += 1,
                    _ => {}
                }
            }
        }
    }

    /// Final ownership check after the caller returned a process's frames.
    /// Keep the independent tag scan, and use the same pass to exclude a
    /// reclaimed high-memory tail from later ownership/admission scans.
    /// No tags, allocation counts, reservations or allocation hints change.
    pub fn check_reclaimed(&mut self, pid: u32) -> usize {
        let mut remaining = 0;
        let mut high_water = 0;
        for (index, &tag) in self.tags[..self.high_water].iter().enumerate() {
            if let Some(owner) = FrameOwner::decode(tag) {
                high_water = index + 1;
                remaining += usize::from(owner.pid() == Some(pid));
            }
        }
        self.high_water = high_water;
        remaining
    }

    pub fn allocate(&mut self, owner: FrameOwner) -> Option<Frame> {
        self.allocate_contiguous(1, owner)
    }

    /// Whether a serialized operation can allocate this many single frames
    /// for one owner. This promises no contiguous run. The caller must retain
    /// allocator serialization until every allocation or refusal completes.
    pub fn can_allocate_pages(&mut self, owner: FrameOwner, count: usize) -> bool {
        if owner.encode().is_none()
            || count == 0
            || count > self.free_frames
            || self
                .quota
                .is_some_and(|q| count > q.saturating_sub(self.allocated_frames))
        {
            return false;
        }
        #[cfg(feature = "frame-admission-core")]
        {
            let reservation = owner.pid().and_then(|pid| self.reservation_index(pid));
            let allowance = reservation.map_or(self.available_frames() - self.idle_reserved, |i| {
                let r = self.reservations[i];
                (r.total - r.used) as usize
            });
            if count > allowance {
                #[cfg(feature = "e24-headroom")]
                if let Some(i) = reservation {
                    self.exhausted = Some((self.reservations[i].pid, count, allowance));
                }
                return false;
            }
        }
        true
    }

    /// Allocates `count` physically consecutive frames, all tagged `owner`.
    pub fn allocate_contiguous(&mut self, count: usize, owner: FrameOwner) -> Option<Frame> {
        self.allocate_contiguous_below(count, owner, self.tracked_limit())
    }

    /// Allocates consecutive frames entirely below the exclusive physical
    /// ceiling, for callers that can address only part of the tracked RAM.
    pub fn allocate_contiguous_below(
        &mut self,
        count: usize,
        owner: FrameOwner,
        ceiling: u64,
    ) -> Option<Frame> {
        let tag = owner.encode()?;
        if count == 0 || count > self.free_frames {
            return None;
        }
        if self
            .quota
            .is_some_and(|quota| self.allocated_frames + count > quota)
        {
            return None;
        }
        #[cfg(feature = "frame-admission-core")]
        let reservation = owner.pid().and_then(|pid| self.reservation_index(pid));
        #[cfg(feature = "frame-admission-core")]
        {
            let allowance = reservation.map_or(self.available_frames() - self.idle_reserved, |i| {
                let r = self.reservations[i];
                (r.total - r.used) as usize
            });
            if count > allowance {
                #[cfg(feature = "e24-headroom")]
                if let Some(i) = reservation {
                    self.exhausted = Some((self.reservations[i].pid, count, allowance));
                }
                return None;
            }
        }
        // The hint may name a reserved or occupied prefix. Skip that prefix
        // once; retain the first short free fragment for smaller requests.
        let limit =
            (ceiling.min(self.tracked_limit()).saturating_sub(self.base) / PAGE_SIZE) as usize;
        while self.hint < limit && self.tags[self.hint] >> TAG_SHIFT != STATE_FREE {
            self.hint += 1;
        }
        let mut run_start = self.hint;
        let mut run = 0;
        let mut index = self.hint;
        while index < limit {
            if self.tags[index] >> TAG_SHIFT == STATE_FREE {
                if run == 0 {
                    run_start = index;
                }
                run += 1;
                if run == count {
                    for slot in &mut self.tags[run_start..run_start + count] {
                        *slot = tag;
                    }
                    self.high_water = self.high_water.max(run_start + count);
                    self.free_frames -= count;
                    self.allocated_frames += count;
                    #[cfg(feature = "frame-admission-core")]
                    if let Some(i) = reservation {
                        self.reservations[i].used += count as u32;
                        self.idle_reserved -= count;
                        #[cfg(feature = "e24-init-census")]
                        if self.reservations[i].pid == self.census.pid {
                            self.census.peak = self.census.peak.max(self.reservations[i].used);
                        }
                    }
                    self.peak_allocated = self.peak_allocated.max(self.allocated_frames);
                    if run_start == self.hint {
                        self.hint = run_start + count;
                    }
                    #[cfg(feature = "regions-measurement")]
                    {
                        let reservation = self.observe_reservation(owner.pid());
                        self.observer.allocated(owner, count, reservation);
                    }
                    return Some(Frame(self.base + run_start as u64 * PAGE_SIZE));
                }
            } else {
                run = 0;
            }
            index += 1;
        }
        None
    }

    /// Returns one frame to the free pool. The caller must name the owner it
    /// believes holds the frame; a mismatch or a free frame is rejected so
    /// double frees and ownership confusion surface immediately.
    pub fn free(&mut self, frame: Frame, owner: FrameOwner) -> Result<(), FrameError> {
        let index = self.index(frame).ok_or(FrameError::Untracked)?;
        let expected = owner.encode().ok_or(FrameError::InvalidOwner)?;
        let tag = self.tags[index];
        match tag >> TAG_SHIFT {
            STATE_UNAVAILABLE => return Err(FrameError::Untracked),
            STATE_FREE => return Err(FrameError::NotAllocated),
            _ => {}
        }
        #[cfg(absd_mutant_free_any_owner)]
        let _ = expected;
        #[cfg(not(absd_mutant_free_any_owner))]
        if tag != expected {
            return Err(FrameError::WrongOwner(
                FrameOwner::decode(tag).ok_or(FrameError::Untracked)?,
            ));
        }
        self.tags[index] = STATE_FREE << TAG_SHIFT;
        #[cfg(feature = "frame-admission-core")]
        if let Some(i) = owner.pid().and_then(|pid| self.reservation_index(pid)) {
            self.reservations[i].used -= 1;
            self.idle_reserved += 1;
        }
        self.free_frames += 1;
        self.allocated_frames -= 1;
        self.hint = self.hint.min(index);
        #[cfg(feature = "regions-measurement")]
        {
            let reservation = self.observe_reservation(owner.pid());
            self.observer.freed(owner, reservation);
        }
        Ok(())
    }
}

/// Custody of memory-object frames (feature `memory-object-experiment`).
#[cfg(feature = "memory-object-experiment")]
impl FrameAllocator {
    /// Frames tagged as shared, for any custodian.
    pub fn shared_frames(&self) -> usize {
        self.tags[..self.high_water]
            .iter()
            .filter(|&&tag| tag >> TAG_SHIFT == STATE_SHARED_PAGE)
            .count()
    }

    /// Whether `count` shared frames now charged to `old` could be charged
    /// to `new` instead. No frame is allocated, so free frames matter only
    /// where the old custodian's reservation gets them back as idle backing.
    pub fn can_recharge_shared(&self, old: u32, new: u32, count: usize) -> bool {
        if old == 0 || new == 0 || old > MAX_OWNER_ID || new > MAX_OWNER_ID {
            return false;
        }
        if old == new {
            return true;
        }
        #[cfg(feature = "frame-admission-core")]
        {
            let from = self.reservation_index(old);
            match self.reservation_index(new) {
                Some(i) => {
                    let r = self.reservations[i];
                    if count > (r.total - r.used) as usize {
                        return false;
                    }
                }
                None => {
                    if from.is_some() && count > self.available_frames() - self.idle_reserved {
                        return false;
                    }
                }
            }
        }
        let _ = count;
        true
    }

    /// Moves the charge for `count` shared frames, named by `frame_at(0..count)`,
    /// from `old` to `new` in one step: admission and every tag are checked
    /// before the first tag changes, so a refusal changes nothing, and both
    /// reservations move by `count` together. No frame is free, kernel-owned
    /// or doubly counted at any point a caller can observe.
    pub fn recharge_shared(
        &mut self,
        count: usize,
        old: u32,
        new: u32,
        frame_at: impl Fn(usize) -> Frame,
    ) -> Result<(), FrameError> {
        let from = FrameOwner::SharedPage(old);
        let to = FrameOwner::SharedPage(new);
        let tag = to.encode().ok_or(FrameError::InvalidOwner)?;
        let expected = from.encode().ok_or(FrameError::InvalidOwner)?;
        if !self.can_recharge_shared(old, new, count) {
            return Err(FrameError::InvalidOwner);
        }
        for i in 0..count {
            let index = self.index(frame_at(i)).ok_or(FrameError::Untracked)?;
            let found = self.tags[index];
            if found != expected {
                return Err(match FrameOwner::decode(found) {
                    Some(owner) => FrameError::WrongOwner(owner),
                    None => FrameError::NotAllocated,
                });
            }
        }
        if old == new {
            return Ok(());
        }
        for i in 0..count {
            let index = self.index(frame_at(i)).ok_or(FrameError::Untracked)?;
            // A frame named twice would be charged twice below.
            if self.tags[index] != expected {
                for j in 0..i {
                    if let Some(k) = self.index(frame_at(j)) {
                        self.tags[k] = expected;
                    }
                }
                return Err(FrameError::NotAllocated);
            }
            self.tags[index] = tag;
        }
        #[cfg(feature = "frame-admission-core")]
        {
            if let Some(i) = self.reservation_index(old) {
                self.reservations[i].used -= count as u32;
                self.idle_reserved += count;
            }
            if let Some(i) = self.reservation_index(new) {
                self.reservations[i].used += count as u32;
                self.idle_reserved -= count;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "regions-measurement")]
impl FrameAllocator {
    pub fn observe_process_claim(
        &mut self,
        slot: usize,
        process: &crate::process::Process,
    ) -> Result<(), crate::region_observer::Error> {
        if process.state != crate::process::ProcessState::Created
            || process.stop != crate::process::StopState::Active
            || process.pending_end.is_some()
            || process.cpu_owner.is_some()
            || process.address_space != crate::process::AddressSpace::EMPTY
            || process.task.kernel_stack_base != 0
            || process.task.kernel_stack_top != 0
            || process.region_owner.is_some()
            || !process.region_plan.regions().is_empty()
        {
            return Err(crate::region_observer::Error::Inconsistent);
        }
        self.observe_claim(slot, process.identity())
    }

    pub fn observe_process_close(
        &mut self,
        process: &crate::process::Process,
    ) -> Result<crate::region_observer::Snapshot, crate::region_observer::Error> {
        if process.cpu_owner.is_some()
            || matches!(
                process.stop,
                crate::process::StopState::Requested | crate::process::StopState::Observed
            )
            || process.address_space != crate::process::AddressSpace::EMPTY
            || process.task.kernel_stack_base != 0
            || process.task.kernel_stack_top != 0
            || process
                .region_owner
                .is_some_and(|owner| owner != process.identity())
            || (process.region_owner.is_none()
                && process.state != crate::process::ProcessState::Created)
        {
            return Err(crate::region_observer::Error::Inconsistent);
        }
        self.observe_checkpoint(process.identity(), crate::region_observer::Coverage::EMPTY)?;
        self.observe_close(process.identity())
    }

    pub fn observe_checkpoint(
        &mut self,
        identity: crate::process::Identity,
        coverage: crate::region_observer::Coverage,
    ) -> Result<crate::region_observer::Checkpoint, crate::region_observer::Error> {
        self.observe_check(identity)?;
        let result = self.observer.checkpoint(identity, coverage);
        if let Err(error) = result {
            self.observer.refuse(error);
        }
        result
    }

    pub fn observe_claim(
        &mut self,
        slot: usize,
        identity: crate::process::Identity,
    ) -> Result<(), crate::region_observer::Error> {
        if identity.pid > u64::from(MAX_OWNER_ID)
            || self.frames_owned_by(identity.pid as u32) != 0
            || self.reservation(identity.pid as u32).is_some()
        {
            return Err(crate::region_observer::Error::StillOwned);
        }
        self.observer.claim(slot, identity)
    }

    fn observe_reservation(&self, pid: Option<u32>) -> Option<crate::region_observer::Reservation> {
        pid.and_then(|pid| self.reservation(pid))
            .map(|(total, used)| crate::region_observer::Reservation {
                total: total as u64,
                used: used as u64,
            })
    }

    fn observe_reservation_event(&mut self, pid: u32) {
        let reservation = self.observe_reservation(Some(pid));
        self.observer.reservation(pid, reservation);
    }

    pub fn observe_snapshot(
        &self,
        identity: crate::process::Identity,
    ) -> Result<crate::region_observer::Snapshot, crate::region_observer::Error> {
        self.observer.snapshot(identity)
    }

    /// Independent actual-tag scan; no observer counter supplies this result.
    pub fn observe_check(
        &mut self,
        identity: crate::process::Identity,
    ) -> Result<(), crate::region_observer::Error> {
        let snapshot = self.observer.snapshot(identity)?;
        let mut user = 0;
        let mut tables = 0;
        let mut stack = 0;
        for &tag in &self.tags[..self.high_water] {
            match FrameOwner::decode(tag) {
                Some(FrameOwner::UserPage(pid)) if u64::from(pid) == identity.pid => user += 1,
                Some(FrameOwner::PageTable(pid)) if u64::from(pid) == identity.pid => tables += 1,
                Some(FrameOwner::KernelStack(pid)) if u64::from(pid) == identity.pid => stack += 1,
                _ => {}
            }
        }
        if (user, tables, stack)
            != (
                snapshot.current.user,
                snapshot.current.tables,
                snapshot.current.stack,
            )
            || snapshot.current.reservation != self.observe_reservation(Some(identity.pid as u32))
        {
            self.observer
                .refuse(crate::region_observer::Error::Inconsistent);
            return Err(crate::region_observer::Error::Inconsistent);
        }
        Ok(())
    }

    pub fn observe_close(
        &mut self,
        identity: crate::process::Identity,
    ) -> Result<crate::region_observer::Snapshot, crate::region_observer::Error> {
        self.observe_check(identity)?;
        self.observer.close(identity)
    }

    pub fn observe_fault(&self) -> Option<crate::region_observer::Error> {
        self.observer.fault()
    }
    pub fn observe_refuse(&mut self, error: crate::region_observer::Error) {
        self.observer.refuse(error);
    }
}

impl Default for FrameAllocator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, feature = "regions-measurement"))]
mod observer_tag_controls {
    use super::*;
    use crate::process::Identity;
    use std::boxed::Box;

    #[test]
    fn independent_scan_rejects_role_substitution_even_with_same_pid_and_total() {
        let mut f = Box::new(FrameAllocator::new());
        f.add_usable(PAGE_SIZE, 8 * PAGE_SIZE);
        let id = Identity {
            pid: 7,
            incarnation: 30,
        };
        f.observe_claim(0, id).unwrap();
        let frame = f.allocate(FrameOwner::UserPage(7)).unwrap();
        f.observe_check(id).unwrap();
        // Deliberately substitute real tag bytes, leaving the diagnostic
        // ledger untouched. Equal ownership totals cannot conceal the role.
        let index = f.index(frame).unwrap();
        f.tags[index] = FrameOwner::PageTable(7).encode().unwrap();
        assert!(f.observe_check(id).is_err());
        assert_eq!(
            f.observe_fault(),
            Some(crate::region_observer::Error::Inconsistent)
        );
    }
}

/// One tag per tracked frame: the built-in 256 MiB table, or a larger
/// boot-placed table that replaces it before any frame becomes usable.
struct Tags {
    inline: [u32; MAX_TRACKED_FRAMES],
    installed: Option<&'static mut [u32]>,
}

impl core::ops::Deref for Tags {
    type Target = [u32];
    fn deref(&self) -> &[u32] {
        match &self.installed {
            Some(tags) => tags,
            None => &self.inline,
        }
    }
}

impl core::ops::DerefMut for Tags {
    fn deref_mut(&mut self) -> &mut [u32] {
        match &mut self.installed {
            Some(tags) => tags,
            None => &mut self.inline,
        }
    }
}

/// One-page allocator used while the full heap/paging subsystem is still
/// deliberately small. It reuses one freed allocation and rejects overflow.
pub struct TinyHeap {
    start: usize,
    end: usize,
    cursor: usize,
    recycled: usize,
}
impl TinyHeap {
    pub const fn new(start: usize, bytes: usize) -> Self {
        Self {
            start,
            end: start + bytes,
            cursor: start,
            recycled: 0,
        }
    }
    pub fn allocate(&mut self, bytes: usize, align: usize) -> Option<*mut u8> {
        if self.recycled != 0 {
            let value = self.recycled;
            self.recycled = 0;
            return Some(value as *mut u8);
        }
        if align == 0 || !align.is_power_of_two() {
            return None;
        }
        let address = self.cursor.checked_add(align - 1)? & !(align - 1);
        let end = address.checked_add(bytes)?;
        if end > self.end {
            return None;
        }
        self.cursor = end;
        Some(address as *mut u8)
    }
    pub fn free(&mut self, pointer: *mut u8, bytes: usize) -> bool {
        let address = pointer as usize;
        if self.recycled != 0
            || address < self.start
            || address.checked_add(bytes).is_none_or(|end| end > self.end)
        {
            return false;
        }
        self.recycled = address;
        true
    }
}
pub const fn align_down(value: u64) -> u64 {
    value & !(PAGE_SIZE - 1)
}
pub const fn align_up(value: u64) -> u64 {
    (value + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    start: u64,
}
impl Page {
    pub const fn containing(address: u64) -> Self {
        Self {
            start: align_down(address),
        }
    }
    pub const fn pml4_index(self) -> usize {
        ((self.start >> 39) & 0x1ff) as usize
    }
    pub const fn pdpt_index(self) -> usize {
        ((self.start >> 30) & 0x1ff) as usize
    }
}
pub const ENTRY_PRESENT: u64 = 1;
pub const ENTRY_WRITABLE: u64 = 1 << 1;
pub const ENTRY_USER: u64 = 1 << 2;
pub const ENTRY_NO_EXECUTE: u64 = 1 << 63;
/// Software marker (PTE bit 9, ignored by the MMU) on a user mapping of a
/// frame the process does not own (a device BAR page or a page of a
/// kernel-retained DMA region, #218 `udev-experiment`). Teardown does not
/// free it, `unmap` refuses it, and kernel copies never translate it.
pub const ENTRY_FOREIGN: u64 = 1 << 9;
/// Software-available PTE bit: the entry belongs to a memory-object mapping
/// (feature `memory-object-experiment`). With the present bit it maps a
/// frame of the object, which the address space does not own; without it
/// (`USER | SHARED`, no frame) it holds the address with no access. Teardown
/// frees neither, private `unmap` refuses both, `translate` and the kernel's
/// user-memory primitives see neither, and both occupy their address.
pub const ENTRY_SHARED: u64 = 1 << 10;
/// Software marker set only by anonymous map, never by image/stack/object loaders.
pub const ENTRY_RUNTIME_ANONYMOUS: u64 = 1 << 11;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageTableEntry(u64);
impl PageTableEntry {
    pub const fn new(frame: Frame, flags: u64) -> Self {
        Self((frame.start_address() & 0x000f_ffff_ffff_f000) | flags)
    }
    pub const fn frame(self) -> Frame {
        Frame(self.0 & 0x000f_ffff_ffff_f000)
    }
    pub const fn is_present(self) -> bool {
        self.0 & ENTRY_PRESENT != 0
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;

    #[test]
    fn payer_snapshot_counts_actual_tags_and_reclamation() {
        let mut frames = Box::new(FrameAllocator::new());
        frames.add_usable(PAGE_SIZE, 32 * PAGE_SIZE);
        let user = frames.allocate(FrameOwner::UserPage(3)).unwrap();
        frames.allocate(FrameOwner::PageTable(3)).unwrap();
        frames.allocate(FrameOwner::KernelStack(5)).unwrap();
        frames.allocate(FrameOwner::Kernel).unwrap();
        frames.allocate(FrameOwner::UserPage(7)).unwrap();
        let mut payers = [
            PayerFrames {
                pid: 3,
                ..PayerFrames::default()
            },
            PayerFrames {
                pid: 5,
                ..PayerFrames::default()
            },
        ];
        frames.count_payer_frames(&mut payers);
        assert_eq!(payers.map(|payer| payer.frames), [2, 1]);
        assert_eq!(payers.map(|payer| payer.user), [1, 0]);
        assert_eq!(payers.map(|payer| payer.shared), [0, 0]);
        frames.free(user, FrameOwner::UserPage(3)).unwrap();
        #[cfg(feature = "memory-object-experiment")]
        {
            let shared = frames.allocate(FrameOwner::SharedPage(3)).unwrap();
            frames.recharge_shared(1, 3, 5, |_| shared).unwrap();
        }
        for payer in &mut payers {
            *payer = PayerFrames {
                pid: payer.pid,
                ..PayerFrames::default()
            };
        }
        frames.count_payer_frames(&mut payers);
        assert_eq!(payers[0].frames, 1);
        let expected = 1 + u64::from(cfg!(feature = "memory-object-experiment"));
        assert_eq!(payers[1].frames, expected);
        assert_eq!(payers.map(|payer| payer.user), [0, 0]);
        assert_eq!(
            payers[1].shared,
            u32::from(cfg!(feature = "memory-object-experiment"))
        );
    }

    #[test]
    #[ignore = "run explicitly with --release for #162 host cost measurement"]
    fn payer_snapshot_full_tag_table_cost() {
        use std::{hint::black_box, time::Instant};

        const RUNS: u32 = 512;
        const PAYERS: usize = 256;
        let mut frames = Box::new(FrameAllocator::new());
        frames.high_water = MAX_TRACKED_FRAMES;
        for (i, tag) in frames.tags.iter_mut().enumerate() {
            *tag = FrameOwner::UserPage((i % PAYERS + 1) as u32)
                .encode()
                .unwrap();
        }
        let mut selected = [PayerFrames::default(); PAYERS];
        let start = Instant::now();
        for _ in 0..RUNS {
            for (i, payer) in selected.iter_mut().enumerate() {
                *payer = PayerFrames {
                    pid: (PAYERS - i) as u32,
                    slot: i as u32,
                    ..PayerFrames::default()
                };
            }
            selected.sort_unstable_by_key(|p| p.pid);
            black_box(&frames).count_payer_frames(black_box(&mut selected));
            assert_eq!(
                black_box(&selected).iter().map(|p| p.frames).sum::<u64>(),
                MAX_TRACKED_FRAMES as u64
            );
        }
        let elapsed = start.elapsed();
        std::println!(
            "payer scan runs={RUNS} tags={MAX_TRACKED_FRAMES} payers={PAYERS} total={elapsed:?} mean={:?}",
            elapsed / RUNS
        );
    }

    #[test]
    fn nonzero_physical_window_preserves_bounds_and_ownership() {
        let base = 0x4000_0000;
        let mut frames = Box::new(FrameAllocator::with_base(base));
        assert_eq!(frames.add_usable(0, base), 0);
        assert_eq!(frames.add_usable(base, base + 3 * PAGE_SIZE), 3);
        assert!(frames.reserve(base, base + PAGE_SIZE));
        let frame = frames.allocate(FrameOwner::UserPage(7)).unwrap();
        assert_eq!(frame, Frame(base + PAGE_SIZE));
        assert_eq!(frames.state(Frame(PAGE_SIZE)), FrameState::Untracked);
        assert_eq!(
            frames.state(Frame(base + TRACKED_PHYSICAL_LIMIT)),
            FrameState::Untracked
        );
        assert_eq!(
            frames.free(frame, FrameOwner::UserPage(8)),
            Err(FrameError::WrongOwner(FrameOwner::UserPage(7)))
        );
        frames.free(frame, FrameOwner::UserPage(7)).unwrap();
        assert_eq!(frames.allocated_frames(), 0);
        assert_eq!(frames.free_frames(), 2);
    }

    fn allocator() -> Box<FrameAllocator> {
        Box::new(FrameAllocator::new())
    }

    #[test]
    fn reclamation_check_matches_decoder_for_all_states_and_owner_boundaries() {
        let mut frames = allocator();
        let owners = [0, 1, 7, MAX_OWNER_ID - 1, MAX_OWNER_ID];
        let mut length = 0;
        for state in 0..16u32 {
            for owner in owners {
                frames.tags[length] = (state << TAG_SHIFT) | owner;
                length += 1;
            }
        }
        // The tag query must remain independent of cached allocation and
        // reservation totals, including malformed/unavailable tag states.
        assert_eq!(frames.allocated_frames(), 0);
        frames.tags[length] = (STATE_USER_PAGE << TAG_SHIFT) | 7;
        for end in [0, 1, 10, 13, length] {
            for pid in [
                0,
                1,
                2,
                7,
                MAX_OWNER_ID - 1,
                MAX_OWNER_ID,
                MAX_OWNER_ID + 1,
                u32::MAX,
            ] {
                frames.high_water = end;
                let expected = frames.tags[..end]
                    .iter()
                    .filter(|&&tag| FrameOwner::decode(tag).and_then(FrameOwner::pid) == Some(pid))
                    .count();
                let last_live = frames.tags[..end]
                    .iter()
                    .rposition(|&tag| FrameOwner::decode(tag).is_some())
                    .map_or(0, |index| index + 1);
                assert_eq!(frames.check_reclaimed(pid), expected, "end={end} pid={pid}");
                assert_eq!(frames.high_water, last_live);
                assert_eq!(frames.frames_owned_by(pid), expected);
                assert_eq!(frames.allocated_frames(), 0);
            }
        }
    }

    #[test]
    fn reclaimed_tail_preserves_live_owners_and_future_allocation_choices() {
        let setup = || {
            let mut f = allocator();
            f.add_usable(0, 2 * PAGE_SIZE);
            f.add_usable(TRACKED_PHYSICAL_LIMIT - PAGE_SIZE, TRACKED_PHYSICAL_LIMIT);
            let kernel = f.allocate(FrameOwner::Kernel).unwrap();
            let low = f.allocate(FrameOwner::UserPage(7)).unwrap();
            let high = f.allocate(FrameOwner::KernelStack(9)).unwrap();
            (f, kernel, low, high)
        };
        let (mut compact, kernel, low, high) = setup();
        let (mut reference, _, _, _) = setup();
        // A remaining victim frame must still be reported; another live
        // owner at the high end must remain inside the scan bound.
        assert_eq!(compact.check_reclaimed(7), 1);
        assert_eq!(compact.high_water, MAX_TRACKED_FRAMES);
        assert_eq!(compact.frames_owned_by(9), 1);
        for f in [&mut compact, &mut reference] {
            f.free(low, FrameOwner::UserPage(7)).unwrap();
            f.free(high, FrameOwner::KernelStack(9)).unwrap();
        }
        assert_eq!(compact.check_reclaimed(7), 0);
        assert_eq!(compact.high_water, 1);
        assert_eq!(
            compact.state(kernel),
            FrameState::Allocated(FrameOwner::Kernel)
        );
        assert_eq!(compact.state(high), FrameState::Free);
        for _ in 0..3 {
            assert_eq!(
                compact.allocate(FrameOwner::PageTable(8)),
                reference.allocate(FrameOwner::PageTable(8))
            );
            assert_eq!(compact.free_frames(), reference.free_frames());
            assert_eq!(compact.allocated_frames(), reference.allocated_frames());
            assert_eq!(compact.frames_owned_by(8), reference.frames_owned_by(8));
        }
        // Reusing a high frame must raise the bound again and reject the
        // retired identity's stale ownership claim exactly as before.
        assert_eq!(compact.high_water, MAX_TRACKED_FRAMES);
        assert_eq!(
            compact.free(high, FrameOwner::KernelStack(9)),
            Err(FrameError::WrongOwner(FrameOwner::PageTable(8)))
        );
    }

    #[test]
    fn allocator_aligns_and_iterates_usable_frames() {
        let mut frames = allocator();
        assert_eq!(frames.add_usable(0x1003, 0x4001), 2);
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x2000)));
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x3000)));
        assert_eq!(frames.allocate(FrameOwner::Kernel), None);
    }

    #[test]
    fn allocator_excludes_low_kernel_and_boot_ranges() {
        let mut frames = allocator();
        assert_eq!(frames.add_usable(0, 0x9000), 9);
        assert!(frames.reserve(0, 0x2000));
        assert!(frames.reserve(0x3000, 0x5800));
        assert_eq!(frames.free_frames(), 4);
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x2000)));
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x6000)));
        assert_eq!(frames.state(Frame(0x4000)), FrameState::Unavailable);
        assert_eq!(
            frames.state(Frame(TRACKED_PHYSICAL_LIMIT)),
            FrameState::Untracked
        );
    }

    #[test]
    fn freed_frames_are_reused_and_ownership_is_checked() {
        let mut frames = allocator();
        frames.add_usable(0x10000, 0x13000);
        let table = frames.allocate(FrameOwner::PageTable(7)).unwrap();
        let page = frames.allocate(FrameOwner::UserPage(7)).unwrap();
        assert_eq!(frames.allocated_frames(), 2);
        assert_eq!(frames.frames_owned_by(7), 2);
        assert_eq!(
            frames.state(page),
            FrameState::Allocated(FrameOwner::UserPage(7))
        );
        assert_eq!(
            frames.free(page, FrameOwner::UserPage(8)),
            Err(FrameError::WrongOwner(FrameOwner::UserPage(7)))
        );
        assert_eq!(
            frames.free(page, FrameOwner::PageTable(7)),
            Err(FrameError::WrongOwner(FrameOwner::UserPage(7)))
        );
        assert_eq!(frames.free(page, FrameOwner::UserPage(7)), Ok(()));
        assert_eq!(
            frames.free(page, FrameOwner::UserPage(7)),
            Err(FrameError::NotAllocated)
        );
        assert_eq!(
            frames.free(Frame(0x1234), FrameOwner::Kernel),
            Err(FrameError::Untracked)
        );
        assert_eq!(
            frames.free(Frame(0x20000), FrameOwner::Kernel),
            Err(FrameError::Untracked)
        );
        assert_eq!(frames.allocate(FrameOwner::KernelStack(9)), Some(page));
        assert_eq!(frames.free(table, FrameOwner::PageTable(7)), Ok(()));
        assert_eq!(frames.frames_owned_by(7), 0);
        assert_eq!(frames.allocated_frames(), 1);
        assert_eq!(frames.peak_allocated(), 2);
    }

    #[test]
    fn repeated_allocate_free_cycles_do_not_leak() {
        let mut frames = allocator();
        frames.add_usable(0x100000, 0x110000);
        let baseline = frames.free_frames();
        for cycle in 0..500u32 {
            let owner = FrameOwner::UserPage(cycle % 5 + 1);
            let a = frames.allocate(owner).unwrap();
            let b = frames.allocate(owner).unwrap();
            let c = frames.allocate(owner).unwrap();
            assert!(frames.free(b, owner).is_ok());
            assert!(frames.free(a, owner).is_ok());
            assert!(frames.free(c, owner).is_ok());
            assert_eq!(frames.free_frames(), baseline);
        }
        assert_eq!(frames.peak_allocated(), 3);
        assert_eq!(frames.allocated_frames(), 0);
    }

    #[test]
    fn contiguous_run_must_fit_entirely_below_ceiling() {
        let mut frames = allocator();
        let base = 0x100000;
        frames.add_usable(base, base + 4 * PAGE_SIZE);
        let owner = FrameOwner::Kernel;

        assert_eq!(
            frames.allocate_contiguous_below(2, owner, base + 2 * PAGE_SIZE - 1),
            None
        );
        assert_eq!(frames.free_frames(), 4);
        assert_eq!(frames.allocated_frames(), 0);
        assert_eq!(
            frames.allocate_contiguous_below(2, owner, base + 2 * PAGE_SIZE),
            Some(Frame(base))
        );
        assert_eq!(
            frames.allocate_contiguous(2, owner),
            Some(Frame(base + 2 * PAGE_SIZE))
        );
    }

    #[test]
    fn contiguous_runs_skip_gaps_and_are_freed_frame_by_frame() {
        let mut frames = allocator();
        frames.add_usable(0x10000, 0x16000);
        let hole = frames.allocate(FrameOwner::Kernel).unwrap();
        let second = frames.allocate(FrameOwner::Kernel).unwrap();
        assert!(frames.free(hole, FrameOwner::Kernel).is_ok());
        let stack = frames
            .allocate_contiguous(3, FrameOwner::KernelStack(2))
            .unwrap();
        assert_eq!(stack, Frame(second.start_address() + PAGE_SIZE));
        assert!(frames.allocate_contiguous(2, FrameOwner::Kernel).is_none());
        for page in 0..3 {
            assert!(
                frames
                    .free(
                        Frame(stack.start_address() + page * PAGE_SIZE),
                        FrameOwner::KernelStack(2)
                    )
                    .is_ok()
            );
        }
        assert_eq!(frames.free_frames(), 5);
        assert!(frames.allocate_contiguous(0, FrameOwner::Kernel).is_none());
        assert!(
            frames
                .allocate(FrameOwner::UserPage(MAX_OWNER_ID + 1))
                .is_none()
        );
    }

    #[test]
    fn first_fit_revisits_short_fragments_and_new_low_ranges() {
        let mut frames = allocator();
        frames.add_usable(64 * PAGE_SIZE, 70 * PAGE_SIZE);
        let first = frames.allocate(FrameOwner::Kernel).unwrap();
        frames.allocate(FrameOwner::Kernel).unwrap();
        frames.free(first, FrameOwner::Kernel).unwrap();
        assert_eq!(
            frames.allocate_contiguous(4, FrameOwner::Kernel),
            Some(Frame(66 * PAGE_SIZE))
        );
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(first));
        assert_eq!(frames.allocate(FrameOwner::Kernel), None);
        frames.add_usable(8 * PAGE_SIZE, 10 * PAGE_SIZE);
        assert_eq!(
            frames.allocate_contiguous(2, FrameOwner::Kernel),
            Some(Frame(8 * PAGE_SIZE))
        );
    }

    #[test]
    fn first_fit_addresses_match_independent_bitmap_after_capacity_mutations() {
        // The oracle always searches the complete small bitmap from zero;
        // it has no search hint or run-state implementation in common.
        for seed in 1..=16u64 {
            let mut frames = allocator();
            let mut bitmap = [0u8; 96]; // unavailable, free, allocated
            frames.add_usable(32 * PAGE_SIZE, 64 * PAGE_SIZE);
            bitmap[32..64].fill(1);
            let mut rng = seed;
            for _ in 0..2000 {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                let low = ((rng >> 32) % 96) as usize;
                let end = (low + ((rng >> 40) % 8 + 1) as usize).min(96);
                match rng >> 48 & 7 {
                    0..=3 => {
                        let count = ((rng >> 56) % 8 + 1) as usize;
                        let expected = bitmap
                            .windows(count)
                            .position(|w| w.iter().all(|&s| s == 1));
                        assert_eq!(
                            frames.allocate_contiguous(count, FrameOwner::Kernel),
                            expected.map(|i| Frame(i as u64 * PAGE_SIZE))
                        );
                        if let Some(i) = expected {
                            bitmap[i..i + count].fill(2);
                        }
                    }
                    4 => {
                        if bitmap[low] == 2 {
                            frames
                                .free(Frame(low as u64 * PAGE_SIZE), FrameOwner::Kernel)
                                .unwrap();
                            bitmap[low] = 1;
                        }
                    }
                    5 => {
                        let clean = !bitmap[low..end].contains(&2);
                        assert_eq!(
                            frames.reserve(low as u64 * PAGE_SIZE, end as u64 * PAGE_SIZE),
                            clean
                        );
                        for state in &mut bitmap[low..end] {
                            if *state == 1 {
                                *state = 0;
                            }
                        }
                    }
                    _ => {
                        let added = bitmap[low..end].iter().filter(|&&s| s == 0).count();
                        assert_eq!(
                            frames.add_usable(low as u64 * PAGE_SIZE, end as u64 * PAGE_SIZE),
                            added
                        );
                        for state in &mut bitmap[low..end] {
                            if *state == 0 {
                                *state = 1;
                            }
                        }
                    }
                }
                assert_eq!(
                    frames.free_frames(),
                    bitmap.iter().filter(|&&s| s == 1).count()
                );
                assert_eq!(
                    frames.allocated_frames(),
                    bitmap.iter().filter(|&&s| s == 2).count()
                );
            }
        }
    }

    #[test]
    fn quota_bounds_allocation_without_touching_free_frames() {
        let mut frames = allocator();
        frames.add_usable(0x10000, 0x20000);
        frames.set_quota(Some(2));
        let a = frames.allocate(FrameOwner::Kernel).unwrap();
        let b = frames.allocate(FrameOwner::Kernel).unwrap();
        assert!(frames.allocate(FrameOwner::Kernel).is_none());
        assert!(frames.allocate_contiguous(2, FrameOwner::Kernel).is_none());
        assert_eq!(frames.free_frames(), 14);
        assert!(frames.free(a, FrameOwner::Kernel).is_ok());
        assert!(frames.allocate(FrameOwner::Kernel).is_some());
        frames.set_quota(None);
        assert!(frames.allocate_contiguous(3, FrameOwner::Kernel).is_some());
        assert!(frames.free(b, FrameOwner::Kernel).is_ok());
    }

    fn extended(frames_tracked: usize) -> Box<FrameAllocator> {
        let mut frames = allocator();
        let table = std::vec![0xffff_ffffu32; frames_tracked].leak();
        assert!(frames.extend_tags(table));
        frames
    }

    #[test]
    fn extended_table_tracks_frames_above_the_built_in_window_and_four_gib() {
        let limit = 5u64 << 30;
        let mut frames = extended((limit / PAGE_SIZE) as usize);
        assert_eq!(frames.tracked_limit(), limit);
        assert_eq!(frames.tracked_frames(), (limit / PAGE_SIZE) as usize);
        // Every tag starts unavailable, whatever the table held before.
        assert_eq!(frames.state(Frame(4 << 30)), FrameState::Unavailable);
        // A range across the old 256 MiB limit is no longer clipped.
        assert_eq!(
            frames.add_usable(
                TRACKED_PHYSICAL_LIMIT - PAGE_SIZE,
                TRACKED_PHYSICAL_LIMIT + 2 * PAGE_SIZE
            ),
            3
        );
        assert_eq!(frames.add_usable(4 << 30, (4 << 30) + 2 * PAGE_SIZE), 2);
        // A range across the installed limit is clipped there.
        assert_eq!(
            frames.add_usable(limit - PAGE_SIZE, limit + 16 * PAGE_SIZE),
            1
        );
        assert_eq!(frames.state(Frame(limit)), FrameState::Untracked);
        assert_eq!(
            frames.free(Frame(limit), FrameOwner::Kernel),
            Err(FrameError::Untracked)
        );
        assert!(frames.reserve(TRACKED_PHYSICAL_LIMIT - PAGE_SIZE, TRACKED_PHYSICAL_LIMIT));
        assert_eq!(frames.free_frames(), 5);
        let mut held = std::vec::Vec::new();
        while let Some(frame) = frames.allocate(FrameOwner::UserPage(3)) {
            held.push(frame);
        }
        assert_eq!(
            held,
            [
                Frame(TRACKED_PHYSICAL_LIMIT),
                Frame(TRACKED_PHYSICAL_LIMIT + PAGE_SIZE),
                Frame(4 << 30),
                Frame((4 << 30) + PAGE_SIZE),
                Frame(limit - PAGE_SIZE),
            ]
        );
        assert_eq!(frames.frames_owned_by(3), 5);
        assert_eq!(
            frames.free(held[4], FrameOwner::UserPage(4)),
            Err(FrameError::WrongOwner(FrameOwner::UserPage(3)))
        );
        for frame in held.iter().rev() {
            frames.free(*frame, FrameOwner::UserPage(3)).unwrap();
        }
        assert_eq!(frames.frames_owned_by(3), 0);
        assert_eq!((frames.free_frames(), frames.allocated_frames()), (5, 0));
        assert_eq!(frames.peak_allocated(), 5);
        frames.reset_peak();
        assert_eq!(frames.peak_allocated(), 0);
        // The quota hook still bounds an extended table.
        frames.set_quota(Some(1));
        assert!(frames.allocate(FrameOwner::Kernel).is_some());
        assert!(frames.allocate(FrameOwner::Kernel).is_none());
    }

    #[test]
    fn unreserve_returns_held_frames_without_a_new_region() {
        let mut frames = allocator();
        frames.add_usable(0x10000, 0x20000);
        let regions = frames.usable_regions();
        assert!(frames.reserve(0x12000, 0x14000));
        assert_eq!(frames.free_frames(), 14);
        let first = frames.allocate(FrameOwner::Kernel).unwrap();
        assert_eq!(first, Frame(0x10000));
        assert_eq!(frames.unreserve(0x12000, 0x14000), 2);
        assert_eq!(frames.free_frames(), 15);
        assert_eq!(frames.usable_regions(), regions);
        assert_eq!(frames.state(Frame(0x12000)), FrameState::Free);
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x11000)));
        assert_eq!(frames.allocate(FrameOwner::Kernel), Some(Frame(0x12000)));
    }

    /// Host cost of the whole-table scans after a full-RAM peak (lane #43
    /// receipt): `frames_owned_by` with `high_water` at the table end, and a
    /// census that calls `state()` per frame as `kernel_frame_census` does.
    /// A host measurement of the library, not a kernel run. Run with
    /// `cargo test -p absd-kernel --lib whole_table_scan_cost -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn whole_table_scan_cost() {
        for gib in [32u64, 64] {
            let tracked = ((gib << 30) / PAGE_SIZE) as usize;
            let mut frames = extended(tracked);
            frames.add_usable(0, gib << 30);
            let mut last = None;
            while let Some(frame) = frames.allocate(FrameOwner::UserPage(7)) {
                last = Some(frame);
            }
            frames.free(last.unwrap(), FrameOwner::UserPage(7)).unwrap();
            let best = |scan: &dyn Fn() -> usize| {
                (0..5)
                    .map(|_| {
                        let start = std::time::Instant::now();
                        core::hint::black_box(scan());
                        start.elapsed().as_micros()
                    })
                    .min()
                    .unwrap()
            };
            let owned = best(&|| core::hint::black_box(&frames).frames_owned_by(9));
            let census = best(&|| {
                let frames = core::hint::black_box(&frames);
                (0..frames.tracked_frames())
                    .filter(|&i| {
                        matches!(
                            frames.state(Frame(i as u64 * PAGE_SIZE)),
                            FrameState::Allocated(FrameOwner::Kernel)
                        )
                    })
                    .count()
            });
            std::println!(
                "WHOLE TABLE SCAN gib={gib} tags={tracked} frames_owned_by_us={owned} state_census_us={census}"
            );
        }
    }

    /// Host-only cost after a real whole-table allocation/free history.
    /// Resetting only the conservative bound repeats that reachable peak
    /// state; tags, capacity and reservations stay unchanged between samples.
    #[cfg(feature = "frame-admission-core")]
    #[test]
    #[ignore]
    fn reclaimed_peak_scan_cost() {
        for gib in [32u64, 64] {
            let tracked = ((gib << 30) / PAGE_SIZE) as usize;
            let mut frames = extended(tracked);
            frames.add_usable(0, gib << 30);
            for _ in 0..16 {
                frames.allocate(FrameOwner::Kernel).unwrap();
            }
            while frames.allocate(FrameOwner::UserPage(7)).is_some() {}
            for index in 16..tracked {
                frames
                    .free(Frame(index as u64 * PAGE_SIZE), FrameOwner::UserPage(7))
                    .unwrap();
            }
            let mut samples: [std::vec::Vec<u128>; 4] =
                core::array::from_fn(|_| std::vec::Vec::new());
            for _ in 0..7 {
                frames.high_water = tracked;
                let start = std::time::Instant::now();
                assert_eq!(core::hint::black_box(&frames).frames_owned_by(7), 0);
                samples[0].push(start.elapsed().as_nanos());
                let start = std::time::Instant::now();
                core::hint::black_box(&mut frames).admit(9, 32).unwrap();
                samples[1].push(start.elapsed().as_nanos());
                frames.retire_reservation(9).unwrap();
                let start = std::time::Instant::now();
                assert_eq!(core::hint::black_box(&mut frames).check_reclaimed(7), 0);
                samples[2].push(start.elapsed().as_nanos());
                assert_eq!(frames.high_water, 16);
                let start = std::time::Instant::now();
                core::hint::black_box(&mut frames).admit(9, 32).unwrap();
                samples[3].push(start.elapsed().as_nanos());
                frames.retire_reservation(9).unwrap();
                assert_eq!(
                    (
                        frames.allocated_frames(),
                        frames.free_frames(),
                        frames.idle_reserved_frames()
                    ),
                    (16, tracked - 16, 0)
                );
            }
            for (phase, ns) in ["old_check", "admit_before", "reclaim_check", "admit_after"]
                .iter()
                .zip(samples.iter_mut())
            {
                ns.sort_unstable();
                std::println!(
                    "RECLAIMED PEAK SCAN gib={gib} phase={phase} min_ns={} median_ns={} max_ns={}",
                    ns[0],
                    ns[3],
                    ns[6]
                );
            }
        }
    }

    #[test]
    fn extended_table_is_bounded_and_installed_once_before_use() {
        assert_eq!(
            MAX_EXTENDED_FRAMES as u64 * PAGE_SIZE,
            PHYSICAL_TRACKING_BOUND
        );
        let mut frames = allocator();
        assert!(!frames.extend_tags(std::vec![0u32; MAX_TRACKED_FRAMES].leak()));
        assert!(!frames.extend_tags(std::vec![0u32; MAX_EXTENDED_FRAMES + 1].leak()));
        assert_eq!(frames.tracked_limit(), TRACKED_PHYSICAL_LIMIT);
        assert!(frames.extend_tags(std::vec![0u32; MAX_EXTENDED_FRAMES].leak()));
        assert_eq!(frames.tracked_limit(), PHYSICAL_TRACKING_BOUND);
        assert!(!frames.extend_tags(std::vec![0u32; MAX_TRACKED_FRAMES + 1].leak()));
        let mut used = allocator();
        used.add_usable(0x10000, 0x20000);
        assert!(!used.extend_tags(std::vec![0u32; MAX_TRACKED_FRAMES + 1].leak()));
        assert_eq!(used.tracked_limit(), TRACKED_PHYSICAL_LIMIT);
    }

    #[test]
    fn page_indices_and_entry_preserve_frame_identity() {
        let page = Page::containing(0xffff_8000_1234_5678);
        assert_eq!(page.pml4_index(), 256);
        assert_eq!(page.pdpt_index(), 0);
        let entry = PageTableEntry::new(Frame(0x1234_5000), ENTRY_PRESENT | ENTRY_WRITABLE);
        assert!(entry.is_present());
        assert_eq!(entry.frame(), Frame(0x1234_5000));
    }

    #[test]
    fn tiny_heap_reuses_and_bounds_an_allocation() {
        let mut bytes = [0u8; 4096];
        let mut heap = TinyHeap::new(bytes.as_mut_ptr() as usize, bytes.len());
        let first = heap.allocate(64, 16).unwrap();
        assert!(heap.free(first, 64));
        assert_eq!(heap.allocate(64, 16), Some(first));
        assert_eq!(heap.allocate(4096, 16), None);
        assert_eq!(heap.allocate(1, 3), None);
    }
}

#[cfg(all(test, feature = "frame-admission-core"))]
#[path = "memory_reservation_tests.rs"]
mod reservation_tests;

#[cfg(feature = "frame-admission-core")]
#[derive(Debug, Clone, Copy)]
pub struct AdmissionAccounting {
    pub records: usize,
    pub total: u64,
    pub used: u64,
    pub idle: u64,
    pub consistent: bool,
}
#[cfg(feature = "frame-admission-core")]
impl AdmissionAccounting {
    pub fn clean(&self) -> bool {
        self.consistent && self.records == 0 && self.total == 0 && self.used == 0 && self.idle == 0
    }
}

#[cfg(all(test, feature = "frame-admission-core"))]
mod accounting_tests {
    use super::*;
    #[test]
    fn terminal_check_rejects_consumed_idle_and_corrupt_records_without_panicking() {
        let mut f = FrameAllocator::new();
        f.add_usable(0, 16 * PAGE_SIZE);
        assert!(f.admission_accounting().clean());
        f.admit(1, 1).unwrap();
        assert!(!f.admission_accounting().clean());
        let page = f.allocate(FrameOwner::UserPage(1)).unwrap();
        let a = f.admission_accounting();
        assert_eq!((a.records, a.total, a.used, a.idle), (1, 1, 1, 0));
        assert!(a.consistent);
        assert!(!a.clean());
        f.reservations[0].used = 2;
        assert!(!f.admission_accounting().consistent);
        f.reservations[0].used = 1;
        f.idle_reserved = 1;
        assert!(!f.admission_accounting().consistent);
        f.idle_reserved = 0;
        f.free(page, FrameOwner::UserPage(1)).unwrap();
        f.retire_reservation(1).unwrap();
        assert!(f.admission_accounting().clean());
    }
    #[test]
    #[cfg(feature = "builder-profile")]
    fn builder_profile_admission_range_still_requires_backing() {
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 9 * PAGE_SIZE);
        // The accepted maximum is not a validation boundary in this profile,
        // and numeric validity does not manufacture physical backing.
        assert_eq!(f.admit(1, 65537), Err(AdmissionError::NoCapacity));
        assert_eq!(f.admit(1, 131072), Err(AdmissionError::NoCapacity));
        assert_eq!(f.admit(1, 131073), Err(AdmissionError::Invalid));
        assert!(f.admission_accounting().clean());
    }
    #[test]
    fn admitted_high_frames_preserve_fixed_wire_cap() {
        let base = 1u64 << 32;
        let mut f = FrameAllocator::with_base(base);
        f.add_usable(base, base + 8 * PAGE_SIZE);
        let cap = crate::syscall::MAX_FRAME_ADMISSION_FRAMES as usize;
        assert_eq!(f.admit(1, cap + 1), Err(AdmissionError::Invalid));
        f.admit(1, 8).unwrap();
        assert!(f.allocate(FrameOwner::UserPage(2)).is_none());
        let page = f.allocate(FrameOwner::UserPage(1)).unwrap();
        assert!(page.start_address() >= base);
        f.free(page, FrameOwner::UserPage(1)).unwrap();
        f.retire_reservation(1).unwrap();
        assert!(f.admission_accounting().clean());
    }
}

#[cfg(all(test, feature = "e24-init-census"))]
mod census_tests {
    use super::*;

    #[test]
    fn census_tracks_only_the_watched_reservation_peak() {
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 1025 * 4096);
        let owned: std::vec::Vec<_> = (0..5)
            .map(|_| f.allocate(FrameOwner::UserPage(3)).unwrap())
            .collect();
        f.admit(3, 40).unwrap();
        f.admit(4, 40).unwrap();
        f.census_begin(3);
        let begin = f.census();
        assert_eq!(
            (begin.pid, begin.total, begin.admitted_used, begin.peak),
            (3, 40, 5, 5)
        );
        // Another reservation's growth is not the watched one's.
        for _ in 0..9 {
            f.allocate(FrameOwner::UserPage(4)).unwrap();
        }
        assert_eq!(f.census().peak, 5);
        let a = f.allocate(FrameOwner::PageTable(3)).unwrap();
        let b = f.allocate(FrameOwner::UserPage(3)).unwrap();
        assert_eq!(f.census().peak, 7);
        f.free(a, FrameOwner::PageTable(3)).unwrap();
        f.free(b, FrameOwner::UserPage(3)).unwrap();
        // A fall leaves the peak; growth back to it does not raise it.
        f.allocate(FrameOwner::UserPage(3)).unwrap();
        assert_eq!(f.census().peak, 7);
        for frame in owned {
            f.free(frame, FrameOwner::UserPage(3)).unwrap();
        }
        assert_eq!(f.census().peak, 7);
        f.census_reported(7);
        assert_eq!(f.census().reported, 7);
        // Without an admitted record nothing is watched.
        let mut g = FrameAllocator::new();
        g.add_usable(4096, 65 * 4096);
        g.census_begin(9);
        assert_eq!(g.census(), Census::default());
    }
}

#[cfg(all(test, feature = "e24-headroom"))]
mod exhaustion_tests {
    use super::*;

    #[test]
    fn only_a_refusal_at_the_owners_own_reservation_is_recorded_once() {
        let mut f = FrameAllocator::new();
        f.add_usable(4096, 65 * 4096);
        f.admit(3, 4).unwrap();
        for _ in 0..4 {
            f.allocate(FrameOwner::UserPage(3)).unwrap();
        }
        assert_eq!(f.take_reservation_exhaustion(), None);
        assert!(f.allocate(FrameOwner::PageTable(3)).is_none());
        assert_eq!(f.take_reservation_exhaustion(), Some((3, 1, 0)));
        assert_eq!(f.take_reservation_exhaustion(), None);
        assert!(f.allocate_contiguous(2, FrameOwner::UserPage(3)).is_none());
        assert_eq!(f.take_reservation_exhaustion(), Some((3, 2, 0)));
        // An unreserved owner refused at the allowance check (free frames
        // remain, all held idle by another reservation) is not a reservation
        // exhaustion; neither is a kernel allocation refused there.
        let free = f.free_frames();
        f.admit(4, free).unwrap();
        assert!(f.free_frames() > 0);
        assert!(f.allocate(FrameOwner::UserPage(9)).is_none());
        assert!(f.allocate(FrameOwner::Kernel).is_none());
        assert_eq!(f.take_reservation_exhaustion(), None);
        // Refused when free frames run out first: also not recorded.
        while f.allocate(FrameOwner::UserPage(4)).is_some() {}
        assert_eq!(f.take_reservation_exhaustion(), None);
    }
}

#[cfg(all(test, feature = "memory-object-experiment"))]
#[path = "memory_shared_tests.rs"]
mod shared_tests;
