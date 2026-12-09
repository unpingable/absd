//! Bounded region declarations and shared data/page-table charge arithmetic.
//!
//! A plan is construction input, not authority or a mapping. Its eventual
//! process binding and actual PTE/frame ownership remain separate facts.
use crate::{elf, layout};

pub const MAX_REGIONS: usize = 16;
/// The most starts `RegionPlan::place` examines: a region's start, and the
/// two placements adjacent to each backing extent.
pub const MAX_PLACEMENT_TRIALS: usize = 2 * MAX_REGIONS + 1;
const PAGE: u64 = 4096;
const LEAF_BYTES: u64 = 2 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRange,
    InvalidPermissions,
    Overlap,
    Full,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permissions(u8);
impl Permissions {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(4);
    pub const READ_WRITE: Self = Self(6);
    pub const READ_EXECUTE: Self = Self(5);

    pub fn from_elf(flags: u32) -> Result<Self, Error> {
        if flags & !(elf::PF_READ | elf::PF_WRITE | elf::PF_EXECUTE) != 0
            || flags & elf::PF_WRITE != 0 && flags & elf::PF_EXECUTE != 0
        {
            return Err(Error::InvalidPermissions);
        }
        // Present x86 user pages are readable even when the ELF omits PF_R.
        Ok(Self(flags as u8 | Self::READ.0))
    }
    pub const fn readable(self) -> bool {
        self.0 & 4 != 0
    }
    pub const fn writable(self) -> bool {
        self.0 & 2 != 0
    }
    pub const fn executable(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn allows(self, writable: bool, executable: bool) -> bool {
        self.readable() && (!writable || self.writable()) && (!executable || self.executable())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Image,
    Stack,
    Heap,
    Anonymous,
    Guard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    start: u64,
    end: u64,
    /// Initial backing requirement, not a bitmap of subsequent sparse maps.
    initial_start: u64,
    permissions: Permissions,
    kind: Kind,
    ever_start: u64,
    ever_end: u64,
}
impl Region {
    const EMPTY: Self = Self {
        start: 0,
        end: 0,
        initial_start: 0,
        permissions: Permissions::NONE,
        kind: Kind::Guard,
        ever_start: 0,
        ever_end: 0,
    };
    /// A region of the ordinary user region (PML4 entry 1). Every native
    /// loader path uses this constructor, so no image-supplied address can
    /// name the low-base region.
    pub fn new(
        start: u64,
        end: u64,
        initial_start: u64,
        permissions: Permissions,
        kind: Kind,
    ) -> Result<Self, Error> {
        Self::within(
            layout::USER_REGION_BASE,
            layout::USER_REGION_END,
            start,
            end,
            initial_start,
            permissions,
            kind,
        )
    }
    /// A region of the low-base region, for an explicitly low-base declared
    /// image only. A plan never mixes the two (`RegionPlan::insert`).
    pub fn new_low(
        start: u64,
        end: u64,
        initial_start: u64,
        permissions: Permissions,
        kind: Kind,
    ) -> Result<Self, Error> {
        if !cfg!(feature = "low-region") {
            return Err(Error::InvalidRange);
        }
        Self::within(
            layout::LOW_REGION_MIN,
            layout::LOW_REGION_END,
            start,
            end,
            initial_start,
            permissions,
            kind,
        )
    }
    /// Whether this region lies in the low-base region.
    pub const fn low(&self) -> bool {
        self.end <= layout::LOW_REGION_END
    }
    fn within(
        minimum: u64,
        limit: u64,
        start: u64,
        end: u64,
        initial_start: u64,
        permissions: Permissions,
        kind: Kind,
    ) -> Result<Self, Error> {
        if start >= end
            || start < minimum
            || end > limit
            || !start.is_multiple_of(PAGE)
            || !end.is_multiple_of(PAGE)
            || !initial_start.is_multiple_of(PAGE)
            || !(start..=end).contains(&initial_start)
        {
            return Err(Error::InvalidRange);
        }
        // The current native ABI reserves this permanent grow-down-stack
        // guard even before a plan's explicit Guard descriptor is inserted.
        if kind != Kind::Guard
            && start < layout::USER_STACK_BASE
            && layout::USER_STACK_BASE - PAGE < end
        {
            return Err(Error::InvalidRange);
        }
        if kind == Kind::Guard {
            if permissions != Permissions::NONE || initial_start != end {
                return Err(Error::InvalidPermissions);
            }
        } else if !permissions.readable() || permissions.writable() && permissions.executable() {
            return Err(Error::InvalidPermissions);
        }
        if kind == Kind::Image && initial_start != start {
            return Err(Error::InvalidRange);
        }
        Ok(Self {
            start,
            end,
            initial_start,
            permissions,
            kind,
            ever_start: initial_start,
            ever_end: end,
        })
    }
    pub const fn start(self) -> u64 {
        self.start
    }
    pub const fn end(self) -> u64 {
        self.end
    }
    pub const fn initial_start(self) -> u64 {
        self.initial_start
    }
    pub const fn permissions(self) -> Permissions {
        self.permissions
    }
    pub const fn kind(self) -> Kind {
        self.kind
    }
    pub fn backable(&self, start: u64, end: u64) -> bool {
        matches!(self.kind, Kind::Heap | Kind::Anonymous)
            && self.permissions.writable()
            && !self.permissions.executable()
            && start < end
            && start.is_multiple_of(PAGE)
            && end.is_multiple_of(PAGE)
            && self.start <= start
            && end <= self.end
    }
    pub fn note_back(&mut self, start: u64, end: u64) {
        if self.ever_start == self.ever_end {
            self.ever_start = start;
            self.ever_end = end;
        } else {
            self.ever_start = self.ever_start.min(start);
            self.ever_end = self.ever_end.max(end);
        }
    }
    pub const fn ever_backed(&self) -> (u64, u64) {
        (self.ever_start, self.ever_end)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChargeScope {
    Initial,
    Declared,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameCharge {
    pub data_pages: usize,
    pub leaf_tables: usize,
    pub upper_tables: usize,
    pub kernel_stack_frames: usize,
}
impl FrameCharge {
    pub fn total(self) -> Option<usize> {
        self.data_pages
            .checked_add(self.leaf_tables)?
            .checked_add(self.upper_tables)?
            .checked_add(self.kernel_stack_frames)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BackedExtent {
    region: usize,
    start: u64,
    end: u64,
}

impl BackedExtent {
    const EMPTY: Self = Self {
        region: usize::MAX,
        start: 0,
        end: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegionPlan {
    regions: [Region; MAX_REGIONS],
    len: usize,
    backed: [BackedExtent; MAX_REGIONS],
    backed_len: usize,
}
impl RegionPlan {
    pub const EMPTY: Self = Self {
        regions: [Region::EMPTY; MAX_REGIONS],
        len: 0,
        backed: [BackedExtent::EMPTY; MAX_REGIONS],
        backed_len: 0,
    };
    pub fn regions(&self) -> &[Region] {
        &self.regions[..self.len]
    }
    /// Whether this plan describes a low-base address space.
    pub fn low(&self) -> bool {
        self.regions().first().is_some_and(Region::low)
    }
    /// Native loader declarations. Permitted demand extent is distinct from
    /// the physical backing an explicit reservation actually promises.
    pub fn native(image: &elf::Image, heap_end: u64) -> Result<Self, Error> {
        if image.segment_count == 0
            || image.segment_count > elf::MAX_LOAD_SEGMENTS
            || heap_end <= layout::USER_HEAP_BASE
            || heap_end > layout::MAX_HEAP_END
        {
            return Err(Error::InvalidRange);
        }
        let mut plan = Self::EMPTY;
        plan.insert(Region::new(
            layout::USER_STACK_BASE - PAGE,
            layout::USER_STACK_BASE,
            layout::USER_STACK_BASE,
            Permissions::NONE,
            Kind::Guard,
        )?)?;
        for segment in &image.segments[..image.segment_count] {
            if segment.memory_size == 0 {
                return Err(Error::InvalidRange);
            }
            let start = segment.virtual_address & !(PAGE - 1);
            let end = segment
                .virtual_address
                .checked_add(segment.memory_size as u64)
                .and_then(|end| end.checked_add(PAGE - 1))
                .ok_or(Error::Overflow)?
                & !(PAGE - 1);
            if start < layout::USER_IMAGE_MIN || end > layout::USER_IMAGE_MAX {
                return Err(Error::InvalidRange);
            }
            plan.insert(Region::new(
                start,
                end,
                start,
                Permissions::from_elf(segment.flags)?,
                Kind::Image,
            )?)?;
        }
        plan.insert(Region::new(
            layout::USER_STACK_BASE,
            layout::USER_STACK_TOP,
            layout::USER_STACK_TOP - layout::USER_STACK_PAGES as u64 * PAGE,
            Permissions::READ_WRITE,
            Kind::Stack,
        )?)?;
        plan.insert(Region::new(
            layout::USER_HEAP_BASE,
            heap_end,
            heap_end,
            Permissions::READ_WRITE,
            Kind::Anonymous,
        )?)?;
        Ok(plan)
    }
    pub fn insert(&mut self, region: Region) -> Result<(), Error> {
        if self.len == MAX_REGIONS {
            return Err(Error::Full);
        }
        if self
            .regions()
            .iter()
            .any(|old| region.start < old.end && old.start < region.end)
        {
            return Err(Error::Overlap);
        }
        // One plan describes one address space, and an address space has
        // exactly one region: ordinary or low-base, never both.
        if self.regions().iter().any(|old| old.low() != region.low()) {
            return Err(Error::InvalidRange);
        }
        let mut pending = *self;
        if matches!(region.kind, Kind::Heap | Kind::Anonymous) && region.initial_start < region.end
        {
            if pending.backed_len == MAX_REGIONS {
                return Err(Error::Full);
            }
            pending.backed[pending.backed_len] = BackedExtent {
                region: self.len,
                start: region.initial_start,
                end: region.end,
            };
            pending.backed_len += 1;
        }
        pending.regions[pending.len] = region;
        pending.len += 1;
        *self = pending;
        Ok(())
    }
    pub fn back(&mut self, index: usize, start: u64, end: u64) -> Result<(), Error> {
        let mut pending = *self;
        let region = pending.regions.get_mut(index).ok_or(Error::InvalidRange)?;
        if !region.backable(start, end) {
            return Err(Error::InvalidRange);
        }
        if pending.backed[..pending.backed_len]
            .iter()
            .any(|extent| extent.region == index && start < extent.end && extent.start < end)
        {
            return Err(Error::InvalidRange);
        }
        region.note_back(start, end);
        let mut merged = BackedExtent {
            region: index,
            start,
            end,
        };
        let mut position = 0;
        while position < pending.backed_len {
            let extent = pending.backed[position];
            if extent.region == index && (extent.end == merged.start || extent.start == merged.end)
            {
                merged.start = merged.start.min(extent.start);
                merged.end = merged.end.max(extent.end);
                pending
                    .backed
                    .copy_within(position + 1..pending.backed_len, position);
                pending.backed_len -= 1;
                pending.backed[pending.backed_len] = BackedExtent::EMPTY;
            } else {
                position += 1;
            }
        }
        if pending.backed_len == MAX_REGIONS {
            return Err(Error::Full);
        }
        pending.backed[pending.backed_len] = merged;
        pending.backed_len += 1;
        *self = pending;
        Ok(())
    }
    /// Lowest start of a `pages`-page run in region `index` that `back` would
    /// accept, or `None`.
    ///
    /// The backing history is the authority, not the page tables: every page
    /// ever mapped in a Heap or Anonymous region lies in one of its extents,
    /// so a run clear of them is unmapped. The lowest acceptable start is
    /// always the region's start, the end of one of its extents, or the start
    /// that ends exactly at one (the only placement a full extent table can
    /// still merge): from any other acceptable start the run can slide down a
    /// page and stay acceptable. So at most `MAX_PLACEMENT_TRIALS` starts are
    /// tried, whatever the size of the region or of the run.
    pub fn place(&self, index: usize, pages: u64) -> Option<u64> {
        self.place_counting(index, pages, &mut 0)
    }
    pub(crate) fn place_counting(
        &self,
        index: usize,
        pages: u64,
        trials: &mut usize,
    ) -> Option<u64> {
        let region = *self.regions().get(index)?;
        let bytes = pages.checked_mul(PAGE)?;
        let mut best: Option<u64> = None;
        let mut consider = |start: u64| {
            let Some(end) = start.checked_add(bytes) else {
                return;
            };
            if best.is_some_and(|best| best <= start) {
                return;
            }
            *trials += 1;
            let mut trial = *self;
            if trial.back(index, start, end).is_ok() {
                best = Some(start);
            }
        };
        consider(region.start);
        for extent in self.backed[..self.backed_len]
            .iter()
            .filter(|extent| extent.region == index)
        {
            consider(extent.end);
            if let Some(start) = extent.start.checked_sub(bytes) {
                consider(start);
            }
        }
        best
    }
    /// Prepare a narrowed replacement without exposing a partial descriptor edit.
    /// This changes declarations only; its caller must validate the process
    /// incarnation/state and coordinate the actual PTE/resource transaction.
    pub fn replace(&mut self, start: u64, replacements: &[Region]) -> Result<(), Error> {
        let index = self
            .regions()
            .iter()
            .position(|r| r.start == start)
            .ok_or(Error::InvalidRange)?;
        let count = (self.len - 1)
            .checked_add(replacements.len())
            .ok_or(Error::Overflow)?;
        if count > MAX_REGIONS {
            return Err(Error::Full);
        }
        let old = self.regions[index];
        let mut pending = *self;
        pending.regions.copy_within(index + 1..pending.len, index);
        pending.len -= 1;
        pending.regions[pending.len] = Region::EMPTY;
        for region in replacements {
            if region.start < old.start
                || region.end > old.end
                || region.kind != old.kind
                || region.permissions.0 & !old.permissions.0 != 0
                || region.initial_start != old.initial_start.clamp(region.start, region.end)
            {
                return Err(Error::InvalidRange);
            }
            pending.insert(*region)?;
        }
        *self = pending;
        Ok(())
    }
    pub fn allows(&self, address: u64, writable: bool, executable: bool) -> bool {
        self.regions().iter().any(|r| {
            r.kind != Kind::Guard
                && (r.start..r.end).contains(&address)
                && r.permissions.allows(writable, executable)
        })
    }
    pub fn allows_runtime_execute(&self, address: u64) -> bool {
        self.regions().iter().any(|r| {
            r.kind == Kind::Anonymous
                && (r.start..r.end).contains(&address)
                && r.permissions == Permissions::READ_WRITE
        })
    }
    pub fn charge(&self, scope: ChargeScope) -> Result<FrameCharge, Error> {
        let mut leaves = [false; layout::USER_LEAVES];
        let mut pages = 0usize;
        for region in self.regions() {
            if region.kind == Kind::Guard {
                continue;
            }
            let start = if scope == ChargeScope::Initial {
                region.initial_start
            } else {
                region.start
            };
            pages = pages
                .checked_add(((region.end - start) / PAGE) as usize)
                .ok_or(Error::Overflow)?;
            if start == region.end {
                continue;
            }
            mark_leaves(&mut leaves, start, region.end);
        }
        let (leaf_tables, upper_tables) = table_counts(&leaves);
        Ok(FrameCharge {
            data_pages: pages,
            leaf_tables,
            upper_tables,
            kernel_stack_frames: layout::KERNEL_STACK_PAGES,
        })
    }
}

const fn mark_leaves(leaves: &mut [bool; layout::USER_LEAVES], start: u64, end: u64) {
    if start == end {
        return;
    }
    // Leaves are counted from the base of the region the range lies in; a
    // plan holds one region kind, so the two never share this array.
    let base = if end <= layout::LOW_REGION_END {
        layout::LOW_REGION_BASE
    } else {
        layout::USER_REGION_BASE
    };
    let mut index = ((start - base) / LEAF_BYTES) as usize;
    let limit = (end - base).div_ceil(LEAF_BYTES) as usize;
    while index < limit {
        leaves[index] = true;
        index += 1;
    }
}

const fn table_counts(leaves: &[bool; layout::USER_LEAVES]) -> (usize, usize) {
    // create() owns directory zero even before the first mapping.
    let mut directories = [false; layout::USER_DIRECTORIES];
    directories[0] = true;
    let mut count = 0;
    let mut index = 0;
    while index < leaves.len() {
        if leaves[index] {
            count += 1;
            directories[index / 512] = true;
        }
        index += 1;
    }
    let mut upper = 2;
    index = 0;
    while index < directories.len() {
        if directories[index] {
            upper += 1;
        }
        index += 1;
    }
    (count, upper)
}

/// Conservative init promise for legal service windows, not every possible
/// PTE in the enlarged user envelope. Shares the exact table-union arithmetic.
pub const fn native_service_frame_bound() -> usize {
    let ranges = [
        (layout::USER_IMAGE_MIN, layout::USER_IMAGE_MAX),
        (layout::USER_STACK_BASE, layout::USER_STACK_TOP),
        (layout::USER_HEAP_BASE, layout::SERVICE_HEAP_END),
    ];
    let mut leaves = [false; layout::USER_LEAVES];
    let mut pages = 0;
    let mut index = 0;
    while index < ranges.len() {
        let (start, end) = ranges[index];
        pages += ((end - start) / PAGE) as usize;
        mark_leaves(&mut leaves, start, end);
        index += 1;
    }
    let (leaf_tables, upper_tables) = table_counts(&leaves);
    pages + leaf_tables + upper_tables + layout::KERNEL_STACK_PAGES
}
