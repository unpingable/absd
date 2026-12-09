//! Memory objects (feature `memory-object-experiment`, docs/MEMORY-OBJECTS.md):
//! the object and mapping-record tables and their frame accounting. No page
//! table is touched here; `vm.rs` writes the entries and the syscall layer
//! orders the two.
//!
//! Four roles are kept apart. The *creator* is a fact about the past. The
//! *custodian* is the one account charged for every data and index frame
//! now: the frame tags name it. *Authority holders* hold handles. *Users*
//! hold mapping records. No rule derives one from another; in particular
//! no lifetime or accounting rule reads `creator`, except the end rule of
//! an object whose declared scope is `Scope::Creator`.
//!
//! A mapping record ends without touching the object, its frames or any
//! other record. An object's frames are freed only when it ends, and it
//! ends only after every one of its records is `Revoked` or gone.

use crate::memory::{Frame, FrameAllocator, FrameOwner, PAGE_SIZE};
use crate::memory_object_abi::{
    MEM_MAPPINGS, MEM_MAPPINGS_PER_PROCESS, MEM_OBJECT_MAX_PAGES, MEM_OBJECTS, MEM_PROT_READ,
    MEM_PROT_WRITE,
};
pub use crate::process::Identity;

/// Data-frame addresses one index frame holds.
const INDEX_ENTRIES: usize = (PAGE_SIZE / 8) as usize;
const INDEX_FRAMES: usize = (MEM_OBJECT_MAX_PAGES as usize).div_ceil(INDEX_ENTRIES);

pub const PROT_READ: u8 = MEM_PROT_READ as u8;
pub const PROT_WRITE: u8 = MEM_PROT_WRITE as u8;
#[cfg(feature = "executable-memory-experiment")]
pub const PROT_EXEC: u8 = crate::executable_memory_abi::EXEC_PROT_EXEC as u8;

const NOBODY: Identity = Identity {
    pid: 0,
    incarnation: 0,
};

/// One issue of an object slot, as a handle carries it. `revoked` is set in
/// the handles of a holder a manager revoked: the handle still occupies its
/// slot and still counts on the object, and every use of it is stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryId {
    index: u16,
    generation: u32,
    revoked: bool,
}

impl MemoryId {
    pub const fn index(self) -> usize {
        self.index as usize
    }
    pub const fn generation(self) -> u32 {
        self.generation
    }
    /// The same issue with future use ended, for a revoked holder's table.
    pub const fn revoked(self) -> Self {
        Self {
            revoked: true,
            ..self
        }
    }
    pub const fn is_revoked(self) -> bool {
        self.revoked
    }
    /// Whether two handles name the same issue, revoked or not.
    pub const fn same_issue(self, other: Self) -> bool {
        self.index == other.index && self.generation == other.generation
    }
    /// An identifier that never resolves; only for handle-table tests.
    #[cfg(test)]
    pub const fn for_tests(index: u16) -> Self {
        Self {
            index,
            generation: u32::MAX,
            revoked: false,
        }
    }
}

/// What ends an object besides losing every handle and mapping. A declared
/// attribute of the object, fixed at creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Ends when its creator's process ends; custody cannot change. The
    /// only scope a syscall can ask for in Stage 1.
    Creator,
    /// Ends when its custodian's account ends; custody may change. No
    /// syscall creates one yet: it exists so the custody rules are written
    /// and tested for a custodian that is not the creator.
    Custodian,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectState {
    Free,
    Live,
    /// Mappings are being tombstoned; frames and custody remain charged.
    Revoking,
    /// Tombstones are complete but an ACK or return fence is outstanding.
    EndPending,
    /// Ended: frames freed, generation advanced. The slot waits for the
    /// last stale handle and the last revoked record.
    Dead,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingState {
    Free,
    Mapped,
    /// Future access through the record has ended; its range is tombstones
    /// until the mapper unmaps or exits.
    Revoked,
}

/// Why an object ended, for the kernel log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndReason {
    /// No handle and no mapping record was left.
    Unreferenced,
    /// The account charged for it ended.
    CustodianEnded,
    /// Its declared scope is creator and its creator ended.
    CreatorScope,
}

impl EndReason {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unreferenced => "unreferenced",
            Self::CustodianEnded => "custodian-ended",
            Self::CreatorScope => "creator-scope",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Zero or too many pages, a range outside the object, a bad protection.
    Invalid,
    /// No object slot, no mapping record, or the custodian cannot be charged.
    NoMemory,
    /// The handle names an ended object or a revoked holder.
    Stale,
    /// Beyond the record's maximum protection.
    Rights,
    /// Custody of a creator-scoped object cannot change.
    ScopeFixed,
    /// The object still has a mapped record, so its frames cannot be freed.
    StillMapped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Object {
    state: ObjectState,
    generation: u32,
    pages: u32,
    scope: Scope,
    creator: Identity,
    custodian: Identity,
    end_reason: EndReason,
    handles: u32,
    mappings: u32,
    writable_mappings: u32,
    #[cfg(feature = "executable-memory-experiment")]
    executable_mappings: u32,
    #[cfg(feature = "executable-memory-experiment")]
    write_sealed: bool,
    index_frames: [u64; INDEX_FRAMES],
}

impl Object {
    const EMPTY: Self = Self {
        state: ObjectState::Free,
        generation: 0,
        pages: 0,
        scope: Scope::Creator,
        creator: NOBODY,
        custodian: NOBODY,
        end_reason: EndReason::Unreferenced,
        handles: 0,
        mappings: 0,
        writable_mappings: 0,
        #[cfg(feature = "executable-memory-experiment")]
        executable_mappings: 0,
        #[cfg(feature = "executable-memory-experiment")]
        write_sealed: false,
        index_frames: [0; INDEX_FRAMES],
    };
    const fn index_count(pages: u32) -> usize {
        (pages as usize).div_ceil(INDEX_ENTRIES)
    }
    /// The generation its handles were issued under.
    const fn issued(&self) -> u32 {
        match self.state {
            ObjectState::Dead => self.generation.wrapping_sub(1),
            _ => self.generation,
        }
    }
}

/// One mapping of part of an object into one process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mapping {
    pub state: MappingState,
    object: u16,
    /// The generation the object was issued under when this was mapped.
    generation: u32,
    pub mapper: Identity,
    pub base: u64,
    pub first_page: u32,
    pub pages: u32,
    pub protection: u8,
    /// Fixed from the handle's rights at map time. Never rises.
    pub max_protection: u8,
}

impl Mapping {
    const EMPTY: Self = Self {
        state: MappingState::Free,
        object: 0,
        generation: 0,
        mapper: NOBODY,
        base: 0,
        first_page: 0,
        pages: 0,
        protection: 0,
        max_protection: 0,
    };
    pub const fn object_index(&self) -> usize {
        self.object as usize
    }
    pub const fn end(&self) -> u64 {
        self.base + self.pages as u64 * PAGE_SIZE
    }
}

/// What `info` reports about one object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Info {
    pub index: usize,
    pub generation: u32,
    pub state: ObjectState,
    pub pages: u32,
    pub scope: Scope,
    pub creator: Identity,
    pub custodian: Identity,
    pub handles: u32,
    pub mappings: u32,
    #[cfg(feature = "executable-memory-experiment")]
    pub write_sealed: bool,
    #[cfg(feature = "executable-memory-experiment")]
    pub writable_mappings: u32,
    #[cfg(feature = "executable-memory-experiment")]
    pub executable_mappings: u32,
}

/// An object that just ended, for the log line and the caller's bookkeeping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ended {
    pub index: usize,
    /// The generation its handles were issued under.
    pub generation: u32,
    pub reason: EndReason,
    pub custodian: Identity,
    pub frames: usize,
    pub handles: u32,
    pub mappings: u32,
}

/// Which records a revocation selects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Holders {
    /// Records of exactly this process.
    Only(Identity),
    /// Records of every process but this one.
    AllBut(Identity),
    /// Every record: the object is ending.
    Everyone,
}

pub struct MemoryObjects {
    objects: [Object; MEM_OBJECTS],
    mappings: [Mapping; MEM_MAPPINGS],
    /// Host tests only: the allocation of `create` that fails, counted from
    /// one, to exercise the rollback the preflight normally makes unreachable.
    #[cfg(test)]
    pub(crate) fail_allocation: usize,
}

impl Default for MemoryObjects {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryObjects {
    pub const fn new() -> Self {
        Self {
            objects: [Object::EMPTY; MEM_OBJECTS],
            mappings: [Mapping::EMPTY; MEM_MAPPINGS],
            #[cfg(test)]
            fail_allocation: 0,
        }
    }

    fn owner(custodian: Identity) -> FrameOwner {
        FrameOwner::SharedPage(custodian.pid as u32)
    }

    /// Creates a live object of `pages` zeroed frames, charged to `creator`
    /// as its first custodian, holding one handle reference. Nothing changes
    /// on refusal.
    ///
    /// # Safety
    /// Frames of `frames` are writable at their own addresses (the kernel
    /// identity map, or a host arena), and the caller serializes the tables.
    pub unsafe fn create(
        &mut self,
        frames: &mut FrameAllocator,
        creator: Identity,
        pages: u64,
        scope: Scope,
    ) -> Result<MemoryId, Error> {
        if pages == 0 || pages > MEM_OBJECT_MAX_PAGES || creator.pid == 0 {
            return Err(Error::Invalid);
        }
        let pages = pages as u32;
        let index = self
            .objects
            .iter()
            .position(|o| o.state == ObjectState::Free)
            .ok_or(Error::NoMemory)?;
        let owner = Self::owner(creator);
        let index_count = Object::index_count(pages);
        if !frames.can_allocate_pages(owner, pages as usize + index_count) {
            return Err(Error::NoMemory);
        }
        let mut object = Object {
            state: ObjectState::Live,
            pages,
            scope,
            creator,
            custodian: creator,
            handles: 1,
            ..self.objects[index]
        };
        object.index_frames = [0; INDEX_FRAMES];
        #[cfg(test)]
        let mut allocations = 0usize;
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut allocate = |frames: &mut FrameAllocator| {
            #[cfg(test)]
            {
                allocations += 1;
                if allocations == self.fail_allocation {
                    return None;
                }
            }
            let frame = frames.allocate(owner)?;
            unsafe {
                core::ptr::write_bytes(frame.start_address() as *mut u8, 0, PAGE_SIZE as usize)
            };
            Some(frame)
        };
        let mut taken = 0u32;
        let mut complete = true;
        'fill: for slot in 0..index_count {
            let Some(table) = allocate(frames) else {
                complete = false;
                break;
            };
            object.index_frames[slot] = table.start_address();
            while taken < pages && taken as usize / INDEX_ENTRIES == slot {
                let Some(frame) = allocate(frames) else {
                    complete = false;
                    break 'fill;
                };
                unsafe {
                    (table.start_address() as *mut u64)
                        .add(taken as usize % INDEX_ENTRIES)
                        .write_volatile(frame.start_address());
                }
                taken += 1;
            }
        }
        if !complete {
            object.pages = taken;
            unsafe { Self::free_frames(frames, &object) };
            return Err(Error::NoMemory);
        }
        self.objects[index] = object;
        Ok(MemoryId {
            index: index as u16,
            generation: object.generation,
            revoked: false,
        })
    }

    /// Frees every listed data frame and every index frame of `object` as
    /// its custodian's. Returns the count.
    unsafe fn free_frames(frames: &mut FrameAllocator, object: &Object) -> usize {
        let owner = Self::owner(object.custodian);
        let mut freed = 0;
        for page in 0..object.pages {
            let frame = unsafe { Self::listed(object, page) };
            if let Err(error) = frames.free(Frame(frame), owner) {
                panic!("memory object data frame {frame:#x}: {error:?}");
            }
            freed += 1;
        }
        for &table in object.index_frames.iter().filter(|&&t| t != 0) {
            if let Err(error) = frames.free(Frame(table), owner) {
                panic!("memory object index frame {table:#x}: {error:?}");
            }
            freed += 1;
        }
        freed
    }

    unsafe fn listed(object: &Object, page: u32) -> u64 {
        let table = object.index_frames[page as usize / INDEX_ENTRIES];
        unsafe {
            (table as *const u64)
                .add(page as usize % INDEX_ENTRIES)
                .read_volatile()
        }
    }

    /// The object a handle names, if the handle may still be used.
    pub fn resolve(&self, id: MemoryId) -> Result<usize, Error> {
        let object = self.objects.get(id.index()).ok_or(Error::Stale)?;
        if id.revoked || object.state != ObjectState::Live || object.generation != id.generation {
            return Err(Error::Stale);
        }
        Ok(id.index())
    }

    /// The object a read-only info call names, including quarantined ends.
    pub fn resolve_info(&self, id: MemoryId) -> Result<usize, Error> {
        let object = self.objects.get(id.index()).ok_or(Error::Stale)?;
        if id.revoked
            || !matches!(
                object.state,
                ObjectState::Live | ObjectState::Revoking | ObjectState::EndPending
            )
            || object.generation != id.generation
        {
            return Err(Error::Stale);
        }
        Ok(id.index())
    }

    /// Physical address of data frame `page` of live object `index`. This
    /// is the only source of a frame for a shared page-table entry.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn frame(&self, index: usize, page: u32) -> Option<u64> {
        let object = self.objects.get(index)?;
        (object.state == ObjectState::Live && page < object.pages)
            .then(|| unsafe { Self::listed(object, page) })
    }

    pub fn info(&self, index: usize) -> Option<Info> {
        let object = self.objects.get(index)?;
        (object.state != ObjectState::Free).then_some(Info {
            index,
            generation: object.generation,
            state: object.state,
            pages: object.pages,
            scope: object.scope,
            creator: object.creator,
            custodian: object.custodian,
            handles: object.handles,
            mappings: object.mappings,
            #[cfg(feature = "executable-memory-experiment")]
            write_sealed: object.write_sealed,
            #[cfg(feature = "executable-memory-experiment")]
            writable_mappings: object.writable_mappings,
            #[cfg(feature = "executable-memory-experiment")]
            executable_mappings: object.executable_mappings,
        })
    }

    /// A second handle now names this issue (duplicate, spawn copy).
    pub fn retain_handle(&mut self, id: MemoryId) {
        let object = &mut self.objects[id.index()];
        assert!(object.state != ObjectState::Free && object.issued() == id.generation);
        object.handles += 1;
    }

    /// A handle naming this issue is gone. Ends a live object that now has
    /// no handle and no record; releases the slot of a dead one.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn release_handle(
        &mut self,
        frames: &mut FrameAllocator,
        id: MemoryId,
    ) -> Option<Ended> {
        let object = &mut self.objects[id.index()];
        assert!(object.state != ObjectState::Free && object.issued() == id.generation);
        object.handles = object.handles.checked_sub(1).expect("memory handle count");
        unsafe { self.settle(frames, id.index()) }
    }

    /// Applies end rule (c) and the slot-release rule after a count fell.
    unsafe fn settle(&mut self, frames: &mut FrameAllocator, index: usize) -> Option<Ended> {
        let object = self.objects[index];
        if object.handles != 0 || object.mappings != 0 {
            return None;
        }
        let ended = match object.state {
            ObjectState::Live => Some(
                unsafe { self.end(frames, index, EndReason::Unreferenced) }.expect("no records"),
            ),
            _ => None,
        };
        let object = &mut self.objects[index];
        if object.state == ObjectState::Dead && object.handles == 0 && object.mappings == 0 {
            let generation = object.generation.wrapping_add(1);
            *object = Object {
                generation,
                ..Object::EMPTY
            };
        }
        ended
    }

    /// Ends a live object immediately. The Stage 1 caller has already proved
    /// the single-CPU fence and turned every mapped record into a tombstone.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn end(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
        reason: EndReason,
    ) -> Result<Ended, Error> {
        if self.objects[index].state != ObjectState::Live {
            return Err(Error::Stale);
        }
        self.objects[index].end_reason = reason;
        unsafe { self.finish_end(frames, index) }
    }

    pub fn begin_revoking(&mut self, index: usize, reason: EndReason) -> Result<(), Error> {
        let object = &mut self.objects[index];
        if object.state != ObjectState::Live {
            return Err(Error::Stale);
        }
        object.state = ObjectState::Revoking;
        object.end_reason = reason;
        Ok(())
    }

    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn mark_end_pending(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
    ) -> Result<(), Error> {
        let object = &self.objects[index];
        if object.state != ObjectState::Revoking {
            return Err(Error::Stale);
        }
        if self
            .mappings
            .iter()
            .any(|mapping| mapping.state == MappingState::Mapped && mapping.object_index() == index)
        {
            return Err(Error::StillMapped);
        }
        if cfg!(absd_mutant_runtime_free_before_discharge) {
            unsafe { Self::free_frames(frames, object) };
        }
        self.objects[index].state = ObjectState::EndPending;
        Ok(())
    }

    /// Completes an end-pending object exactly once after the caller has
    /// discharged every translation and return obligation.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn complete_end(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
    ) -> Result<Ended, Error> {
        if self.objects[index].state != ObjectState::EndPending {
            return Err(Error::Stale);
        }
        unsafe { self.finish_end(frames, index) }
    }

    unsafe fn finish_end(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
    ) -> Result<Ended, Error> {
        let object = self.objects[index];
        if self.mappings.iter().any(|m| {
            m.state == MappingState::Mapped
                && m.object_index() == index
                && m.generation == object.generation
        }) {
            return Err(Error::StillMapped);
        }
        let freed = unsafe { Self::free_frames(frames, &object) };
        let ended = Ended {
            index,
            generation: object.generation,
            reason: object.end_reason,
            custodian: object.custodian,
            frames: freed,
            handles: object.handles,
            mappings: object.mappings,
        };
        let object = &mut self.objects[index];
        object.state = ObjectState::Dead;
        object.generation = object.generation.wrapping_add(1);
        object.index_frames = [0; INDEX_FRAMES];
        object.writable_mappings = 0;
        #[cfg(feature = "executable-memory-experiment")]
        {
            object.executable_mappings = 0;
            object.write_sealed = false;
        }
        if object.handles == 0 && object.mappings == 0 {
            let generation = object.generation.wrapping_add(1);
            *object = Object {
                generation,
                ..Object::EMPTY
            };
        }
        Ok(ended)
    }

    /// Records of `mapper`, mapped or revoked.
    pub fn records_of(&self, mapper: Identity) -> usize {
        self.mappings
            .iter()
            .filter(|m| m.state != MappingState::Free && m.mapper == mapper)
            .count()
    }

    /// Whether `mapper` could be given one more record of object `index`
    /// covering `[first_page, first_page + pages)` with `protection` inside
    /// `max_protection`. Checked before any page-table entry is written.
    pub fn can_map(
        &self,
        index: usize,
        mapper: Identity,
        first_page: u64,
        pages: u64,
        protection: u8,
        max_protection: u8,
    ) -> Result<(), Error> {
        let object = &self.objects[index];
        if object.state != ObjectState::Live {
            return Err(Error::Stale);
        }
        if !valid_protection(protection) || !valid_protection(max_protection) {
            return Err(Error::Invalid);
        }
        if protection & !max_protection != 0 {
            return Err(Error::Rights);
        }
        #[cfg(feature = "executable-memory-experiment")]
        {
            let write = max_protection & PROT_WRITE != 0;
            let execute = max_protection & PROT_EXEC != 0;
            if write && execute {
                return Err(Error::Invalid);
            }
            if write
                && (object.write_sealed || object.executable_mappings != 0)
                && !cfg!(absd_mutant_exec_alias)
            {
                return Err(Error::Rights);
            }
            if execute
                && (!object.write_sealed || object.writable_mappings != 0)
                && !cfg!(absd_mutant_exec_alias)
            {
                return Err(Error::Rights);
            }
        }
        let end = first_page.checked_add(pages).ok_or(Error::Invalid)?;
        if pages == 0 || end > u64::from(object.pages) {
            return Err(Error::Invalid);
        }
        if self.records_of(mapper) >= MEM_MAPPINGS_PER_PROCESS
            || !self.mappings.iter().any(|m| m.state == MappingState::Free)
        {
            return Err(Error::NoMemory);
        }
        Ok(())
    }

    /// Adds the record for entries the caller has just written. Every check
    /// is `can_map`'s, repeated so a record cannot exist without them.
    #[allow(clippy::too_many_arguments)]
    pub fn add_mapping(
        &mut self,
        index: usize,
        mapper: Identity,
        base: u64,
        first_page: u64,
        pages: u64,
        protection: u8,
        max_protection: u8,
    ) -> Result<usize, Error> {
        self.can_map(index, mapper, first_page, pages, protection, max_protection)?;
        let record = self
            .mappings
            .iter()
            .position(|m| m.state == MappingState::Free)
            .ok_or(Error::NoMemory)?;
        let object = &mut self.objects[index];
        self.mappings[record] = Mapping {
            state: MappingState::Mapped,
            object: index as u16,
            generation: object.generation,
            mapper,
            base,
            first_page: first_page as u32,
            pages: pages as u32,
            protection,
            max_protection,
        };
        object.mappings += 1;
        object.writable_mappings += u32::from(max_protection & PROT_WRITE != 0);
        #[cfg(feature = "executable-memory-experiment")]
        {
            object.executable_mappings += u32::from(max_protection & PROT_EXEC != 0);
        }
        Ok(record)
    }

    pub fn mapping(&self, record: usize) -> Option<Mapping> {
        let mapping = *self.mappings.get(record)?;
        (mapping.state != MappingState::Free).then_some(mapping)
    }

    /// The record of `mapper` that is exactly `[base, base + pages)`.
    pub fn find(&self, mapper: Identity, base: u64, pages: u64) -> Option<usize> {
        self.mappings.iter().position(|m| {
            m.state != MappingState::Free
                && m.mapper == mapper
                && m.base == base
                && u64::from(m.pages) == pages
        })
    }

    /// The `nth` record of the object issue `id` names, in table order.
    pub fn nth_mapping(&self, id: MemoryId, nth: u64) -> Option<Mapping> {
        self.mappings
            .iter()
            .filter(|m| {
                m.state != MappingState::Free
                    && m.object_index() == id.index()
                    && m.generation == id.generation
            })
            .nth(usize::try_from(nth).ok()?)
            .copied()
    }

    /// Whether a mapped record may take `protection`, including object-wide
    /// alias rules. No table or page entry changes here.
    pub fn can_set_protection(&self, record: usize, protection: u8) -> Result<(), Error> {
        let mapping = self.mappings[record];
        if mapping.state != MappingState::Mapped || !valid_protection(protection) {
            return Err(Error::Invalid);
        }
        if protection & !mapping.max_protection != 0 && !cfg!(absd_mutant_memobj_protect_any) {
            return Err(Error::Rights);
        }
        #[cfg(feature = "executable-memory-experiment")]
        {
            let object = &self.objects[mapping.object_index()];
            let write = mapping.max_protection & PROT_WRITE != 0;
            let execute = mapping.max_protection & PROT_EXEC != 0;
            if write && execute {
                return Err(Error::Invalid);
            }
            if write && (object.write_sealed || object.executable_mappings != 0) {
                return Err(Error::Rights);
            }
            if execute && (!object.write_sealed || object.writable_mappings != 0) {
                return Err(Error::Rights);
            }
        }
        Ok(())
    }

    /// Changes what a mapped record currently allows, within its maximum.
    /// Touches no frame and no other record. The caller rewrites the entries.
    pub fn set_protection(&mut self, record: usize, protection: u8) -> Result<(), Error> {
        self.can_set_protection(record, protection)?;
        self.mappings[record].protection = protection;
        Ok(())
    }

    /// Plain one-way write seal, admitted only when no record can write.
    #[cfg(feature = "executable-memory-experiment")]
    pub fn seal_write(&mut self, index: usize) -> Result<(), Error> {
        let object = &mut self.objects[index];
        if object.state != ObjectState::Live {
            return Err(Error::Stale);
        }
        if object.writable_mappings != 0 && !cfg!(absd_mutant_exec_seal_leaves_writer) {
            return Err(Error::StillMapped);
        }
        object.write_sealed = true;
        Ok(())
    }

    /// Converts every write-capable record to read/RX-capable after the
    /// caller rewrote and fenced every alias. Publishing this is one table
    /// step: no record remains a writer when the seal becomes visible.
    #[cfg(feature = "executable-memory-experiment")]
    pub fn convert_writers_for_exec(&mut self, index: usize) -> Result<(), Error> {
        if self.objects[index].state != ObjectState::Live {
            return Err(Error::Stale);
        }
        let generation = self.objects[index].generation;
        for mapping in &mut self.mappings {
            if mapping.state == MappingState::Mapped
                && mapping.object_index() == index
                && mapping.generation == generation
                && mapping.max_protection & PROT_WRITE != 0
            {
                mapping.protection &= !PROT_WRITE;
                mapping.max_protection = (mapping.max_protection & !PROT_WRITE) | PROT_EXEC;
            }
        }
        let object = &mut self.objects[index];
        object.writable_mappings = 0;
        object.executable_mappings = self
            .mappings
            .iter()
            .filter(|mapping| {
                mapping.state == MappingState::Mapped
                    && mapping.object_index() == index
                    && mapping.generation == generation
                    && mapping.max_protection & PROT_EXEC != 0
            })
            .count() as u32;
        object.write_sealed = true;
        Ok(())
    }

    /// The next `Mapped` record of object `index` that `holders` selects,
    /// at or after `from`. The caller replaces its entries with tombstones,
    /// completes the translation fence, and only then calls `mark_revoked`.
    pub fn next_revocable(&self, index: usize, holders: Holders, from: usize) -> Option<usize> {
        let generation = self.objects[index].generation;
        (from..MEM_MAPPINGS).find(|&record| {
            let m = &self.mappings[record];
            m.state == MappingState::Mapped
                && m.object_index() == index
                && m.generation == generation
                && (cfg!(absd_mutant_memobj_revoke_by_object)
                    || match holders {
                        Holders::Only(who) => m.mapper == who,
                        Holders::AllBut(who) => m.mapper != who,
                        Holders::Everyone => true,
                    })
        })
    }

    /// Records that no entry of `record` is present any more. The record
    /// stays, as the tombstone's owner, until its mapper unmaps or exits.
    pub fn mark_revoked(&mut self, record: usize) {
        let mapping = &mut self.mappings[record];
        assert_eq!(mapping.state, MappingState::Mapped);
        mapping.state = MappingState::Revoked;
        mapping.protection = 0;
        let object = &mut self.objects[mapping.object as usize];
        if mapping.max_protection & PROT_WRITE != 0
            && matches!(object.state, ObjectState::Live | ObjectState::Revoking)
        {
            object.writable_mappings -= 1;
        }
        #[cfg(feature = "executable-memory-experiment")]
        if mapping.max_protection & PROT_EXEC != 0
            && matches!(object.state, ObjectState::Live | ObjectState::Revoking)
        {
            object.executable_mappings -= 1;
        }
    }

    /// Frees a record whose entries the caller has cleared (or whose address
    /// space is being destroyed). Frees no frame of a live, referenced object.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn remove_mapping(
        &mut self,
        frames: &mut FrameAllocator,
        record: usize,
    ) -> Option<Ended> {
        let mapping = self.mappings[record];
        assert!(mapping.state != MappingState::Free);
        self.mappings[record] = Mapping::EMPTY;
        let index = mapping.object_index();
        let object = &mut self.objects[index];
        object.mappings = object.mappings.checked_sub(1).expect("mapping count");
        if mapping.state == MappingState::Mapped
            && mapping.max_protection & PROT_WRITE != 0
            && matches!(object.state, ObjectState::Live | ObjectState::Revoking)
        {
            object.writable_mappings -= 1;
        }
        #[cfg(feature = "executable-memory-experiment")]
        if mapping.state == MappingState::Mapped
            && mapping.max_protection & PROT_EXEC != 0
            && matches!(object.state, ObjectState::Live | ObjectState::Revoking)
        {
            object.executable_mappings -= 1;
        }
        unsafe { self.settle(frames, index) }
    }

    /// Ends future access through every `Mapped` record of object `index`
    /// that `holders` selects. For each, `tombstone` replaces the entries
    /// and completes the translation fence before the record says revoked,
    /// so no record runs ahead of the page tables. Returns how many.
    pub fn revoke(
        &mut self,
        index: usize,
        holders: Holders,
        mut tombstone: impl FnMut(&Mapping),
    ) -> usize {
        let mut revoked = 0;
        let mut from = 0;
        while let Some(record) = self.next_revocable(index, holders, from) {
            tombstone(&self.mappings[record]);
            self.mark_revoked(record);
            revoked += 1;
            from = record + 1;
        }
        revoked
    }

    /// Revokes every remaining record of a live object, then ends it.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn revoke_all_and_end(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
        reason: EndReason,
        tombstone: impl FnMut(&Mapping),
    ) -> Ended {
        self.revoke(index, Holders::Everyone, tombstone);
        unsafe { self.end(frames, index, reason) }.expect("live object with no mapped record")
    }

    /// What the end of process `party` does to memory objects, before its
    /// address space is destroyed. First the objects in its custody end
    /// (rule a), then the creator-scoped objects it created (rule b): two
    /// loops, because the sets differ once custody can move. Then its own
    /// mapping records go; that frees no frame of an object someone else
    /// still references. Afterwards `party` is custodian of nothing and has
    /// no record.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn process_exit(
        &mut self,
        frames: &mut FrameAllocator,
        party: Identity,
        mut tombstone: impl FnMut(&Mapping),
        mut ended: impl FnMut(Ended),
    ) {
        while let Some(index) = self.next_in_custody_of(party) {
            ended(unsafe {
                self.revoke_all_and_end(frames, index, EndReason::CustodianEnded, &mut tombstone)
            });
        }
        while let Some(index) = self.next_creator_scoped(party) {
            ended(unsafe {
                self.revoke_all_and_end(frames, index, EndReason::CreatorScope, &mut tombstone)
            });
        }
        while let Some(record) = self.any_record_of(party) {
            if let Some(end) = unsafe { self.remove_mapping(frames, record) } {
                ended(end);
            }
        }
    }

    /// Any record of `mapper`, for process teardown.
    pub fn any_record_of(&self, mapper: Identity) -> Option<usize> {
        self.mappings
            .iter()
            .position(|m| m.state != MappingState::Free && m.mapper == mapper)
    }

    /// End rule (a): a live object whose custodian is `party`.
    pub fn next_in_custody_of(&self, party: Identity) -> Option<usize> {
        self.objects.iter().position(|o| {
            o.state == ObjectState::Live
                && if cfg!(absd_mutant_memobj_exit_by_creator) {
                    o.creator == party
                } else {
                    o.custodian == party
                }
        })
    }

    /// End rule (b): a live object whose declared scope is creator and
    /// whose creator is `party`. In Stage 1 this selects what rule (a) does;
    /// nothing may rely on that.
    pub fn next_creator_scoped(&self, party: Identity) -> Option<usize> {
        self.objects.iter().position(|o| {
            o.state == ObjectState::Live
                && o.creator == party
                && (o.scope == Scope::Creator || cfg!(absd_mutant_memobj_exit_by_creator))
        })
    }

    /// The next object whose acknowledged teardown belongs to `party`.
    pub fn next_exit_object(&self, party: Identity) -> Option<(usize, EndReason)> {
        let pending = |object: &Object| {
            matches!(
                object.state,
                ObjectState::Live | ObjectState::Revoking | ObjectState::EndPending
            )
        };
        if let Some(index) = self
            .objects
            .iter()
            .position(|object| pending(object) && object.custodian == party)
        {
            return Some((index, EndReason::CustodianEnded));
        }
        self.objects
            .iter()
            .position(|object| {
                pending(object) && object.creator == party && object.scope == Scope::Creator
            })
            .map(|index| (index, EndReason::CreatorScope))
    }

    /// Kernel-internal custody change; no syscall reaches it in Stage 1.
    /// The new custodian's admission is checked for the whole object before
    /// any tag changes; then every data and index frame is retagged and both
    /// accounts adjusted in one allocator step. Handles, rights, records and
    /// page-table entries are untouched.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn set_custodian(
        &mut self,
        frames: &mut FrameAllocator,
        index: usize,
        new: Identity,
    ) -> Result<(), Error> {
        let object = self.objects[index];
        if object.state != ObjectState::Live {
            return Err(Error::Stale);
        }
        if object.scope == Scope::Creator {
            return Err(Error::ScopeFixed);
        }
        if new.pid == 0 {
            return Err(Error::Invalid);
        }
        let data = object.pages as usize;
        let count = data + Object::index_count(object.pages);
        let (old, to) = (object.custodian.pid as u32, new.pid as u32);
        if !frames.can_recharge_shared(old, to, count) {
            return Err(Error::NoMemory);
        }
        frames
            .recharge_shared(count, old, to, |i| {
                Frame(if i < data {
                    unsafe { Self::listed(&object, i as u32) }
                } else {
                    object.index_frames[i - data]
                })
            })
            .map_err(|_| Error::NoMemory)?;
        self.objects[index].custodian = new;
        Ok(())
    }

    /// Object records in use (live or dead) and mapping records in use.
    pub fn counts(&self) -> (usize, usize) {
        (
            self.objects
                .iter()
                .filter(|o| o.state != ObjectState::Free)
                .count(),
            self.mappings
                .iter()
                .filter(|m| m.state != MappingState::Free)
                .count(),
        )
    }

    /// Checks the accounting invariants the tables and the allocator can
    /// decide between them (design A1 to A3, A6 for records). `handles(i)`
    /// is the caller's independent count of handles naming object slot `i`.
    ///
    /// # Safety
    /// As for `create`.
    pub unsafe fn audit(
        &self,
        frames: &FrameAllocator,
        handles: impl Fn(usize) -> u32,
    ) -> Result<(), &'static str> {
        use crate::memory::FrameState;
        let mut listed = 0usize;
        for (index, object) in self.objects.iter().enumerate() {
            let records = self
                .mappings
                .iter()
                .filter(|m| m.state != MappingState::Free && m.object_index() == index)
                .count() as u32;
            if object.state == ObjectState::Free {
                if records != 0 || object.handles != 0 || object.mappings != 0 {
                    return Err("free object slot is referenced");
                }
                continue;
            }
            if object.mappings != records {
                return Err("mapping count differs from records");
            }
            if object.handles != handles(index) {
                return Err("handle count differs from handle tables");
            }
            if object.handles == 0
                && object.mappings == 0
                && !matches!(
                    object.state,
                    ObjectState::Revoking | ObjectState::EndPending
                )
            {
                return Err("unreferenced object record retained");
            }
            if object.state == ObjectState::Dead {
                if object.index_frames.iter().any(|&t| t != 0) {
                    return Err("dead object lists frames");
                }
                if self
                    .mappings
                    .iter()
                    .any(|m| m.state == MappingState::Mapped && m.object_index() == index)
                {
                    return Err("dead object has a mapped record");
                }
                continue;
            }
            let owner = FrameState::Allocated(Self::owner(object.custodian));
            let tables = Object::index_count(object.pages);
            for (slot, &table) in object.index_frames.iter().enumerate() {
                if (slot < tables) != (table != 0) {
                    return Err("index frame list does not match size");
                }
                if table != 0 && frames.state(Frame(table)) != owner {
                    return Err("index frame not charged to the custodian");
                }
            }
            for page in 0..object.pages {
                let frame = unsafe { Self::listed(object, page) };
                if frames.state(Frame(frame)) != owner {
                    return Err("data frame not charged to the custodian");
                }
            }
            listed += object.pages as usize + tables;
            let writable = self
                .mappings
                .iter()
                .filter(|m| {
                    m.state == MappingState::Mapped
                        && m.object_index() == index
                        && m.max_protection & PROT_WRITE != 0
                })
                .count() as u32;
            if writable != object.writable_mappings {
                return Err("writable mapping count differs");
            }
            #[cfg(feature = "executable-memory-experiment")]
            {
                let executable = self
                    .mappings
                    .iter()
                    .filter(|m| {
                        m.state == MappingState::Mapped
                            && m.object_index() == index
                            && m.max_protection & PROT_EXEC != 0
                    })
                    .count() as u32;
                if executable != object.executable_mappings {
                    return Err("executable mapping count differs");
                }
                if object.write_sealed && writable != 0 {
                    return Err("write-sealed object has a writer");
                }
                if writable != 0 && executable != 0 {
                    return Err("object has write and execute aliases");
                }
            }
        }
        for mapping in self
            .mappings
            .iter()
            .filter(|m| m.state != MappingState::Free)
        {
            let object = &self.objects[mapping.object_index()];
            if object.state == ObjectState::Free || object.issued() != mapping.generation {
                return Err("record names no object issue");
            }
            if mapping.protection & !mapping.max_protection != 0 {
                return Err("record protection exceeds its maximum");
            }
            #[cfg(feature = "executable-memory-experiment")]
            if mapping.max_protection & (PROT_WRITE | PROT_EXEC) == (PROT_WRITE | PROT_EXEC) {
                return Err("record maximum is RWX");
            }
            if mapping.state == MappingState::Mapped
                && (!matches!(object.state, ObjectState::Live | ObjectState::Revoking)
                    || mapping.first_page + mapping.pages > object.pages)
            {
                return Err("mapped record outside a live object");
            }
        }
        // Every shared tag is one listed frame: with distinct frames per
        // list (the allocator never issues a frame twice) equality of the
        // totals means no frame is listed twice or by two objects.
        if listed != frames.shared_frames() {
            return Err("shared frame tags differ from listed frames");
        }
        Ok(())
    }

    /// Frames (data and index) charged to `pid` through objects in its
    /// custody, for comparison with `frames_owned_by`.
    pub fn frames_in_custody_of(&self, pid: u64) -> usize {
        self.objects
            .iter()
            .filter(|o| {
                matches!(
                    o.state,
                    ObjectState::Live | ObjectState::Revoking | ObjectState::EndPending
                ) && o.custodian.pid == pid
            })
            .map(|o| o.pages as usize + Object::index_count(o.pages))
            .sum()
    }
}

/// None, read, read+write, or (with explicit authority) read+execute.
/// Write without read, execute without read, and RWX are never valid.
pub const fn valid_protection(protection: u8) -> bool {
    if matches!(protection, 0 | PROT_READ) || protection == PROT_READ | PROT_WRITE {
        return true;
    }
    #[cfg(feature = "executable-memory-experiment")]
    if protection == PROT_READ | PROT_EXEC {
        return true;
    }
    false
}

#[cfg(test)]
#[path = "memory_object_tests.rs"]
pub(crate) mod tests;
