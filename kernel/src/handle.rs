//! Per-process handle tables: the first ABSD-native object model.
//!
//! A handle is an opaque 64-bit value that only means something to the
//! process that owns the table it came from. The low byte is a slot index;
//! the rest is a tag unique to that issue of the slot, so a stale handle
//! (closed, or reaped) and a handle guessed from another process both fail
//! lookup. Rights are fixed at issue time and checked on every use.

use crate::object::{CellId, PipeId};

/// The exact GPT range a block identity is bound to (`maintenance_target`).
/// Defined here, beside the handle object that carries it, so the handle
/// table stands alone: host fixtures compile `handle.rs` with `object.rs`
/// and nothing else of the kernel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartitionRange {
    pub device_sectors: u64,
    pub first_lba: u64,
    pub sectors: u64,
    pub disk_guid: [u8; 16],
    pub partition_guid: [u8; 16],
}

/// Which block device a handle names: the ordinary device of this boot, or
/// one read-only maintenance target with its generation and range. The
/// registry that resolves it is `maintenance_target`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockId {
    Ram {
        boot_generation: u64,
    },
    MaintenanceTarget {
        boot_generation: u64,
        target_generation: u64,
        range: PartitionRange,
    },
}

impl BlockId {
    pub const RAM: Self = Self::Ram { boot_generation: 1 };
}

pub const MAX_HANDLES: usize = absd_abi::syscall::MAX_PROCESS_HANDLES;
/// The admitted FSD role uses the same table with a smaller sticky ceiling.
pub const MAX_FSD_ISSUER_HANDLES: usize = 112;
const _: () = assert!(MAX_FSD_ISSUER_HANDLES <= MAX_HANDLES);
const INDEX_BITS: u32 = 8;
const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;
const NONCOPYABLE: u64 = 1 << 54;
const _: () = assert!(MAX_HANDLES <= 1 << INDEX_BITS);

/// A handle's rights. The wire carries a rights word as `u64`; the only
/// conversion into this type is [`rights_from_wire`], which refuses every
/// undefined bit, so no narrowing cast of a wire word exists.
pub type Rights = u32;

/// A wire constant as [`Rights`]; a constant that does not fit fails the build.
const fn defined(wire: u64) -> Rights {
    assert!(wire <= Rights::MAX as u64);
    wire as Rights
}

pub const RIGHT_WRITE: Rights = defined(crate::syscall::RIGHT_WRITE);
pub const RIGHT_WAIT: Rights = defined(crate::syscall::RIGHT_WAIT);
pub const RIGHT_READ: Rights = defined(crate::syscall::RIGHT_READ);
pub const RIGHT_KILL: Rights = defined(crate::syscall::RIGHT_KILL);
pub const RIGHT_FOREIGN: Rights = defined(crate::syscall::RIGHT_FOREIGN);
pub const RIGHT_SUPERVISE_MEMORY: Rights =
    defined(absd_abi::declared_image::RIGHT_SUPERVISE_MEMORY);
pub const RIGHT_SUPERVISE_REGIONS: Rights =
    defined(absd_abi::declared_image::RIGHT_SUPERVISE_REGIONS);
pub const RIGHT_SUPERVISE_TP: Rights = defined(absd_abi::declared_image::RIGHT_SUPERVISE_TP);
/// Allocated for memory-object delegation; other kinds do not admit it.
pub const RIGHT_GRANT: Rights = defined(crate::syscall::RIGHT_GRANT);
/// Allocated, without semantics: no object's `valid_rights` admits it.
pub const RIGHT_EXECUTE_MEMORY: Rights = defined(crate::syscall::RIGHT_EXECUTE_MEMORY);
pub const ALL_RIGHTS: Rights = RIGHT_WRITE
    | RIGHT_WAIT
    | RIGHT_READ
    | RIGHT_KILL
    | RIGHT_FOREIGN
    | RIGHT_SUPERVISE_MEMORY
    | RIGHT_SUPERVISE_REGIONS
    | RIGHT_SUPERVISE_TP
    | RIGHT_GRANT
    | RIGHT_EXECUTE_MEMORY;
/// Rights that `duplicate` never issues and spawn never carries, except
/// GRANT for memory handles only. A holder keeps the others where the kernel
/// put them. A lane that gives one a propagation rule removes it here.
pub const NONPROPAGATING_RIGHTS: Rights = RIGHT_SUPERVISE_MEMORY
    | RIGHT_SUPERVISE_REGIONS
    | RIGHT_SUPERVISE_TP
    | RIGHT_GRANT
    | RIGHT_EXECUTE_MEMORY;
// The authority trace stores and frames each rights field in 16 bits
// (`authority_trace::traced`, `pack_rights`). Allocating bit 16 needs a
// new entry and frame layout first.
const _: () = assert!(ALL_RIGHTS <= 0xffff);

/// The single entry for a rights word from user memory or a syscall
/// register: any bit outside [`ALL_RIGHTS`] is refused, never dropped.
pub const fn rights_from_wire(word: u64) -> Result<Rights, HandleError> {
    if word & !(ALL_RIGHTS as u64) != 0 {
        return Err(HandleError::Rights);
    }
    Ok(word as Rights)
}

/// Map for reading, map for writing (with read), manage, grant.
#[cfg(feature = "memory-object-experiment")]
pub const MEMORY_RIGHTS: Rights = RIGHT_READ | RIGHT_WRITE | RIGHT_KILL | RIGHT_GRANT;

/// The kernel object a handle refers to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Object {
    None,
    /// The process-local serial output endpoint.
    Console,
    /// Experimental read-only kernel diagnostics, independent of terminal I/O.
    Diagnostics,
    /// Boot-local civil clock adjustment; granted only to the trusted time owner.
    Clock,
    /// Exact FSD issuer generation; init installs it in that child only.
    FsdEscrowIssuer(crate::fsd_escrow::IssuerIdentity),
    /// Process-local admin or explicitly enrolled claim-only view.
    KeyboardControl(crate::keyboard_control::Control),
    /// A nontransferable event lease, including full owner and generation.
    KeyboardRead(crate::keyboard::Lease),
    /// A child process, by PID.
    Process(u64),
    /// A versioned cell in the kernel object table.
    Cell(CellId),
    /// A bounded byte stream in the kernel object table.
    Pipe(PipeId),
    /// One device-bound block identity, addressed by partition-relative sector.
    Block(BlockId),
    /// The one probed network interface: whole Ethernet frames.
    Nic,
    /// The machine itself: the authority to end or restart it. The kernel
    /// issues one handle to init at boot and none to anything else.
    Machine,
    #[cfg(feature = "native-pcm-experiment")]
    Playback,
    #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
    Display(u64),
    /// Delegable ability to reserve the physical display for a foreground job.
    #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
    DisplayPermit,
    /// Unique nontransferable controller of one display reservation.
    #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
    DisplayController(u64),
    /// The #218 user-space device owner's function and its generation.
    #[cfg(feature = "udev-experiment")]
    Udev(u32),
    /// One issue of a memory object (docs/MEMORY-OBJECTS.md). The handle is
    /// authority to map, manage and grant; it is not the mapping and holds
    /// no frame.
    #[cfg(feature = "memory-object-experiment")]
    Memory(crate::memory_object::MemoryId),
}

impl Object {
    /// Process genealogy and keyboard authority are local to their owner.
    /// Rights-zero copies remain copies and are refused at every spawn route.
    pub const fn transferable(self) -> bool {
        !matches!(
            self,
            Self::Process(_)
                | Self::KeyboardControl(_)
                | Self::KeyboardRead(_)
                | Self::FsdEscrowIssuer(_)
        ) && !self.is_udev()
            && !self.display_controller()
    }
    const fn display_controller(self) -> bool {
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        if matches!(self, Self::DisplayController(_)) {
            return true;
        }
        false
    }

    const fn is_udev(self) -> bool {
        #[cfg(feature = "udev-experiment")]
        if matches!(self, Self::Udev(_)) {
            return true;
        }
        false
    }
    /// Rights have object-local meaning. Reject impossible combinations at
    /// the single handle-issue boundary rather than trusting every caller.
    pub const fn valid_rights(self) -> Rights {
        match self {
            Self::None => 0,
            Self::Diagnostics => RIGHT_READ,
            Self::Clock | Self::FsdEscrowIssuer(_) => RIGHT_WRITE,
            Self::KeyboardControl(crate::keyboard_control::Control::Admin { .. }) => RIGHT_WRITE,
            Self::KeyboardControl(crate::keyboard_control::Control::Claim(_))
            | Self::KeyboardRead(_) => RIGHT_READ,
            #[cfg(feature = "native-pcm-experiment")]
            Self::Playback => RIGHT_READ | RIGHT_WRITE,
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Self::Display(_) => RIGHT_READ | RIGHT_WRITE,
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Self::DisplayPermit | Self::DisplayController(_) => RIGHT_WRITE,
            #[cfg(feature = "udev-experiment")]
            Self::Udev(_) => RIGHT_READ | RIGHT_WRITE,
            #[cfg(feature = "memory-object-experiment")]
            Self::Memory(_) => MEMORY_RIGHTS,
            Self::Console | Self::Cell(_) | Self::Pipe(_) | Self::Block(_) | Self::Nic => {
                RIGHT_READ | RIGHT_WRITE
            }
            Self::Process(_) => {
                RIGHT_WAIT
                    | RIGHT_KILL
                    | RIGHT_FOREIGN
                    | RIGHT_SUPERVISE_MEMORY
                    | RIGHT_SUPERVISE_REGIONS
                    | RIGHT_SUPERVISE_TP
            }
            // Stop now (the kill bit), restart at the end of the boot (the
            // write bit), and reset now without accounting (the wait bit):
            // `MACHINE_RIGHT_STOP`, `MACHINE_RIGHT_RESTART`,
            // `MACHINE_RIGHT_RECOVER`.
            Self::Machine => RIGHT_KILL | RIGHT_WRITE | RIGHT_WAIT,
        }
    }
}

/// A handle duplicated into a child at spawn, with the rights it carries.
/// With `as_console` it replaces the child's console (slot 0) so the
/// program's ordinary output flows into it; otherwise it arrives in `RSI`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transfer {
    pub object: Object,
    pub rights: Rights,
    pub as_console: bool,
    pub source_handle: u64,
}

impl Transfer {
    pub const EMPTY: Self = Self {
        object: Object::None,
        rights: 0,
        as_console: false,
        source_handle: 0,
    };
}

/// The non-handle result of validating one spawn copy vector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpawnCopy {
    pub handle_count: usize,
    pub execute_memory: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Handle {
    pub object: Object,
    pub rights: Rights,
    tag: u64,
    /// The authority trace recorded a delegation or attenuation issuing
    /// this handle, so its end must be recorded even after that event is
    /// overwritten (`authority_trace::EDGE_EVICTED`).
    traced: bool,
}

impl Handle {
    const EMPTY: Self = Self {
        object: Object::None,
        rights: 0,
        tag: 0,
        traced: false,
    };
    /// Whether an authority-trace edge was recorded for this handle.
    pub const fn traced(&self) -> bool {
        self.traced
    }
    pub const fn noncopyable(&self) -> bool {
        self.tag & NONCOPYABLE != 0
    }
    /// Every bit of `rights` must be held; a handle of the right kind that
    /// lacks a right is a distinct failure from a handle of the wrong kind.
    pub const fn require(&self, rights: Rights) -> Result<(), HandleError> {
        #[cfg(absd_mutant_no_rights_check)]
        {
            let _ = rights;
            return Ok(());
        }
        #[cfg(not(absd_mutant_no_rights_check))]
        if self.rights & rights == rights {
            Ok(())
        } else {
            Err(HandleError::Rights)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandleError {
    /// No live handle has this value in the caller's table.
    Invalid,
    /// The handle exists but lacks a required right.
    Rights,
    /// The table is full.
    Full,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnAttachError {
    Handles,
    Write,
}

/// Kernel-private reservation of the two child FSD endpoint slots.
/// Not a userspace handle and never sufficient authority to obtain endpoints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservedPipePair {
    indices: [usize; 2],
    issue: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandleTable {
    slots: [Handle; MAX_HANDLES],
    next_tag: u64,
    fsd_pair: Option<ReservedPipePair>,
    ceiling: usize,
}

impl HandleTable {
    /// `seed` distinguishes tables from one another (the owner's PID).
    pub const fn new(seed: u64) -> Self {
        Self {
            slots: [Handle::EMPTY; MAX_HANDLES],
            next_tag: (seed << 24) | 1,
            fsd_pair: None,
            ceiling: MAX_HANDLES,
        }
    }
    /// Makes this table what `new(seed)` returns, slot by slot in place. A
    /// table is about 12 KiB: assigning `new(seed)` can build it on the
    /// caller's stack first (twice in some builds), which the spawn path's
    /// kernel stack cannot hold.
    pub fn reset(&mut self, seed: u64) {
        self.slots.fill(Handle::EMPTY);
        self.next_tag = (seed << 24) | 1;
        self.fsd_pair = None;
        self.ceiling = MAX_HANDLES;
    }
    const fn encode(index: usize, tag: u64) -> u64 {
        (tag << INDEX_BITS) | index as u64
    }
    fn free_index(&self, index: usize) -> bool {
        index < self.ceiling
            && self.slots[index].object == Object::None
            && !self
                .fsd_pair
                .is_some_and(|pair| pair.indices.contains(&index))
    }
    pub fn has_free_slot(&self) -> bool {
        (0..MAX_HANDLES).any(|index| self.free_index(index))
    }
    pub fn reserved_count(&self) -> usize {
        if self.fsd_pair.is_some() { 2 } else { 0 }
    }
    /// Reserve exactly two entries before ordinary transfer attachment.
    /// No object references or live handles are created here.
    pub fn reserve_fsd_pair(&mut self) -> Result<ReservedPipePair, HandleError> {
        if self.fsd_pair.is_some() {
            return Err(HandleError::Full);
        }
        let mut indices = [0; 2];
        let mut found = 0;
        for index in 0..MAX_HANDLES {
            if self.free_index(index) {
                indices[found] = index;
                found += 1;
                if found == 2 {
                    break;
                }
            }
        }
        if found != 2 {
            return Err(HandleError::Full);
        }
        let next = self.next_tag.checked_add(1).ok_or(HandleError::Full)?;
        let pair = ReservedPipePair {
            indices,
            issue: self.next_tag,
        };
        self.next_tag = next;
        self.fsd_pair = Some(pair);
        Ok(pair)
    }
    pub fn owns_fsd_pair(&self, pair: ReservedPipePair) -> bool {
        self.fsd_pair == Some(pair)
            && pair
                .indices
                .iter()
                .all(|&i| self.slots[i].object == Object::None)
    }
    pub fn cancel_fsd_pair(&mut self, pair: ReservedPipePair) -> Result<(), HandleError> {
        if !self.owns_fsd_pair(pair) {
            return Err(HandleError::Invalid);
        }
        self.fsd_pair = None;
        Ok(())
    }
    /// Atomically install the owned request writer and reply reader.
    /// The escrow caller moves its references; this table never retains them.
    pub fn install_fsd_pair(
        &mut self,
        pair: ReservedPipePair,
        pipes: [PipeId; 2],
    ) -> Result<[u64; 2], HandleError> {
        if !self.owns_fsd_pair(pair) {
            return Err(HandleError::Invalid);
        }
        let second_tag = self.next_tag.checked_add(1).ok_or(HandleError::Full)?;
        let next_tag = second_tag.checked_add(1).ok_or(HandleError::Full)?;
        let tags = [self.next_tag, second_tag];
        let rights = [RIGHT_WRITE, RIGHT_READ];
        let issued = core::array::from_fn(|i| Self::encode(pair.indices[i], tags[i]));
        for i in 0..2 {
            self.slots[pair.indices[i]] = Handle {
                object: Object::Pipe(pipes[i]),
                rights: rights[i],
                tag: tags[i],
                traced: false,
            };
        }
        self.next_tag = next_tag;
        self.fsd_pair = None;
        Ok(issued)
    }
    /// Install both moved references and their startup vector as one finite
    /// transaction. On write refusal only these entries are removed; the
    /// escrow guards still own the references, so no retain/release occurs.
    /// No user execution or other handle mutation may occur in `write`.
    pub fn install_fsd_pair_with_write(
        &mut self,
        pair: ReservedPipePair,
        pipes: [PipeId; 2],
        write: impl FnOnce([u64; 2]) -> Result<(), ()>,
    ) -> Result<[u64; 2], SpawnAttachError> {
        let issued = self
            .install_fsd_pair(pair, pipes)
            .map_err(|_| SpawnAttachError::Handles)?;
        if write(issued).is_err() {
            for handle in issued {
                self.close(handle)
                    .expect("new FSD pair changed during vector write");
            }
            self.fsd_pair = Some(pair);
            return Err(SpawnAttachError::Write);
        }
        Ok(issued)
    }

    /// Whether the whole table is exactly one console handle: the authority
    /// of the production no-option console shell (#185). An empty table or
    /// any other live handle, including a second console, is not.
    pub fn holds_only_console(&self) -> bool {
        let mut live = self.slots.iter().filter(|slot| slot.object != Object::None);
        matches!(
            (live.next(), live.next()),
            (
                Some(Handle {
                    object: Object::Console,
                    ..
                }),
                None
            )
        )
    }
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.object != Object::None)
            .count()
    }
    /// Issues a handle for `object`; the value is never zero.
    pub fn insert(&mut self, object: Object, rights: Rights) -> Result<u64, HandleError> {
        self.insert_with_foreign_legacy(object, rights, false)
    }

    pub fn insert_legacy_foreign(
        &mut self,
        object: Object,
        rights: Rights,
    ) -> Result<u64, HandleError> {
        self.insert_with_foreign_legacy(object, rights, true)
    }

    fn insert_with_foreign_legacy(
        &mut self,
        object: Object,
        rights: Rights,
        foreign_legacy: bool,
    ) -> Result<u64, HandleError> {
        if object == Object::None {
            return Err(HandleError::Invalid);
        }
        if rights & !object.valid_rights() != 0 {
            return Err(HandleError::Rights);
        }
        let ceiling = if matches!(object, Object::FsdEscrowIssuer(_)) {
            self.ceiling.min(MAX_FSD_ISSUER_HANDLES)
        } else {
            self.ceiling
        };
        // No existing entry or receiver reservation may be hidden by a role
        // restriction. Refusal leaves the table and policy unchanged.
        if ceiling < self.ceiling
            && (self.slots[ceiling..]
                .iter()
                .any(|slot| slot.object != Object::None)
                || self
                    .fsd_pair
                    .is_some_and(|pair| pair.indices.iter().any(|&index| index >= ceiling)))
        {
            return Err(HandleError::Full);
        }
        let index = (0..ceiling)
            .find(|&index| self.free_index(index))
            .ok_or(HandleError::Full)?;
        let tag = self.next_tag
            | if rights & RIGHT_FOREIGN != 0 && !foreign_legacy {
                NONCOPYABLE
            } else {
                0
            };
        self.next_tag += 1;
        // Closing the issuer fences authority, but cannot raise its handle
        // budget again. Only retiring this whole process table resets policy.
        self.ceiling = ceiling;
        self.slots[index] = Handle {
            object,
            rights,
            tag,
            traced: false,
        };
        Ok(Self::encode(index, tag))
    }
    /// Issues an ordered batch of handles. If any insertion fails, every
    /// handle issued by this call is removed before the error is returned.
    /// Object references are deliberately not managed here: callers take
    /// them only after the complete batch has been installed.
    pub fn insert_batch(
        &mut self,
        requested: &[(Object, Rights)],
        issued: &mut [u64],
    ) -> Result<(), HandleError> {
        self.insert_batch_from(requested.iter().copied(), issued)
    }

    fn insert_batch_from(
        &mut self,
        requested: impl ExactSizeIterator<Item = (Object, Rights)>,
        issued: &mut [u64],
    ) -> Result<(), HandleError> {
        if issued.len() < requested.len() {
            return Err(HandleError::Full);
        }
        for (installed, (object, rights)) in requested.enumerate() {
            match self.insert(object, rights) {
                Ok(handle) => {
                    issued[installed] = handle;
                }
                Err(error) => {
                    for &handle in &issued[..installed] {
                        let _ = self.close(handle);
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    fn slot(&self, value: u64) -> Result<usize, HandleError> {
        let index = (value & INDEX_MASK) as usize;
        let tag = value >> INDEX_BITS;
        if index >= MAX_HANDLES
            || self.slots[index].object == Object::None
            || (!cfg!(absd_mutant_handle_ignore_tag) && self.slots[index].tag != tag)
        {
            return Err(HandleError::Invalid);
        }
        Ok(index)
    }
    /// Resolves a handle to its object and rights.
    pub fn lookup(&self, value: u64) -> Result<Handle, HandleError> {
        self.slot(value).map(|index| self.slots[index])
    }
    /// Resolves a handle that must refer to a console with `rights`.
    pub fn console(&self, value: u64, rights: Rights) -> Result<(), HandleError> {
        let handle = self.lookup(value)?;
        if handle.object != Object::Console {
            return Err(HandleError::Invalid);
        }
        handle.require(rights)
    }
    /// The complete console authority this process may derive into a child.
    /// Multiple narrowed handles may contribute disjoint rights.
    pub fn console_rights(&self) -> Rights {
        self.slots
            .iter()
            .filter(|handle| handle.object == Object::Console)
            .fold(0, |rights, handle| rights | handle.rights)
    }
    /// Only already-held read-only diagnostic authority; no display/input grant.
    pub fn diagnostics_readable(&self) -> bool {
        self.slots
            .iter()
            .any(|h| h.object == Object::Diagnostics && h.rights & RIGHT_READ != 0)
    }
    /// Real spawn transfer installation. A pipe console retires the default
    /// Console, while explicitly copied Diagnostics remains an independent role.
    pub fn install_spawn_transfers(
        &mut self,
        default_console: Option<u64>,
        requested: &[(Object, Rights)],
        issued: &mut [u64],
    ) -> Result<(), HandleError> {
        self.install_spawn_transfers_from(default_console, requested.iter().copied(), issued)
    }

    /// Validates the whole batch before replacing the console, then issues
    /// directly from the caller's records without collecting a second batch.
    pub(crate) fn install_spawn_transfers_from(
        &mut self,
        default_console: Option<u64>,
        requested: impl ExactSizeIterator<Item = (Object, Rights)> + Clone,
        issued: &mut [u64],
    ) -> Result<(), HandleError> {
        if requested.clone().any(|(object, _)| !object.transferable()) {
            return Err(HandleError::Invalid);
        }
        if let Some(handle) = default_console {
            let _ = self.close(handle);
        }
        self.insert_batch_from(requested, issued)
    }
    /// Attach unpublished-child transfers and write their startup vector.
    /// Failure closes this batch and restores the original console, without
    /// rewinding issue tags or copying a whole table onto the kernel stack.
    /// Object references must be retained only after this returns success.
    pub fn attach_spawn_transfers(
        &mut self,
        default_console: u64,
        requested: &[(Object, Rights)],
        issued: &mut [u64],
        write: impl FnOnce(&[u64]) -> Result<(), ()>,
    ) -> Result<(), SpawnAttachError> {
        self.attach_spawn_transfers_from(default_console, requested.iter().copied(), issued, write)
    }

    /// As above, borrowing the staged transfer records instead of materializing
    /// a second maximum-sized array of objects on the kernel stack.
    pub(crate) fn attach_spawn_transfers_from(
        &mut self,
        default_console: u64,
        requested: impl ExactSizeIterator<Item = (Object, Rights)> + Clone,
        issued: &mut [u64],
        write: impl FnOnce(&[u64]) -> Result<(), ()>,
    ) -> Result<(), SpawnAttachError> {
        let count = requested.len();
        if issued.len() < count {
            return Err(SpawnAttachError::Handles);
        }
        let original = if default_console == 0 {
            None
        } else {
            let handle = self
                .lookup(default_console)
                .map_err(|_| SpawnAttachError::Handles)?;
            if handle.object != Object::Console {
                return Err(SpawnAttachError::Handles);
            }
            let index = self
                .slot(default_console)
                .map_err(|_| SpawnAttachError::Handles)?;
            Some((index, handle))
        };
        let result =
            self.install_spawn_transfers_from(original.map(|_| default_console), requested, issued);
        let write_failed = if result.is_ok() {
            write(&issued[..count]).is_err()
        } else {
            false
        };
        if result.is_err() || write_failed {
            if result.is_ok() {
                for &handle in &issued[..count] {
                    let _ = self.close(handle);
                }
            }
            if let Some((index, handle)) = original {
                self.slots[index] = handle;
            }
            return Err(if write_failed {
                SpawnAttachError::Write
            } else {
                SpawnAttachError::Handles
            });
        }
        Ok(())
    }

    /// Actual legacy spawn transfer validation, before child allocation or retain.
    pub fn legacy_spawn_transfer(
        &self,
        value: u64,
        as_console: bool,
    ) -> Result<Option<Transfer>, i64> {
        use crate::syscall::{ERROR_BAD_HANDLE, ERROR_RIGHTS};
        if value == 0 {
            return if as_console {
                Err(ERROR_BAD_HANDLE)
            } else {
                Ok(None)
            };
        }
        let found = self.lookup(value).map_err(|_| ERROR_BAD_HANDLE)?;
        if !found.object.transferable() {
            return Err(ERROR_BAD_HANDLE);
        }
        // A memory handle travels only by `spawn_many_copy`, where the
        // child's rights are stated; this route would copy all of them.
        #[cfg(feature = "memory-object-experiment")]
        if matches!(found.object, Object::Memory(_)) {
            return Err(ERROR_BAD_HANDLE);
        }
        if found.rights & NONPROPAGATING_RIGHTS != 0 {
            return Err(ERROR_RIGHTS);
        }
        if as_console {
            if !matches!(found.object, Object::Console | Object::Pipe(_)) {
                return Err(ERROR_BAD_HANDLE);
            }
            found.require(RIGHT_WRITE).map_err(|_| ERROR_RIGHTS)?;
            if matches!(found.object, Object::Pipe(_)) && found.rights & RIGHT_READ != 0 {
                return Err(ERROR_RIGHTS);
            }
        }
        Ok(Some(Transfer {
            object: found.object,
            rights: found.rights,
            as_console,
            source_handle: value,
        }))
    }

    /// Actual descriptor-validation phase shared by spawn_many_copy and
    /// spawn_image, after checked user-memory copy and before any child exists.
    /// Process-rights records produce no handle and compact the transfer vector.
    pub fn spawn_copy_transfers(
        &self,
        bytes: &[u8],
        transfers: &mut [Transfer],
    ) -> Result<SpawnCopy, i64> {
        use crate::syscall::{
            ERROR_BAD_HANDLE, ERROR_INVALID, ERROR_RIGHTS, MAX_SPAWN_HANDLES, RIGHT_EXECUTE_MEMORY,
            SPAWN_HANDLE_COPY_BYTES, SPAWN_HANDLE_COPY_CONSOLE, SPAWN_HANDLE_COPY_PROCESS_RIGHTS,
            SpawnHandleCopy,
        };
        if transfers.len() > MAX_SPAWN_HANDLES
            || bytes.len() != transfers.len() * SPAWN_HANDLE_COPY_BYTES
        {
            return Err(ERROR_INVALID);
        }
        let mut console_seen = false;
        let mut execute_memory = false;
        let mut handle_count = 0;
        for raw in bytes.as_chunks::<SPAWN_HANDLE_COPY_BYTES>().0 {
            let mut words = [0; 3];
            for (word, chunk) in words.iter_mut().zip(raw.as_chunks::<8>().0) {
                *word = u64::from_le_bytes(*chunk);
            }
            let request = SpawnHandleCopy::from_words(words);
            if request.flags == SPAWN_HANDLE_COPY_PROCESS_RIGHTS {
                if execute_memory || request.source != 0 || request.rights != RIGHT_EXECUTE_MEMORY {
                    return Err(ERROR_INVALID);
                }
                execute_memory = true;
                continue;
            }
            if request.flags & !SPAWN_HANDLE_COPY_CONSOLE != 0 {
                return Err(ERROR_INVALID);
            }
            let rights = rights_from_wire(request.rights).map_err(|_| ERROR_RIGHTS)?;
            #[cfg(feature = "memory-object-experiment")]
            let nonpropagating = NONPROPAGATING_RIGHTS & !RIGHT_GRANT;
            #[cfg(not(feature = "memory-object-experiment"))]
            let nonpropagating = NONPROPAGATING_RIGHTS;
            if rights & nonpropagating != 0 {
                return Err(ERROR_RIGHTS);
            }
            let source = self.lookup(request.source).map_err(|_| ERROR_BAD_HANDLE)?;
            #[cfg(feature = "memory-object-experiment")]
            if rights & RIGHT_GRANT != 0 && !matches!(source.object, Object::Memory(_)) {
                return Err(ERROR_RIGHTS);
            }
            if !source.object.transferable() {
                return Err(ERROR_BAD_HANDLE);
            }
            source.require(rights).map_err(|_| ERROR_RIGHTS)?;
            #[cfg(feature = "memory-object-experiment")]
            if let Object::Memory(id) = source.object {
                // Only a holder with grant may pass the object on, and a
                // revoked holder passes nothing. The child's rights are a
                // subset of the source's (checked above), so a read-only
                // handle can only ever produce read-only handles.
                if source.rights & RIGHT_GRANT == 0 && !cfg!(absd_mutant_memobj_grant_unchecked) {
                    return Err(ERROR_RIGHTS);
                }
                if id.is_revoked() {
                    return Err(crate::syscall::ERROR_STALE);
                }
            }
            let as_console = request.flags & SPAWN_HANDLE_COPY_CONSOLE != 0;
            if as_console {
                if console_seen || !matches!(source.object, Object::Console | Object::Pipe(_)) {
                    return Err(ERROR_BAD_HANDLE);
                }
                if rights & RIGHT_WRITE == 0
                    || (matches!(source.object, Object::Pipe(_)) && rights & RIGHT_READ != 0)
                {
                    return Err(ERROR_RIGHTS);
                }
                console_seen = true;
            }
            transfers[handle_count] = Transfer {
                object: source.object,
                rights,
                as_console,
                source_handle: request.source,
            };
            handle_count += 1;
        }
        Ok(SpawnCopy {
            handle_count,
            execute_memory,
        })
    }
    /// Move only the two outbound child ends from an issuer into escrow.
    /// All tags, rights and matching server ends are validated before either
    /// slot changes. Reference counts belong to the caller and do not change.
    pub fn move_fsd_pair(
        &mut self,
        request_write: u64,
        reply_read: u64,
        server_request_read: u64,
        server_reply_write: u64,
    ) -> Result<[Handle; 2], HandleError> {
        let values = [
            request_write,
            reply_read,
            server_request_read,
            server_reply_write,
        ];
        let held = [
            self.lookup(values[0])?,
            self.lookup(values[1])?,
            self.lookup(values[2])?,
            self.lookup(values[3])?,
        ];
        let expected = [RIGHT_WRITE, RIGHT_READ, RIGHT_READ, RIGHT_WRITE];
        for i in 0..4 {
            if held[i].rights != expected[i] {
                return Err(HandleError::Rights);
            }
        }
        let pipe = |handle: Handle| match handle.object {
            Object::Pipe(id) => Ok(id),
            _ => Err(HandleError::Invalid),
        };
        let request = pipe(held[0])?;
        let reply = pipe(held[1])?;
        if request == reply || pipe(held[2])? != request || pipe(held[3])? != reply {
            return Err(HandleError::Invalid);
        }
        // Fresh transports have only one local server and child end each.
        // Global counts/class ownership are checked by the escrow caller.
        for id in [request, reply] {
            if self
                .slots
                .iter()
                .filter(|h| h.object == Object::Pipe(id))
                .count()
                != 2
            {
                return Err(HandleError::Invalid);
            }
        }
        let request_slot = self.slot(request_write)?;
        let reply_slot = self.slot(reply_read)?;
        self.slots[request_slot] = Handle::EMPTY;
        self.slots[reply_slot] = Handle::EMPTY;
        Ok([held[0], held[1]])
    }

    /// Resolves a handle that must refer to a pipe with `rights`.
    pub fn pipe(&self, value: u64, rights: Rights) -> Result<PipeId, HandleError> {
        let handle = self.lookup(value)?;
        let Object::Pipe(id) = handle.object else {
            return Err(HandleError::Invalid);
        };
        handle.require(rights)?;
        Ok(id)
    }
    /// Resolves a handle that must refer to a cell with `rights`.
    pub fn cell(&self, value: u64, rights: Rights) -> Result<CellId, HandleError> {
        let handle = self.lookup(value)?;
        let Object::Cell(id) = handle.object else {
            return Err(HandleError::Invalid);
        };
        handle.require(rights)?;
        Ok(id)
    }
    /// Issues a second handle to `value`'s object holding only `rights`,
    /// which must be a subset of the original's. The caller owns the
    /// object reference the new handle implies.
    pub fn duplicate(&mut self, value: u64, rights: Rights) -> Result<(u64, Object), HandleError> {
        let handle = self.lookup(value)?;
        let lifecycle_only = rights & !(RIGHT_WAIT | RIGHT_KILL) == 0;
        #[cfg(feature = "memory-object-experiment")]
        let memory = matches!(handle.object, Object::Memory(_));
        #[cfg(not(feature = "memory-object-experiment"))]
        let memory = false;
        if matches!(handle.object, Object::FsdEscrowIssuer(_))
            || handle.object.display_controller()
            || (handle.noncopyable() && !lifecycle_only)
            || handle.rights & NONPROPAGATING_RIGHTS != 0 && !lifecycle_only && !memory
            || rights & NONPROPAGATING_RIGHTS != 0
        {
            return Err(HandleError::Rights);
        }
        if rights & !handle.rights != 0
            && !(cfg!(absd_mutant_cell_duplicate_widen) && matches!(handle.object, Object::Cell(_)))
        {
            return Err(HandleError::Rights);
        }
        let issued = self.insert(handle.object, rights)?;
        Ok((issued, handle.object))
    }
    /// Removes and returns every live handle, for termination.
    pub fn drain(&mut self) -> impl Iterator<Item = Handle> + '_ {
        self.fsd_pair = None;
        self.slots.iter_mut().filter_map(|slot| {
            if slot.object == Object::None {
                None
            } else {
                Some(core::mem::replace(slot, Handle::EMPTY))
            }
        })
    }
    /// Removes and returns one live handle, if any: lets termination release
    /// objects one at a time without holding a borrow on the table.
    pub fn take_any(&mut self) -> Option<Handle> {
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.object != Object::None)?;
        Some(core::mem::replace(slot, Handle::EMPTY))
    }
    /// Notes that the authority trace recorded an edge issuing `value`.
    pub fn mark_traced(&mut self, value: u64) {
        if let Ok(index) = self.slot(value) {
            self.slots[index].traced = true;
        }
    }
    /// `take_any` that also returns the value the handle was issued under, so
    /// an ending incarnation can close the authority-trace edge for it.
    pub fn take_any_issued(&mut self) -> Option<(u64, Handle)> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.object != Object::None)?;
        let handle = core::mem::replace(&mut self.slots[index], Handle::EMPTY);
        Some((Self::encode(index, handle.tag), handle))
    }
    /// Resolves a handle that must refer to a process with `rights`.
    pub fn process(&self, value: u64, rights: Rights) -> Result<u64, HandleError> {
        let handle = self.lookup(value)?;
        let Object::Process(pid) = handle.object else {
            return Err(HandleError::Invalid);
        };
        handle.require(rights)?;
        Ok(pid)
    }
    /// Releases a handle; its value is never valid again. Returns what it
    /// held so the caller can drop the object reference.
    pub fn close(&mut self, value: u64) -> Result<Handle, HandleError> {
        let index = self.slot(value)?;
        Ok(core::mem::replace(&mut self.slots[index], Handle::EMPTY))
    }
    /// Removes one handle referring to process `pid`, with the value it was
    /// issued under, so a reap can close its authority-trace edge.
    pub fn take_process_issued(&mut self, pid: u64) -> Option<(u64, Handle)> {
        let index = self
            .slots
            .iter()
            .position(|slot| slot.object == Object::Process(pid))?;
        let handle = core::mem::replace(&mut self.slots[index], Handle::EMPTY);
        Some((Self::encode(index, handle.tag), handle))
    }
    /// Releases every handle referring to process `pid`.
    pub fn close_process(&mut self, pid: u64) -> usize {
        let mut closed = 0;
        for slot in self.slots.iter_mut() {
            if slot.object == Object::Process(pid) {
                *slot = Handle::EMPTY;
                closed += 1;
            }
        }
        closed
    }
    /// Authority whose kernel implementation remains BSP-owned.
    pub fn has_bsp_authority(&self) -> bool {
        self.slots.iter().any(|h| match h.object {
            Object::Console
            | Object::Block(_)
            | Object::Nic
            | Object::Machine
            | Object::KeyboardControl(_)
            | Object::KeyboardRead(_)
            | Object::FsdEscrowIssuer(_) => true,
            #[cfg(feature = "native-pcm-experiment")]
            Object::Playback => true,
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Object::Display(_) | Object::DisplayPermit | Object::DisplayController(_) => true,
            // The device and its MSI vector are BSP-owned.
            #[cfg(feature = "udev-experiment")]
            Object::Udev(_) => true,
            // Stage 1 pins every memory holder to the bootstrap CPU. The
            // acknowledged SMP feature uses the operator's fixed AP placement.
            #[cfg(feature = "memory-object-experiment")]
            Object::Memory(_) => {
                !cfg!(feature = "runtime-memory-smp") && !cfg!(absd_mutant_memobj_no_bsp_pin)
            }
            Object::None
            | Object::Diagnostics
            | Object::Clock
            | Object::Process(_)
            | Object::Cell(_)
            | Object::Pipe(_) => false,
        })
    }
    /// Whether any slot names this issue of a memory object, revoked or not.
    #[cfg(feature = "memory-object-experiment")]
    pub fn holds_memory(&self, id: crate::memory_object::MemoryId) -> bool {
        self.slots
            .iter()
            .any(|slot| matches!(slot.object, Object::Memory(held) if held.same_issue(id)))
    }
    /// Handles here that name any issue of object slot `index`, for audits.
    #[cfg(feature = "memory-object-experiment")]
    pub fn memory_handles_to(&self, index: usize) -> u32 {
        self.slots
            .iter()
            .filter(|slot| matches!(slot.object, Object::Memory(held) if held.index() == index))
            .count() as u32
    }
    /// Ends future use of every handle to this issue held here: each keeps
    /// its slot, value, rights and reference, and names the revoked form,
    /// which no call accepts. Returns how many changed.
    #[cfg(feature = "memory-object-experiment")]
    pub fn revoke_memory(&mut self, id: crate::memory_object::MemoryId) -> usize {
        let mut revoked = 0;
        for slot in &mut self.slots {
            if let Object::Memory(held) = slot.object
                && held.same_issue(id)
                && !held.is_revoked()
            {
                slot.object = Object::Memory(held.revoked());
                revoked += 1;
            }
        }
        revoked
    }
    /// Whether any slot refers to exactly `object`.
    pub fn holds(&self, object: Object) -> bool {
        self.holds_with(object, 0)
    }
    pub fn holds_with(&self, object: Object, rights: Rights) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.object == object && slot.rights & rights == rights)
    }
    pub fn may_observe_process(&self, pid: u64, right: Rights) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.object == Object::Process(pid) && slot.rights & right == right)
    }
    /// Read-only qualification predicate for a Created child whose handle
    /// must be rolled back before its spawner can be reclaimed.
    /// Recover only an already-owned process handle. No slot or right is minted.
    pub fn process_handle(&self, pid: u64) -> Option<u64> {
        self.slots.iter().enumerate().find_map(|(index, handle)| {
            (handle.object == Object::Process(pid)).then(|| Self::encode(index, handle.tag))
        })
    }
    pub fn has_process(&self, pid: u64) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.object == Object::Process(pid))
    }
}

#[cfg(all(test, feature = "memory-object-experiment"))]
#[path = "handle_memory_tests.rs"]
mod memory_tests;

#[cfg(test)]
mod foreign_tests {
    use super::*;

    #[test]
    fn foreign_supervision_is_a_distinct_attenuable_process_right() {
        let mut table = HandleTable::new(42);
        let child = table
            .insert_legacy_foreign(Object::Process(9), RIGHT_WAIT | RIGHT_KILL | RIGHT_FOREIGN)
            .unwrap();
        let (wait_only, _) = table.duplicate(child, RIGHT_WAIT).unwrap();
        assert_eq!(
            table.process(wait_only, RIGHT_FOREIGN),
            Err(HandleError::Rights)
        );
        let (foreign_only, _) = table.duplicate(child, RIGHT_FOREIGN).unwrap();
        assert_eq!(table.process(foreign_only, RIGHT_FOREIGN), Ok(9));
        assert_eq!(
            table.process(foreign_only, RIGHT_WAIT),
            Err(HandleError::Rights)
        );
        assert!(table.duplicate(child, RIGHT_WRITE).is_err());
    }
}

#[cfg(all(test, feature = "native-pcm-experiment"))]
mod pcm_tests {
    use super::*;
    #[test]
    fn playback_authority_has_only_read_and_write_rights() {
        let mut table = HandleTable::new(42);
        assert_eq!(
            table.insert(Object::Playback, RIGHT_KILL),
            Err(HandleError::Rights)
        );
        let h = table.insert(Object::Playback, RIGHT_READ).unwrap();
        assert_eq!(
            table.lookup(h).unwrap().require(RIGHT_WRITE),
            Err(HandleError::Rights)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{
        SPAWN_HANDLE_COPY_BYTES, SPAWN_HANDLE_COPY_CONSOLE, SPAWN_HANDLE_COPY_PROCESS_RIGHTS,
        SpawnHandleCopy,
    };

    #[test]
    fn reset_in_place_equals_a_new_table() {
        let mut table = HandleTable::new(7);
        let handle = table.insert(Object::Console, RIGHT_READ).unwrap();
        table.ceiling = 3;
        table.reset(9);
        assert_eq!(table, HandleTable::new(9));
        assert_eq!(table.lookup(handle), Err(HandleError::Invalid));
    }

    #[test]
    fn fsd_issuer_ceiling_is_112_and_survives_cap_close_and_batch_rollback() {
        let mut table = HandleTable::new(2);
        let issuer = table
            .insert(
                Object::FsdEscrowIssuer(crate::fsd_escrow::IssuerIdentity {
                    process: 2,
                    issue: 1,
                }),
                RIGHT_WRITE,
            )
            .unwrap();
        let mut held = std::vec::Vec::new();
        while table.has_free_slot() {
            held.push(table.insert(Object::Console, 0).unwrap());
        }
        assert_eq!(table.live_count(), 112);
        assert_eq!(table.insert(Object::Console, 0), Err(HandleError::Full));
        table.close(issuer).unwrap();
        let before = table.live_count();
        let mut issued = [0; 2];
        assert_eq!(
            table.insert_batch(&[(Object::Console, 0); 2], &mut issued),
            Err(HandleError::Full)
        );
        assert_eq!(table.live_count(), before);
        for handle in held {
            assert!(table.lookup(handle).is_ok());
        }
        table.insert(Object::Console, 0).unwrap();
        assert_eq!(table.live_count(), 112);
        assert_eq!(table.insert(Object::Console, 0), Err(HandleError::Full));
    }
    #[test]
    fn refused_issuer_install_does_not_narrow_or_mutate_a_nonissuer_table() {
        let issuer = Object::FsdEscrowIssuer(crate::fsd_escrow::IssuerIdentity {
            process: 2,
            issue: 1,
        });
        let mut table = HandleTable::new(2);
        assert_eq!(table.insert(issuer, RIGHT_READ), Err(HandleError::Rights));
        let mut handles = std::vec::Vec::new();
        while table.has_free_slot() {
            handles.push(table.insert(Object::Console, 0).unwrap());
        }
        assert_eq!(handles.len(), MAX_HANDLES);
        table.close(handles[0]).unwrap();
        let before = table;
        assert_eq!(table.insert(issuer, RIGHT_WRITE), Err(HandleError::Full));
        assert_eq!(table, before);
        table.insert(Object::Console, 0).unwrap();
        assert_eq!(table.live_count(), MAX_HANDLES);
    }
    #[test]
    fn fsd_vector_failure_restores_only_its_reserved_pair_without_releasing_refs() {
        let mut table = HandleTable::new(19);
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        let pair = table.reserve_fsd_pair().unwrap();
        let pipes = [PipeId::for_tests(1), PipeId::for_tests(2)];
        let mut refused = [0; 2];
        assert_eq!(
            table.install_fsd_pair_with_write(pair, pipes, |issued| {
                refused = issued;
                Err(())
            }),
            Err(SpawnAttachError::Write)
        );
        assert!(table.owns_fsd_pair(pair));
        assert_eq!(table.live_count(), 1);
        assert!(table.lookup(console).is_ok());
        for h in refused {
            assert_eq!(table.lookup(h), Err(HandleError::Invalid));
        }
        let installed = table
            .install_fsd_pair_with_write(pair, pipes, |_| Ok(()))
            .unwrap();
        assert_ne!(installed, refused);
        assert_eq!(table.pipe(installed[0], RIGHT_WRITE), Ok(pipes[0]));
        assert_eq!(table.pipe(installed[1], RIGHT_READ), Ok(pipes[1]));
        assert_eq!(table.reserved_count(), 0);
        assert_eq!(table.live_count(), 3);
        assert_eq!(
            table.install_fsd_pair_with_write(pair, pipes, |_| panic!("stale pair reached write")),
            Err(SpawnAttachError::Handles)
        );
    }

    #[test]
    fn fsd_issuer_is_not_duplicated_or_transferred_even_with_zero_rights() {
        let object = Object::FsdEscrowIssuer(crate::fsd_escrow::IssuerIdentity {
            process: 2,
            issue: 7,
        });
        let mut table = HandleTable::new(2);
        let value = table.insert(object, RIGHT_WRITE).unwrap();
        assert!(!object.transferable());
        for rights in [0, RIGHT_WRITE] {
            assert_eq!(table.duplicate(value, rights), Err(HandleError::Rights));
        }
        assert_eq!(
            table.legacy_spawn_transfer(value, false),
            Err(crate::syscall::ERROR_BAD_HANDLE)
        );
        for rights in [0u64, RIGHT_WRITE as u64] {
            let mut record = [0; crate::syscall::SPAWN_HANDLE_COPY_BYTES];
            for (chunk, word) in record
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip([value, rights, 0])
            {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            assert_eq!(
                table.spawn_copy_transfers(&record, &mut [Transfer::EMPTY]),
                Err(crate::syscall::ERROR_BAD_HANDLE)
            );
            let mut child = HandleTable::new(3);
            let console = child.insert(Object::Console, RIGHT_WRITE).unwrap();
            let mut issued = [0];
            assert_eq!(
                child.install_spawn_transfers(
                    Some(console),
                    &[(object, rights as u32)],
                    &mut issued
                ),
                Err(HandleError::Invalid)
            );
            assert!(child.lookup(console).is_ok());
            assert_eq!(
                child.attach_spawn_transfers(
                    console,
                    &[(object, rights as u32)],
                    &mut issued,
                    |_| panic!("issuer must not reach vector writer")
                ),
                Err(SpawnAttachError::Handles)
            );
            assert!(child.lookup(console).is_ok());
            assert_eq!(child.live_count(), 1);
        }
        assert_eq!(table.live_count(), 1);
        assert!(table.has_bsp_authority());
    }

    #[test]
    fn console_shell_authority_is_exactly_one_console() {
        // #185: the production no-option shell holds one console handle and
        // nothing else; any extra handle, or none at all, is refused.
        let mut table = HandleTable::new(3);
        assert!(!table.holds_only_console());
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        assert!(table.holds_only_console());
        for extra in [
            Object::Machine,
            Object::Block(BlockId::RAM),
            Object::Nic,
            Object::Diagnostics,
            Object::Clock,
            Object::Process(7),
            Object::Console,
        ] {
            let handle = table.insert(extra, extra.valid_rights()).unwrap();
            assert!(!table.holds_only_console(), "{extra:?} accepted");
            table.close(handle).unwrap();
            assert!(table.holds_only_console());
        }
        table.close(console).unwrap();
        let _ = table
            .insert(Object::Machine, Object::Machine.valid_rights())
            .unwrap();
        assert!(!table.holds_only_console());
    }

    #[test]
    fn w1_live_kinds_are_accounted_for() {
        // This exhaustive match is a review tripwire: adding an Object
        // variant must account for its kind here and in the W1 disposition.
        fn kind(object: Object) -> Option<usize> {
            match object {
                Object::None => None,
                Object::Console => Some(0),
                Object::Process(_) => Some(1),
                Object::Cell(_) => Some(2),
                Object::Pipe(_) => Some(3),
                Object::Block(_) => Some(4),
                Object::Nic => Some(5),
                Object::Machine => Some(6),
                Object::Diagnostics => Some(7),
                Object::Clock => Some(8),
                Object::KeyboardControl(_) => Some(9),
                Object::KeyboardRead(_) => Some(10),
                Object::FsdEscrowIssuer(_) => Some(11),
                #[cfg(feature = "native-pcm-experiment")]
                Object::Playback => Some(12),
                #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
                Object::Display(_) => {
                    Some(12 + usize::from(cfg!(feature = "native-pcm-experiment")))
                }
                #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
                Object::DisplayPermit => {
                    Some(13 + usize::from(cfg!(feature = "native-pcm-experiment")))
                }
                #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
                Object::DisplayController(_) => {
                    Some(14 + usize::from(cfg!(feature = "native-pcm-experiment")))
                }
                #[cfg(feature = "udev-experiment")]
                Object::Udev(_) => Some(
                    12 + usize::from(cfg!(feature = "native-pcm-experiment"))
                        + 3 * usize::from(cfg!(any(
                            target_arch = "x86_64",
                            feature = "mwm-experiment"
                        ))),
                ),
                #[cfg(feature = "memory-object-experiment")]
                Object::Memory(_) => Some(
                    12 + usize::from(cfg!(feature = "native-pcm-experiment"))
                        + 3 * usize::from(cfg!(any(
                            target_arch = "x86_64",
                            feature = "mwm-experiment"
                        )))
                        + usize::from(cfg!(feature = "udev-experiment")),
                ),
            }
        }

        let witnesses = [
            Object::Console,
            Object::Process(1),
            Object::Cell(CellId::for_tests(1)),
            Object::Pipe(PipeId::for_tests(1)),
            Object::Block(BlockId::RAM),
            Object::Nic,
            Object::Machine,
            Object::Diagnostics,
            Object::Clock,
            Object::KeyboardControl(crate::keyboard_control::Control::Admin {
                owner: 1,
                generation: 1,
            }),
            Object::KeyboardRead(crate::keyboard::Lease {
                designation: crate::keyboard::Designation {
                    seat: 1,
                    attachment: 1,
                    generation: 1,
                    owner: 1,
                },
                epoch: 1,
            }),
            Object::FsdEscrowIssuer(crate::fsd_escrow::IssuerIdentity {
                process: 2,
                issue: 1,
            }),
            #[cfg(feature = "native-pcm-experiment")]
            Object::Playback,
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Object::Display(1),
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Object::DisplayPermit,
            #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
            Object::DisplayController(1),
            #[cfg(feature = "udev-experiment")]
            Object::Udev(1),
            #[cfg(feature = "memory-object-experiment")]
            Object::Memory(crate::memory_object::MemoryId::for_tests(1)),
        ];
        let kinds = witnesses.len();
        assert_eq!(kind(Object::None), None);
        let mut seen = 0u16;
        for object in witnesses {
            let index = kind(object).expect("live kind");
            assert!(index < kinds);
            let bit = 1u16 << index;
            assert_eq!(seen & bit, 0, "duplicate kind index");
            seen |= bit;
        }
        assert_eq!(seen, (1u16 << kinds) - 1);
    }

    #[test]
    fn handles_are_nonzero_unique_and_checked_for_rights() {
        let mut table = HandleTable::new(7);
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        let child = table
            .insert(Object::Process(9), RIGHT_WAIT | RIGHT_KILL)
            .unwrap();
        assert_ne!(console, 0);
        assert_ne!(console, child);
        assert_eq!(table.console(console, RIGHT_WRITE), Ok(()));
        assert_eq!(table.console(console, RIGHT_WAIT), Err(HandleError::Rights));
        assert_eq!(table.process(console, 0), Err(HandleError::Invalid));
        assert_eq!(table.process(child, RIGHT_WAIT), Ok(9));
        assert_eq!(table.process(child, RIGHT_KILL), Ok(9));
        assert_eq!(table.process(child, RIGHT_WRITE), Err(HandleError::Rights));
        assert_eq!(table.console(child, 0), Err(HandleError::Invalid));
        assert_eq!(table.lookup(0), Err(HandleError::Invalid));
        assert_eq!(table.lookup(1), Err(HandleError::Invalid));
        assert_eq!(table.live_count(), 2);
    }

    #[test]
    fn supervision_rights_cannot_be_duplicated_or_transferred() {
        let mut table = HandleTable::new(4);
        for right in [
            RIGHT_SUPERVISE_MEMORY,
            RIGHT_SUPERVISE_REGIONS,
            RIGHT_SUPERVISE_TP,
        ] {
            let value = table
                .insert(Object::Process(7), RIGHT_FOREIGN | right)
                .unwrap();
            assert_eq!(table.duplicate(value, right), Err(HandleError::Rights));
            assert_eq!(
                table.legacy_spawn_transfer(value, false),
                Err(crate::syscall::ERROR_BAD_HANDLE)
            );
            let mut record = [0; 24];
            for (chunk, word) in
                record
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip([value, right as u64, 0])
            {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            assert_eq!(
                table.spawn_copy_transfers(&record, &mut [Transfer::EMPTY]),
                Err(crate::syscall::ERROR_RIGHTS)
            );
            table.close(value).unwrap();
        }
    }

    fn copy_record(source: u64, rights: u64) -> [u8; 24] {
        let mut record = [0; 24];
        for (chunk, word) in record
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip([source, rights, 0])
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        record
    }

    #[test]
    fn wire_rights_refuse_every_undefined_bit_instead_of_dropping_it() {
        assert_eq!(ALL_RIGHTS, 0x3ff);
        assert_eq!(RIGHT_GRANT, 1 << 8);
        assert_eq!(RIGHT_EXECUTE_MEMORY, 1 << 9);
        assert_eq!(rights_from_wire(0), Ok(0));
        assert_eq!(rights_from_wire(ALL_RIGHTS as u64), Ok(ALL_RIGHTS));
        for bit in 0..64 {
            let word = 1u64 << bit;
            let defined = word & ALL_RIGHTS as u64 != 0;
            assert_eq!(bit < 10, defined);
            // Alone, and beside a right the old byte cast would have kept.
            for word in [word, word | RIGHT_WRITE as u64] {
                assert_eq!(
                    rights_from_wire(word),
                    if defined {
                        Ok(word as Rights)
                    } else {
                        Err(HandleError::Rights)
                    },
                    "bit {bit}"
                );
            }
        }
    }

    #[test]
    fn spawn_copy_refuses_undefined_and_nonpropagating_rights_words() {
        let mut table = HandleTable::new(4);
        let pipe = table
            .insert(Object::Pipe(PipeId::for_tests(3)), RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        let mut out = [Transfer::EMPTY];
        assert_eq!(
            table.spawn_copy_transfers(&copy_record(pipe, RIGHT_WRITE as u64), &mut out),
            Ok(SpawnCopy {
                handle_count: 1,
                execute_memory: false,
            })
        );
        assert_eq!(out[0].rights, RIGHT_WRITE);
        // A forbidden process right retains the landed refusal precedence
        // when the requested source handle is also invalid.
        assert_eq!(
            table.spawn_copy_transfers(
                &copy_record(0, u64::from(RIGHT_EXECUTE_MEMORY)),
                &mut [Transfer::EMPTY],
            ),
            Err(crate::syscall::ERROR_RIGHTS),
        );
        // Bits 5-63, alone and beside a held right: 5-9 are defined but
        // never copied, 10-63 are undefined. A cast to the old byte, or to
        // the new word, would have turned several of these into a plain
        // WRITE copy.
        for bit in 5..64 {
            for word in [1u64 << bit, 1u64 << bit | RIGHT_WRITE as u64] {
                let mut out = [Transfer::EMPTY];
                assert_eq!(
                    table.spawn_copy_transfers(&copy_record(pipe, word), &mut out),
                    Err(crate::syscall::ERROR_RIGHTS),
                    "bit {bit}"
                );
                assert_eq!(out[0], Transfer::EMPTY);
            }
        }
    }

    #[test]
    fn process_execute_memory_record_is_not_a_handle_and_preserves_vector_order() {
        let mut table = HandleTable::new(4);
        let pipe = table
            .insert(Object::Pipe(PipeId::for_tests(3)), RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        let mut records = [0u8; 3 * SPAWN_HANDLE_COPY_BYTES];
        for (record, request) in records
            .as_chunks_mut::<SPAWN_HANDLE_COPY_BYTES>()
            .0
            .iter_mut()
            .zip([
                SpawnHandleCopy::new(pipe, RIGHT_READ as u64),
                SpawnHandleCopy::execute_memory(),
                SpawnHandleCopy::console(console, RIGHT_WRITE as u64),
            ])
        {
            for (chunk, word) in record.as_chunks_mut::<8>().0.iter_mut().zip([
                request.source,
                request.rights,
                request.flags,
            ]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
        }
        let mut transfers = [Transfer::EMPTY; 3];
        assert_eq!(
            table.spawn_copy_transfers(&records, &mut transfers),
            Ok(SpawnCopy {
                handle_count: 2,
                execute_memory: true,
            })
        );
        assert_eq!(transfers[0].source_handle, pipe);
        assert_eq!(transfers[0].rights, RIGHT_READ);
        assert_eq!(transfers[1].source_handle, console);
        assert!(transfers[1].as_console);
        assert_eq!(transfers[2], Transfer::EMPTY);
    }

    #[test]
    fn process_execute_memory_record_is_single_and_exact() {
        let table = HandleTable::new(4);
        let grant = SpawnHandleCopy::execute_memory();
        for (source, rights, flags) in [
            (1, grant.rights, grant.flags),
            (0, 0, grant.flags),
            (0, grant.rights | RIGHT_READ as u64, grant.flags),
            (
                0,
                grant.rights,
                SPAWN_HANDLE_COPY_CONSOLE | SPAWN_HANDLE_COPY_PROCESS_RIGHTS,
            ),
        ] {
            let request = SpawnHandleCopy {
                source,
                rights,
                flags,
            };
            let mut record = [0u8; SPAWN_HANDLE_COPY_BYTES];
            for (chunk, word) in record.as_chunks_mut::<8>().0.iter_mut().zip([
                request.source,
                request.rights,
                request.flags,
            ]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            assert_eq!(
                table.spawn_copy_transfers(&record, &mut [Transfer::EMPTY]),
                Err(crate::syscall::ERROR_INVALID)
            );
        }
        let mut duplicate = [0u8; 2 * SPAWN_HANDLE_COPY_BYTES];
        for record in duplicate.as_chunks_mut::<SPAWN_HANDLE_COPY_BYTES>().0 {
            for (chunk, word) in record.as_chunks_mut::<8>().0.iter_mut().zip([
                0,
                RIGHT_EXECUTE_MEMORY as u64,
                SPAWN_HANDLE_COPY_PROCESS_RIGHTS,
            ]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
        }
        assert_eq!(
            table.spawn_copy_transfers(&duplicate, &mut [Transfer::EMPTY; 2]),
            Err(crate::syscall::ERROR_INVALID)
        );
    }

    #[test]
    fn allocated_rights_have_no_holder_and_do_not_propagate() {
        let mut table = HandleTable::new(4);
        let objects = [
            Object::Console,
            Object::Process(7),
            Object::Cell(CellId::for_tests(2)),
            Object::Pipe(PipeId::for_tests(3)),
            Object::Block(BlockId::RAM),
            Object::Nic,
            Object::Machine,
            Object::Diagnostics,
            Object::Clock,
        ];
        for right in [RIGHT_GRANT, RIGHT_EXECUTE_MEMORY] {
            assert_ne!(NONPROPAGATING_RIGHTS & right, 0);
            for object in objects {
                assert_eq!(object.valid_rights() & right, 0);
                assert_eq!(table.insert(object, right), Err(HandleError::Rights));
                assert_eq!(
                    table.insert(object, object.valid_rights() | right),
                    Err(HandleError::Rights)
                );
            }
            // Requested of a handle that does not hold it.
            let pipe = table
                .insert(Object::Pipe(PipeId::for_tests(3)), RIGHT_READ | RIGHT_WRITE)
                .unwrap();
            assert_eq!(table.duplicate(pipe, right), Err(HandleError::Rights));
            assert_eq!(
                table.duplicate(pipe, RIGHT_READ | right),
                Err(HandleError::Rights)
            );
            // No issue path can produce a holder yet, so make one in place:
            // the propagation policy must already be decided when a lane
            // admits the right for an object.
            let index = table.slot(pipe).unwrap();
            table.slots[index].rights |= right;
            assert_eq!(table.lookup(pipe).unwrap().require(right), Ok(()));
            for requested in [right, RIGHT_READ, RIGHT_READ | right] {
                assert_eq!(
                    table.duplicate(pipe, requested),
                    Err(HandleError::Rights),
                    "{requested:#x}"
                );
            }
            // As for the supervision rights, only a copy with no right the
            // object admits (here none at all) may leave such a holder.
            let (inert, _) = table.duplicate(pipe, 0).unwrap();
            assert_eq!(table.lookup(inert).unwrap().rights, 0);
            table.close(inert).unwrap();
            assert_eq!(
                table.legacy_spawn_transfer(pipe, false),
                Err(crate::syscall::ERROR_RIGHTS)
            );
            for word in [right, RIGHT_WRITE | right] {
                assert_eq!(
                    table.spawn_copy_transfers(
                        &copy_record(pipe, word as u64),
                        &mut [Transfer::EMPTY]
                    ),
                    Err(crate::syscall::ERROR_RIGHTS)
                );
            }
            table.slots[index].rights &= !right;
            table.close(pipe).unwrap();
        }
        assert_eq!(table.live_count(), 0);
    }

    #[test]
    fn declared_capability_allows_only_lifecycle_attenuation() {
        let mut table = HandleTable::new(4);
        let value = table
            .insert(
                Object::Process(7),
                RIGHT_WAIT
                    | RIGHT_KILL
                    | RIGHT_FOREIGN
                    | RIGHT_SUPERVISE_MEMORY
                    | RIGHT_SUPERVISE_REGIONS
                    | RIGHT_SUPERVISE_TP,
            )
            .unwrap();
        let (lifecycle, _) = table.duplicate(value, RIGHT_WAIT | RIGHT_KILL).unwrap();
        assert_eq!(
            table.lookup(lifecycle).unwrap().rights,
            RIGHT_WAIT | RIGHT_KILL
        );
        assert_eq!(
            table.duplicate(lifecycle, RIGHT_FOREIGN),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.duplicate(value, RIGHT_SUPERVISE_MEMORY),
            Err(HandleError::Rights)
        );
    }

    #[test]
    fn foreign_only_declared_capability_is_not_duplicable() {
        let mut table = HandleTable::new(4);
        let value = table.insert(Object::Process(7), RIGHT_FOREIGN).unwrap();
        assert!(value as i64 > 0);
        assert_eq!(
            table.duplicate(value, RIGHT_FOREIGN),
            Err(HandleError::Rights)
        );
        assert_eq!(table.lookup(value).unwrap().rights, RIGHT_FOREIGN);
        let legacy = table
            .insert_legacy_foreign(Object::Process(8), RIGHT_FOREIGN)
            .unwrap();
        assert_eq!(
            table.duplicate(legacy, RIGHT_FOREIGN).unwrap().1,
            Object::Process(8)
        );
    }

    #[test]
    fn duplicates_may_only_narrow_rights() {
        let mut table = HandleTable::new(4);
        let cell = table
            .insert(Object::Cell(CellId::for_tests(1)), RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        let (readonly, object) = table.duplicate(cell, RIGHT_READ).unwrap();
        assert_eq!(object, Object::Cell(CellId::for_tests(1)));
        assert_ne!(readonly, cell);
        assert_eq!(table.cell(readonly, RIGHT_READ), Ok(CellId::for_tests(1)));
        assert_eq!(table.cell(readonly, RIGHT_WRITE), Err(HandleError::Rights));
        assert_eq!(
            table.duplicate(readonly, RIGHT_READ | RIGHT_WRITE),
            Err(HandleError::Rights)
        );
        assert_eq!(table.duplicate(cell, RIGHT_WAIT), Err(HandleError::Rights));
        assert_eq!(table.duplicate(cell, 1 << 7), Err(HandleError::Rights));
        assert_eq!(table.duplicate(0, RIGHT_READ), Err(HandleError::Invalid));
        assert_eq!(
            table.cell(cell, RIGHT_READ | RIGHT_WRITE),
            Ok(CellId::for_tests(1))
        );
        assert_eq!(table.live_count(), 2);
    }

    #[test]
    fn issue_paths_reject_rights_outside_each_object_kind() {
        let mut table = HandleTable::new(5);
        assert_eq!(
            table.insert(Object::Console, RIGHT_WAIT),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.insert(Object::Cell(CellId::for_tests(2)), RIGHT_KILL),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.insert(Object::Pipe(PipeId::for_tests(3)), RIGHT_WAIT),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.insert(Object::Process(7), RIGHT_READ),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.insert(Object::Machine, RIGHT_READ),
            Err(HandleError::Rights)
        );
        // Stop (kill bit), restart (write bit), and recover (wait bit) are
        // three separate machine rights.
        for right in [
            crate::syscall::MACHINE_RIGHT_STOP,
            crate::syscall::MACHINE_RIGHT_RESTART,
            crate::syscall::MACHINE_RIGHT_RECOVER,
        ] {
            let handle = table
                .insert(Object::Machine, right as u32)
                .expect("machine right within its kind");
            table.close(handle).expect("close machine handle");
        }
        let mut issued = [0; 2];
        assert_eq!(
            table.insert_batch(
                &[
                    (Object::Console, RIGHT_WRITE),
                    (Object::Process(7), RIGHT_WRITE),
                ],
                &mut issued,
            ),
            Err(HandleError::Rights)
        );
        assert_eq!(table.live_count(), 0);
    }

    #[test]
    fn console_authority_is_the_union_of_live_console_handles() {
        let mut table = HandleTable::new(6);
        let write = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        let read = table.insert(Object::Console, RIGHT_READ).unwrap();
        table.insert(Object::Process(9), RIGHT_WAIT).unwrap();
        assert_eq!(table.console_rights(), RIGHT_READ | RIGHT_WRITE);
        table.close(read).unwrap();
        assert_eq!(table.console_rights(), RIGHT_WRITE);
        table.close(write).unwrap();
        assert_eq!(table.console_rights(), 0);
    }

    #[test]
    fn process_handles_split_wait_and_kill_rights() {
        let mut table = HandleTable::new(10);
        let process = table
            .insert(Object::Process(11), RIGHT_WAIT | RIGHT_KILL)
            .unwrap();
        let (wait_only, _) = table.duplicate(process, RIGHT_WAIT).unwrap();
        let (kill_only, _) = table.duplicate(process, RIGHT_KILL).unwrap();
        assert_eq!(table.process(wait_only, RIGHT_WAIT), Ok(11));
        assert_eq!(
            table.process(wait_only, RIGHT_KILL),
            Err(HandleError::Rights)
        );
        assert_eq!(table.process(kill_only, RIGHT_KILL), Ok(11));
        assert_eq!(
            table.process(kill_only, RIGHT_WAIT),
            Err(HandleError::Rights)
        );
        assert_eq!(
            table.duplicate(wait_only, RIGHT_WAIT | RIGHT_KILL),
            Err(HandleError::Rights)
        );
    }

    #[test]
    fn closed_and_reissued_slots_reject_stale_values() {
        let mut table = HandleTable::new(1);
        let first = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        assert_eq!(table.close(first).map(|h| h.object), Ok(Object::Console));
        assert_eq!(table.close(first), Err(HandleError::Invalid));
        assert_eq!(table.lookup(first), Err(HandleError::Invalid));
        let second = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        assert_eq!(second & INDEX_MASK, first & INDEX_MASK);
        assert_ne!(second, first);
        assert_eq!(table.lookup(first), Err(HandleError::Invalid));
        assert_eq!(table.console(second, RIGHT_WRITE), Ok(()));
    }

    #[test]
    fn tables_of_different_processes_do_not_share_values() {
        let mut a = HandleTable::new(1);
        let mut b = HandleTable::new(2);
        let from_a = a.insert(Object::Console, RIGHT_WRITE).unwrap();
        let from_b = b.insert(Object::Console, RIGHT_WRITE).unwrap();
        assert_ne!(from_a, from_b);
        assert_eq!(b.lookup(from_a), Err(HandleError::Invalid));
        assert_eq!(a.lookup(from_b), Err(HandleError::Invalid));
    }

    #[test]
    fn table_is_bounded_and_process_handles_close_by_pid() {
        let mut table = HandleTable::new(3);
        for _ in 0..MAX_HANDLES {
            assert!(table.insert(Object::Process(5), RIGHT_WAIT).is_ok());
        }
        assert!(!table.has_free_slot());
        assert_eq!(
            table.insert(Object::Console, RIGHT_WRITE),
            Err(HandleError::Full)
        );
        assert_eq!(table.close_process(5), MAX_HANDLES);
        assert_eq!(table.live_count(), 0);
        assert_eq!(table.insert(Object::None, 0), Err(HandleError::Invalid));
    }

    #[test]
    fn batch_insert_rolls_back_after_mid_operation_capacity_failure() {
        let mut table = HandleTable::new(8);
        for _ in 0..MAX_HANDLES - 1 {
            table.insert(Object::Console, RIGHT_WRITE).unwrap();
        }
        let before = table.live_count();
        let mut issued = [0; 2];
        assert_eq!(
            table.insert_batch(
                &[
                    (Object::Cell(CellId::for_tests(2)), RIGHT_READ),
                    (Object::Cell(CellId::for_tests(2)), RIGHT_WRITE),
                ],
                &mut issued,
            ),
            Err(HandleError::Full)
        );
        assert_eq!(table.live_count(), before);
        assert_eq!(table.lookup(issued[0]), Err(HandleError::Invalid));
    }

    #[test]
    fn batch_insert_rolls_back_an_invalid_later_entry() {
        let mut table = HandleTable::new(9);
        let before = table.live_count();
        let mut issued = [0; 2];
        assert_eq!(
            table.insert_batch(
                &[(Object::Console, RIGHT_WRITE), (Object::None, 0)],
                &mut issued,
            ),
            Err(HandleError::Invalid)
        );
        assert_eq!(table.live_count(), before);
        assert_eq!(table.lookup(issued[0]), Err(HandleError::Invalid));
    }
}

#[cfg(test)]
mod mixed_capacity_tests {
    use super::*;
    #[test]
    fn upper_half_handles_have_distinct_tags_and_exact_exhaustion_reuse() {
        let mut table = HandleTable::new(9);
        let mut handles = [0u64; 128];
        for handle in &mut handles {
            *handle = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        }
        assert_eq!(
            table.insert(Object::Console, RIGHT_WRITE),
            Err(HandleError::Full)
        );
        assert_eq!(table.live_count(), 128);
        for &handle in &handles {
            assert_eq!(table.lookup(handle).unwrap().object, Object::Console);
        }
        let old = handles[100];
        table.close(old).unwrap();
        let replacement = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        assert_ne!(old, replacement);
        assert_eq!(old & INDEX_MASK, replacement & INDEX_MASK);
        assert!(table.lookup(old).is_err());
        assert_eq!(table.live_count(), 128);
        assert_eq!(absd_abi::syscall::MAX_SPAWN_HANDLES, 64);
    }
}

#[cfg(test)]
mod staged_receiver_tests {
    use super::*;
    #[test]
    fn one_free_slot_cannot_reserve_half_a_pair() {
        let mut t = HandleTable::new(1);
        for _ in 0..MAX_HANDLES - 1 {
            t.insert(Object::Console, RIGHT_WRITE).unwrap();
        }
        assert_eq!(t.reserve_fsd_pair(), Err(HandleError::Full));
        assert_eq!(t.reserved_count(), 0);
        assert!(t.insert(Object::Console, RIGHT_WRITE).is_ok());
    }
    #[test]
    fn pair_excludes_ordinary_inserts_and_redeems_exactly_once() {
        let mut t = HandleTable::new(1);
        let r = t.reserve_fsd_pair().unwrap();
        for _ in 0..MAX_HANDLES - 2 {
            t.insert(Object::Console, RIGHT_WRITE).unwrap();
        }
        assert!(!t.has_free_slot());
        assert_eq!(t.live_count(), MAX_HANDLES - 2);
        assert_eq!(t.reserved_count(), 2);
        assert_eq!(
            t.insert(Object::Console, RIGHT_WRITE),
            Err(HandleError::Full)
        );
        let mut pipe_table = crate::object::PipeTable::boxed_for_test();
        let pipes = [
            pipe_table.create(RIGHT_WRITE).unwrap(),
            pipe_table.create(RIGHT_READ).unwrap(),
        ];
        let h = t.install_fsd_pair(r, pipes).unwrap();
        assert_eq!(t.lookup(h[0]).unwrap().object, Object::Pipe(pipes[0]));
        assert_eq!(t.lookup(h[0]).unwrap().rights, RIGHT_WRITE);
        assert_eq!(t.lookup(h[1]).unwrap().object, Object::Pipe(pipes[1]));
        assert_eq!(t.lookup(h[1]).unwrap().rights, RIGHT_READ);
        assert_eq!(t.live_count(), MAX_HANDLES);
        assert_eq!(t.reserved_count(), 0);
        assert_eq!(t.install_fsd_pair(r, pipes), Err(HandleError::Invalid));
        assert_eq!(t.cancel_fsd_pair(r), Err(HandleError::Invalid));
    }
    #[test]
    fn stale_or_foreign_pair_cannot_cancel_or_redeem_a_successor() {
        let mut a = HandleTable::new(1);
        let mut b = HandleTable::new(2);
        let old = a.reserve_fsd_pair().unwrap();
        a.cancel_fsd_pair(old).unwrap();
        let current = a.reserve_fsd_pair().unwrap();
        let foreign = b.reserve_fsd_pair().unwrap();
        let mut pipe_table = crate::object::PipeTable::boxed_for_test();
        let pipes = [
            pipe_table.create(RIGHT_WRITE).unwrap(),
            pipe_table.create(RIGHT_READ).unwrap(),
        ];
        for bad in [old, foreign] {
            assert_eq!(a.cancel_fsd_pair(bad), Err(HandleError::Invalid));
            assert_eq!(a.install_fsd_pair(bad, pipes), Err(HandleError::Invalid));
            assert_eq!(a.reserved_count(), 2);
            assert_eq!(a.live_count(), 0);
        }
        a.cancel_fsd_pair(current).unwrap();
        assert_eq!(a.reserved_count(), 0);
        assert_eq!(b.reserved_count(), 2);
    }
}

#[cfg(test)]
mod outbound_move_tests {
    use super::*;
    use crate::object::PipeTable;
    fn fixture() -> (std::boxed::Box<PipeTable>, HandleTable, [u64; 4]) {
        let mut pipes = PipeTable::boxed_for_test();
        let mut table = HandleTable::new(7);
        let request = pipes.create(RIGHT_READ).unwrap();
        let reply = pipes.create(RIGHT_WRITE).unwrap();
        pipes.retain(request, false, true).unwrap();
        pipes.retain(reply, true, false).unwrap();
        let server_request = table.insert(Object::Pipe(request), RIGHT_READ).unwrap();
        let server_reply = table.insert(Object::Pipe(reply), RIGHT_WRITE).unwrap();
        let request_write = table.insert(Object::Pipe(request), RIGHT_WRITE).unwrap();
        let reply_read = table.insert(Object::Pipe(reply), RIGHT_READ).unwrap();
        (
            pipes,
            table,
            [request_write, reply_read, server_request, server_reply],
        )
    }
    #[test]
    fn move_then_receiver_install_and_close_has_one_reference_owner() {
        let (mut pipes, mut issuer, h) = fixture();
        let request = issuer.pipe(h[0], RIGHT_WRITE).unwrap();
        let reply = issuer.pipe(h[1], RIGHT_READ).unwrap();
        let before = [pipes.status(request).unwrap(), pipes.status(reply).unwrap()];
        let moved = issuer.move_fsd_pair(h[0], h[1], h[2], h[3]).unwrap();
        assert_eq!(issuer.lookup(h[0]), Err(HandleError::Invalid));
        assert_eq!(issuer.lookup(h[1]), Err(HandleError::Invalid));
        assert!(issuer.lookup(h[2]).is_ok() && issuer.lookup(h[3]).is_ok());
        assert_eq!(issuer.live_count(), 2);
        assert_eq!(
            [pipes.status(request).unwrap(), pipes.status(reply).unwrap()],
            before
        );
        assert_eq!(moved[0].object, Object::Pipe(request));
        assert_eq!(moved[1].object, Object::Pipe(reply));
        let mut receiver = HandleTable::new(9);
        let reservation = receiver.reserve_fsd_pair().unwrap();
        let child = receiver
            .install_fsd_pair(reservation, [request, reply])
            .unwrap();
        assert_eq!(
            [pipes.status(request).unwrap(), pipes.status(reply).unwrap()],
            before
        );
        for h in child {
            let held = receiver.close(h).unwrap();
            let Object::Pipe(id) = held.object else {
                panic!("pipe expected")
            };
            pipes
                .release(
                    id,
                    held.rights & RIGHT_READ != 0,
                    held.rights & RIGHT_WRITE != 0,
                )
                .unwrap();
        }
        assert_eq!(pipes.status(request).unwrap().writers, 0);
        assert_eq!(pipes.status(reply).unwrap().readers, 0);
        assert_eq!(issuer.live_count(), 2);
    }
    #[test]
    fn invalid_foreign_rights_or_server_endpoint_never_moves_half_a_pair() {
        let (_, mut table, h) = fixture();
        let before = table;
        let mut foreign = HandleTable::new(99);
        let wrong = foreign.insert(Object::Console, RIGHT_READ).unwrap();
        for args in [
            [h[0], h[1] ^ 0x100, h[2], h[3]],
            [h[0], wrong, h[2], h[3]],
            [h[0], h[3], h[2], h[1]],
            [h[0], h[1], h[3], h[2]],
        ] {
            assert!(
                table
                    .move_fsd_pair(args[0], args[1], args[2], args[3])
                    .is_err()
            );
            assert_eq!(table, before);
        }
    }
    #[test]
    fn extra_local_client_keeper_refuses_without_changing_table() {
        let (mut pipes, mut table, h) = fixture();
        let (extra, object) = table.duplicate(h[0], RIGHT_WRITE).unwrap();
        let Object::Pipe(id) = object else {
            panic!("pipe expected")
        };
        pipes.retain(id, false, true).unwrap();
        let before = table;
        assert!(table.move_fsd_pair(h[0], h[1], h[2], h[3]).is_err());
        assert_eq!(table, before);
        assert!(table.lookup(extra).is_ok());
        assert_eq!(pipes.status(id).unwrap().writers, 2);
    }
}
