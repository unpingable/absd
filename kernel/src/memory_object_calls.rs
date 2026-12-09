//! The memory-object calls (feature `memory-object-experiment`, private
//! numbers 0x7f90-0x7f97, docs/MEMORY-OBJECTS.md). Compiled into the library
//! so the host tests drive the same code as the kernel; everything outside
//! the tables (page-table writes, the CPU predicate, invalidation, the log)
//! comes through [`Machine`].
//!
//! Order within every direct Stage 1 call: refuse, then mutate. A refusal
//! changes nothing. The acknowledged-SMP branch instead records every break
//! and pending obligation, returns `ERROR_AGAIN` on timeout, and resumes only
//! the identical request.
//!
//! Exclusion (Stage 1, a temporary implementation bound): rule E2 refuses
//! every call off the bootstrap CPU, and the boot latch refuses after an AP
//! starts. Clearing entries and invalidating them on this CPU is then a
//! complete translation fence. The acknowledged branch admits calls on either
//! CPU and adds per-root IPI and return fences. Rule E1 (the kernel's
//! user-memory primitives refuse shared pages) is independent of both.

use crate::handle::{MEMORY_RIGHTS, Object, RIGHT_KILL, RIGHT_READ, RIGHT_WRITE, Rights};
use crate::layout::USER_HEAP_BASE;
use crate::memory::{FrameAllocator, FrameOwner, PAGE_SIZE};
#[cfg(feature = "executable-memory-experiment")]
use crate::memory_object::PROT_EXEC;
use crate::memory_object::{
    Ended, Error, Holders, Identity, Mapping, MappingState, MemoryId, MemoryObjects, ObjectState,
    PROT_READ, PROT_WRITE, Scope,
};
use crate::memory_object_abi::{
    MAP_REQUEST_BYTES, MAPPING_INFO_BYTES, MEM_ERROR_OCCUPIED, MEM_MAP_FIXED, MEM_MAPPING_MAPPED,
    MEM_MAPPING_REVOKED, MEM_OBJECT_MAX_PAGES, MEM_REVOKE_ALL_OTHERS, MEM_REVOKE_HOLDER,
    MEM_SCOPE_CREATOR, MEM_STATE_DEAD, MEM_STATE_LIVE, MapRequest, MappingInfo, OBJECT_INFO_BYTES,
    ObjectInfo, REVOKE_REQUEST_BYTES, RevokeRequest, SYS_MEM_CREATE, SYS_MEM_INFO, SYS_MEM_MAP,
    SYS_MEM_MAPPINGS, SYS_MEM_PROTECT, SYS_MEM_REVOKE, SYS_MEM_TAKE_CUSTODY, SYS_MEM_UNMAP,
};
use crate::process::{AddressSpace, ProcessTable};
use crate::runtime_memory::{
    Ack, Completion, Protection, Request, ReturnRegistration, ReturnToken, Runtime, Start,
    TransitionKind,
};
use crate::syscall::{
    ERROR_AGAIN, ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_NO_MEMORY, ERROR_NOT_FOUND,
    ERROR_NOT_IMPLEMENTED, ERROR_RIGHTS, ERROR_STALE, ERROR_TOO_MANY_HANDLES,
};
use crate::user_memory::{copy_from_user, copy_to_user};

/// The manage right on a memory handle.
pub const RIGHT_MANAGE: Rights = RIGHT_KILL;

/// Private continuation between the production wrapper's separate borrow scopes.
pub const RUNTIME_WAIT_RETRY: i64 = i64::MIN;

/// Why a range cannot take a shared mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement {
    /// Unaligned or outside the user region.
    Bad,
    /// One target entry is not exactly zero.
    Occupied,
}

/// The Stage 1 boot bound: memory objects exist only in a boot in which no
/// application processor was ever admitted. One CPU runs every kernel entry
/// and every user task, so whoever changes a mapping is the only possible
/// reader of the translations it changes. A temporary implementation
/// bound, enforced here rather than assumed.
///
/// The latch is one-way and is set before the processor is started. It
/// cannot be set once an object exists: admitting a processor then would
/// make teardown on that processor possible, so that transition is refused
/// by stopping.
pub struct SingleCpuBoot(core::sync::atomic::AtomicBool);

impl SingleCpuBoot {
    pub const fn new() -> Self {
        Self(core::sync::atomic::AtomicBool::new(false))
    }
    /// An application processor is about to be started.
    pub fn admit_application_processor(&self, objects: &MemoryObjects) {
        assert_eq!(
            objects.counts(),
            (0, 0),
            "application processor admitted while memory objects exist"
        );
        self.0.store(true, core::sync::atomic::Ordering::Release);
    }
    /// Whether the bound still holds: no application processor was admitted.
    pub fn holds(&self) -> bool {
        !self.0.load(core::sync::atomic::Ordering::Acquire)
    }
}

impl Default for SingleCpuBoot {
    fn default() -> Self {
        Self::new()
    }
}

/// What the calls need from outside the tables. The kernel implements it
/// over `vm.rs` and the processor; the host tests over the same `vm.rs` and
/// an owned arena.
pub trait Machine {
    /// The boot bound: no application processor was admitted in this boot.
    fn single_cpu_boot(&self) -> bool;
    /// Rule E2's predicate.
    fn on_bootstrap_cpu(&self) -> bool;
    /// End of the anonymous window `map` would search for this process.
    fn heap_search_end(&self, slot: usize, pid: u32, reserved: bool) -> u64 {
        let _ = (slot, pid);
        crate::frame_geometry::heap_search_end(reserved)
    }
    /// Drops this CPU's translation for one page.
    fn invalidate(&mut self, address: u64);
    /// One kernel log line.
    fn log(&mut self, line: core::fmt::Arguments<'_>);
    fn acknowledged_smp(&self) -> bool {
        false
    }
    fn runtime_current_cpu(&self) -> u8 {
        0
    }
    fn runtime_flush_root(&mut self, root: u64, base: u64, pages: u64) {
        let _ = (root, base, pages);
    }
    fn runtime_publish(&mut self, request: Request, sequence: u64, waiting: u64, resume: bool) {
        let _ = (request, sequence, waiting, resume);
    }
    fn runtime_ack(&mut self, cpu: u8) -> Option<(u64, u64)> {
        let _ = cpu;
        None
    }
    fn runtime_wait(&mut self) -> bool {
        false
    }
    fn runtime_serialize(&mut self) {}
    fn runtime_complete(&mut self) {}
    /// # Safety
    /// `space` is a valid owned hierarchy, serialized by the caller.
    unsafe fn find_unmapped_run(
        &self,
        space: &AddressSpace,
        base: u64,
        end: u64,
        count: u64,
    ) -> Option<u64>;
    /// New page-table frames the range needs; refuses unless every target
    /// entry is exactly zero.
    /// # Safety
    /// As for `find_unmapped_run`.
    unsafe fn shared_mapping_tables(
        &self,
        space: &AddressSpace,
        address: u64,
        pages: u64,
    ) -> Result<usize, Placement>;
    /// # Safety
    /// As for `find_unmapped_run`; `frame` is a frame of the mapped object.
    #[allow(clippy::too_many_arguments)]
    unsafe fn map_shared_page(
        &mut self,
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool;
    /// # Safety
    /// As for `map_shared_page`.
    unsafe fn protect_shared_page(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool;
    /// # Safety
    /// As for `find_unmapped_run`.
    unsafe fn tombstone_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool;
    /// # Safety
    /// As for `find_unmapped_run`.
    unsafe fn unmap_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool;

    #[cfg(feature = "executable-memory-experiment")]
    fn synchronize_instructions(&mut self);
    /// # Safety
    /// As for `map_shared_page`; `frame` belongs to the mapped object and the
    /// caller has enforced object-level W^X and target placement.
    #[cfg(feature = "executable-memory-experiment")]
    #[allow(clippy::too_many_arguments)]
    unsafe fn map_shared_page_exec(
        &mut self,
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> bool;
    /// # Safety
    /// As for `map_shared_page_exec`; the entry was preflighted and the
    /// caller synchronizes every affected translation/instruction stream.
    #[cfg(feature = "executable-memory-experiment")]
    unsafe fn protect_shared_page_exec(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> bool;
    /// # Safety
    /// `space` is a valid hierarchy serialized by the caller; `frame` is the
    /// object frame expected at `address`.
    unsafe fn shared_page_matches(&self, space: &AddressSpace, address: u64, frame: u64) -> bool;
}

/// Everything one call may touch.
pub struct Kernel<'a, M: Machine> {
    pub table: &'a mut ProcessTable,
    pub frames: &'a mut FrameAllocator,
    pub objects: &'a mut MemoryObjects,
    pub machine: &'a mut M,
    pub runtime: &'a mut Runtime,
    pub wait_retry: bool,
}

fn runtime_request(
    root: u64,
    kind: TransitionKind,
    base: u64,
    pages: u64,
    protection: u8,
) -> Request {
    let target = match protection {
        0 => Protection::NONE,
        PROT_READ => Protection::R,
        value if value == PROT_READ | PROT_WRITE => Protection::RW,
        #[cfg(feature = "executable-memory-experiment")]
        value if value == PROT_READ | PROT_EXEC => Protection::RX,
        _ => unreachable!("validated memory protection"),
    };
    Request {
        root,
        kind,
        base,
        pages,
        target,
    }
}

fn error(error: Error) -> i64 {
    match error {
        Error::Invalid | Error::ScopeFixed | Error::StillMapped => ERROR_INVALID,
        Error::NoMemory => ERROR_NO_MEMORY,
        Error::Stale => ERROR_STALE,
        Error::Rights => ERROR_RIGHTS,
    }
}

fn log_end<M: Machine>(machine: &mut M, ended: Ended) {
    machine.log(format_args!(
        "MEM END reason={} id={} generation={} custodian={} frames={} handles={} mappings={}",
        ended.reason.name(),
        ended.index,
        ended.generation,
        ended.custodian.pid,
        ended.frames,
        ended.handles,
        ended.mappings
    ));
}

/// The reference a new handle to `id` holds (duplicate, spawn copy).
pub fn handle_retained(objects: &mut MemoryObjects, id: MemoryId) {
    objects.retain_handle(id);
}

/// A handle to `id` is gone: close, or its holder's teardown.
///
/// # Safety
/// As for `MemoryObjects::create`.
pub unsafe fn handle_released<M: Machine>(
    objects: &mut MemoryObjects,
    frames: &mut FrameAllocator,
    machine: &mut M,
    id: MemoryId,
) {
    if let Some(ended) = unsafe { objects.release_handle(frames, id) } {
        log_end(machine, ended);
    }
}

/// Replaces every entry of a record with a tombstone and drops this CPU's
/// translations. The acknowledged branch completes the other CPUs separately.
unsafe fn fence<M: Machine>(machine: &mut M, space: &mut AddressSpace, mapping: &Mapping) {
    for page in 0..u64::from(mapping.pages) {
        let address = mapping.base + page * PAGE_SIZE;
        if !unsafe { machine.tombstone_shared_page(space, address) } {
            panic!(
                "memory object record of pid {} has no shared entry at {address:#x}",
                mapping.mapper.pid
            );
        }
        machine.invalidate(address);
    }
    #[cfg(feature = "executable-memory-experiment")]
    if mapping.max_protection & PROT_EXEC != 0 && !cfg!(absd_mutant_exec_no_isync) {
        machine.synchronize_instructions();
    }
}

/// The departing root cannot execute again. Remove its live shared leaves
/// before releasing any object frames or running the kernel's root audit.
unsafe fn tombstone_exiting<M: Machine>(
    objects: &MemoryObjects,
    machine: &mut M,
    exiting: Identity,
    space: &mut AddressSpace,
) {
    for record in 0..crate::memory_object_abi::MEM_MAPPINGS {
        let Some(mapping) = objects
            .mapping(record)
            .filter(|mapping| mapping.mapper == exiting)
        else {
            continue;
        };
        for page in 0..u64::from(mapping.pages) {
            let address = mapping.base + page * PAGE_SIZE;
            let frame =
                unsafe { objects.frame(mapping.object_index(), mapping.first_page + page as u32) }
                    .unwrap_or(0);
            assert!(
                unsafe { machine.shared_page_matches(space, address, frame) },
                "exiting mapper has a shared leaf outside its object"
            );
            assert!(unsafe { machine.tombstone_shared_page(space, address) });
        }
    }
}

/// Memory-object part of a process's teardown, before its address space is
/// destroyed and before its handles drain. `space_of` gives the address
/// space of another live process; a mapper other than `exiting` is never on
/// a CPU here (rule E2), which `space_of` asserts in the kernel.
///
/// # Safety
/// As for `MemoryObjects::create`; pointers from `space_of` are valid,
/// serialized and distinct by identity. The departing root cannot return to user mode.
pub unsafe fn process_exit<M: Machine>(
    objects: &mut MemoryObjects,
    frames: &mut FrameAllocator,
    machine: &mut M,
    exiting: Identity,
    mut space_of: impl FnMut(Identity) -> Option<*mut AddressSpace>,
) {
    let space = space_of(exiting).expect("exiting mapper lost its address space");
    unsafe { tombstone_exiting(objects, machine, exiting, &mut *space) };
    // Two separate uses of the machine inside one call: split with a cell.
    let machine = core::cell::RefCell::new(machine);
    unsafe {
        objects.process_exit(
            frames,
            exiting,
            |mapping| {
                // The exiting process's own entries go with its tables.
                if mapping.mapper == exiting {
                    return;
                }
                let Some(space) = space_of(mapping.mapper) else {
                    panic!(
                        "memory object record outlived its mapper pid {}",
                        mapping.mapper.pid
                    );
                };
                fence(*machine.borrow_mut(), &mut *space, mapping);
            },
            |ended| log_end(*machine.borrow_mut(), ended),
        )
    };
}

impl<M: Machine> Kernel<'_, M> {
    fn runtime_obligations(&self, current: usize, root: u64) -> (u64, u64) {
        let mut active = 0;
        let mut returners = 0;
        for (slot, process) in self.table.entries.iter().enumerate() {
            if process.pid == 0
                || process.address_space.root != root
                || !process.is_live()
                || slot == current
            {
                continue;
            }
            if let Some(claim) = process.cpu_owner {
                active |= 1u64 << claim.cpu;
            } else {
                assert!(slot < 64);
                returners |= 1u64 << slot;
            }
        }
        (active, returners)
    }

    pub(crate) fn transition_begin(
        &mut self,
        current: usize,
        request: Request,
    ) -> Result<Start, i64> {
        self.transition_begin_kind(current, request, false)
    }

    fn transition_begin_kind(
        &mut self,
        current: usize,
        request: Request,
        for_exit: bool,
    ) -> Result<Start, i64> {
        let (mut active, returners) = self.runtime_obligations(current, request.root);
        let local_cpu = self.machine.runtime_current_cpu();
        if self.table.entries[current].address_space.root == request.root {
            active |= 1u64 << local_cpu;
        }
        let start = if for_exit {
            self.runtime
                .begin_exit_request(request, active, returners, local_cpu)
        } else {
            self.runtime.begin(request, active, returners, local_cpu)
        }
        .map_err(|_| ERROR_AGAIN)?;
        if let Start::New(sequence) = start {
            for slot in 0..self.table.entries.len() {
                if returners & (1u64 << slot) == 0 {
                    continue;
                }
                self.table.entries[slot].runtime_return = Some(ReturnRegistration {
                    token: ReturnToken {
                        root: request.root,
                        sequence,
                        process: slot as u8,
                    },
                    base: request.base,
                    pages: request.pages,
                });
            }
        }
        Ok(start)
    }

    pub fn exit_transition_begin(
        &mut self,
        current: usize,
        request: Request,
    ) -> Result<Start, i64> {
        self.transition_begin_kind(current, request, true)
    }

    pub(crate) fn transition_publish(&mut self, request: Request, start: Start) {
        let sequence = match start {
            Start::New(sequence) | Start::Resume(sequence) => sequence,
        };
        let transition = self
            .runtime
            .spaces
            .transition(request.root)
            .expect("published runtime transition");
        for slot in 0..self.table.entries.len() {
            if transition.returners & (1u64 << slot) == 0 {
                continue;
            }
            self.machine
                .runtime_flush_root(request.root, request.base, request.pages);
            let token = ReturnToken {
                root: request.root,
                sequence,
                process: slot as u8,
            };
            assert!(self.runtime.spaces.return_fence(token).is_some());
        }
        let waiting = self
            .runtime
            .spaces
            .transition(request.root)
            .expect("runtime transition during publish")
            .waiting_cpus;
        let resume = matches!(start, Start::Resume(_));
        if !resume || !self.wait_retry {
            self.machine
                .runtime_publish(request, sequence, waiting, resume);
        }
        if resume && !self.wait_retry {
            self.machine.log(format_args!(
                "MEM TRANSITION RESUME root={:#x} sequence={} waiting={}",
                request.root, sequence, waiting,
            ));
        }
    }

    pub(crate) fn transition_wait(&mut self, request: Request) -> Result<(), i64> {
        let waiting = self
            .runtime
            .spaces
            .transition(request.root)
            .expect("runtime transition during wait")
            .waiting_cpus;
        for cpu in 0..crate::runtime_memory::CPU_LIMIT {
            let bit = 1u64 << cpu;
            if waiting & bit == 0 {
                continue;
            }
            if let Some((root, sequence)) = self.machine.runtime_ack(cpu as u8) {
                self.runtime.spaces.acknowledge(Ack {
                    root,
                    sequence,
                    cpu: cpu as u8,
                });
            }
        }
        if self.runtime.spaces.ready(request) == Some(true) {
            self.machine.runtime_serialize();
            return Ok(());
        }
        if self.machine.runtime_wait() {
            return Err(RUNTIME_WAIT_RETRY);
        }
        let waiting = self
            .runtime
            .spaces
            .transition(request.root)
            .map_or(0, |transition| transition.waiting_cpus);
        self.machine.log(format_args!(
            "MEM TRANSITION PENDING root={:#x} waiting={}",
            request.root, waiting,
        ));
        Err(ERROR_AGAIN)
    }

    fn transition_commit_record(
        &mut self,
        request: Request,
        revocation: Option<(usize, Identity)>,
    ) {
        assert_eq!(
            self.runtime.finish(request),
            Some(Completion::Complete),
            "undischarged runtime transition committed"
        );
        self.machine.runtime_complete();
        if let Some((index, mapper)) = revocation {
            self.machine.log(format_args!(
                "MEM TRANSITION COMPLETE root={:#x} id={} mapper={} kind=revoke",
                request.root, index, mapper.pid,
            ));
        } else {
            self.machine.log(format_args!(
                "MEM TRANSITION COMPLETE root={:#x}",
                request.root,
            ));
        }
    }

    pub(crate) fn transition_commit(&mut self, request: Request) {
        self.transition_commit_record(request, None);
    }

    fn transition_commit_revoke(&mut self, request: Request, index: usize, mapper: Identity) {
        self.transition_commit_record(request, Some((index, mapper)));
    }

    pub fn flush_before_return(&mut self, current: usize) {
        let Some(registration) = self.table.entries[current].runtime_return.take() else {
            return;
        };
        let root = self.table.entries[current].address_space.root;
        self.machine.runtime_flush_root(root, 0, 0);
        self.runtime.spaces.return_fence(registration.token);
    }

    pub fn cpu_departure(&mut self, slot: usize) {
        let process = &self.table.entries[slot];
        let root = process.address_space.root;
        let Some(claim) = process.cpu_owner else {
            return;
        };
        let Some(sequence) = self
            .runtime
            .spaces
            .transition(root)
            .map(|transition| transition.sequence)
        else {
            return;
        };
        self.runtime.spaces.depart(root, sequence, claim.cpu);
    }

    fn object_return_pending(&self, index: usize) -> bool {
        (0..crate::memory_object_abi::MEM_MAPPINGS).any(|record| {
            let Some(mapping) = self.objects.mapping(record) else {
                return false;
            };
            if mapping.object_index() != index {
                return false;
            }
            let Some(slot) = self.slot_of(mapping.mapper) else {
                return false;
            };
            self.table.entries[slot]
                .runtime_return
                .is_some_and(|registration| {
                    registration.token.root == self.table.entries[slot].address_space.root
                })
        })
    }

    /// Acknowledged teardown for one exiting process. Its own return
    /// registration is discharged before the owner check because teardown
    /// prevents that user return. False retains the exact object, request,
    /// custody and process slot for a later scheduler retry.
    pub fn process_exit_smp(&mut self, current: usize) -> bool {
        let exiting = self.identity(current);
        self.table.entries[current].runtime_return = None;
        if !self.runtime.begin_exit(exiting) {
            return false;
        }
        unsafe {
            tombstone_exiting(
                self.objects,
                self.machine,
                exiting,
                &mut self.table.entries[current].address_space,
            );
        }
        while let Some((index, reason)) = self.objects.next_exit_object(exiting) {
            let state = self.objects.info(index).expect("exit object").state;
            if state == ObjectState::Live {
                self.objects
                    .begin_revoking(index, reason)
                    .expect("live exit object");
            }
            while let Some(record) = self.objects.next_revocable(index, Holders::Everyone, 0) {
                let mapping = self.objects.mapping(record).expect("exit mapping");
                if mapping.mapper == exiting {
                    self.objects.mark_revoked(record);
                    continue;
                }
                let slot = self.slot_of(mapping.mapper).expect("exit mapper");
                let root = self.table.entries[slot].address_space.root;
                let transition = runtime_request(
                    root,
                    TransitionKind::Revoke,
                    mapping.base,
                    u64::from(mapping.pages),
                    0,
                );
                let start = match self.exit_transition_begin(current, transition) {
                    Ok(start) => start,
                    Err(_) => return false,
                };
                if matches!(start, Start::New(_)) {
                    unsafe {
                        fence(
                            self.machine,
                            &mut self.table.entries[slot].address_space,
                            &mapping,
                        )
                    };
                }
                self.transition_publish(transition, start);
                if self.transition_wait(transition).is_err() {
                    return false;
                }
                self.objects.mark_revoked(record);
                self.transition_commit_revoke(transition, index, mapping.mapper);
            }
            if self.objects.info(index).expect("exit object").state == ObjectState::Revoking {
                unsafe { self.objects.mark_end_pending(self.frames, index) }
                    .expect("revoked exit object");
                self.machine.log(format_args!(
                    "MEM END PENDING id={} frames={}",
                    index,
                    self.frames.shared_frames(),
                ));
            }
            if self.object_return_pending(index) {
                return false;
            }
            let ended = unsafe { self.objects.complete_end(self.frames, index) }
                .expect("discharged exit object");
            log_end(self.machine, ended);
        }
        while let Some(record) = self.objects.any_record_of(exiting) {
            if let Some(ended) = unsafe { self.objects.remove_mapping(self.frames, record) } {
                log_end(self.machine, ended);
            }
        }
        self.runtime.finish_exit();
        true
    }

    fn identity(&self, slot: usize) -> Identity {
        self.table.entries[slot].identity()
    }

    fn slot_of(&self, who: Identity) -> Option<usize> {
        self.table
            .entries
            .iter()
            .position(|p| p.pid != 0 && p.pid == who.pid && p.incarnation == who.incarnation)
    }

    /// The memory handle `value` names in `slot`'s table, and its rights.
    fn handle(&self, slot: usize, value: u64) -> Result<(MemoryId, Rights), i64> {
        match self.table.entries[slot].handles.lookup(value) {
            Ok(handle) => match handle.object {
                Object::Memory(id) => Ok((id, handle.rights)),
                _ => Err(ERROR_BAD_HANDLE),
            },
            Err(_) => Err(ERROR_BAD_HANDLE),
        }
    }

    /// A usable handle: live object, current generation, holder not revoked.
    fn live(&self, slot: usize, value: u64) -> Result<(MemoryId, usize, Rights), i64> {
        let (id, rights) = self.handle(slot, value)?;
        let index = self.objects.resolve(id).map_err(error)?;
        Ok((id, index, rights))
    }

    /// Dispatches one private call. `current` is the caller's process slot.
    ///
    /// # Safety
    /// The caller holds the kernel's serialization; frames and page tables
    /// are reachable at their own addresses.
    pub unsafe fn call(&mut self, current: usize, number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
        // The boot bound, before anything else, for every number of the
        // block: the facility does not exist in a boot with any application
        // processor. Rule E2 below stays as defence in depth.
        if !self.machine.single_cpu_boot()
            && !self.machine.acknowledged_smp()
            && !cfg!(absd_mutant_memobj_smp_boot)
        {
            return ERROR_NOT_IMPLEMENTED;
        }
        // Rule E2, for every number of the block.
        if !self.machine.on_bootstrap_cpu()
            && !self.machine.acknowledged_smp()
            && !cfg!(absd_mutant_memobj_any_cpu)
        {
            return ERROR_NOT_IMPLEMENTED;
        }
        unsafe {
            match number {
                SYS_MEM_CREATE => self.create(current, a0, a1, a2),
                SYS_MEM_MAP => self.map(current, a0, a1, a2),
                SYS_MEM_UNMAP => self.unmap(current, a0, a1, a2),
                SYS_MEM_PROTECT => self.protect(current, a0, a1, a2),
                SYS_MEM_INFO => self.info(current, a0, a1, a2),
                SYS_MEM_MAPPINGS => self.mappings(current, a0, a1, a2),
                SYS_MEM_REVOKE => self.revoke(current, a0, a1, a2),
                // Reserved for a custody call; no custody change is
                // reachable from userspace in Stage 1.
                SYS_MEM_TAKE_CUSTODY => ERROR_NOT_IMPLEMENTED,
                #[cfg(feature = "executable-memory-experiment")]
                crate::executable_memory_abi::SYS_MEM_SEAL => {
                    crate::executable_memory::seal(self, current, a0, a1, a2)
                }
                #[cfg(feature = "executable-memory-experiment")]
                crate::executable_memory_abi::SYS_EXEC_PROTECT => {
                    crate::executable_memory::protect(self, current, a0, a1, a2)
                }
                _ => ERROR_NOT_IMPLEMENTED,
            }
        }
    }

    unsafe fn create(&mut self, current: usize, pages: u64, scope: u64, zero: u64) -> i64 {
        if zero != 0 {
            return ERROR_INVALID;
        }
        // Any other scope is a named refusal: an object that outlives its
        // creator is declared unsupported, not approximated.
        if scope != MEM_SCOPE_CREATOR {
            return ERROR_NOT_IMPLEMENTED;
        }
        if pages == 0 || pages > MEM_OBJECT_MAX_PAGES {
            return ERROR_INVALID;
        }
        let creator = self.identity(current);
        if self.objects.counts().0 >= crate::memory_object_abi::MEM_OBJECTS {
            return ERROR_NO_MEMORY;
        }
        if !self.table.entries[current].handles.has_free_slot() {
            return ERROR_TOO_MANY_HANDLES;
        }
        let id = match unsafe {
            self.objects
                .create(self.frames, creator, pages, Scope::Creator)
        } {
            Ok(id) => id,
            Err(refusal) => return error(refusal),
        };
        match self.table.entries[current]
            .handles
            .insert(Object::Memory(id), MEMORY_RIGHTS)
        {
            Ok(handle) => {
                self.machine.log(format_args!(
                    "MEM CREATE id={} generation={} pages={} custodian={} scope=creator",
                    id.index(),
                    id.generation(),
                    pages,
                    creator.pid
                ));
                handle as i64
            }
            Err(_) => {
                // Unreachable after the free-slot check; undo rather than leak.
                unsafe { self.objects.release_handle(self.frames, id) };
                ERROR_TOO_MANY_HANDLES
            }
        }
    }

    unsafe fn map(&mut self, current: usize, handle: u64, request: u64, zero: u64) -> i64 {
        if self.machine.acknowledged_smp() && self.runtime.operation().is_some() {
            return ERROR_AGAIN;
        }
        #[cfg(not(feature = "executable-memory-experiment"))]
        if zero != 0 {
            return ERROR_INVALID;
        }
        let mut bytes = [0; MAP_REQUEST_BYTES];
        if unsafe {
            copy_from_user(
                &self.table.entries[current].address_space,
                request,
                &mut bytes,
            )
        }
        .is_err()
        {
            return ERROR_FAULT;
        }
        let request = MapRequest::from_bytes(bytes);
        let (_, index, rights) = match self.live(current, handle) {
            Ok(found) => found,
            Err(refusal) => return refusal,
        };
        // The handle bounds the mapping for its whole life: fixed here,
        // never consulted again, never raised.
        let mut max = 0;
        if rights & RIGHT_READ != 0 {
            max |= PROT_READ;
            if rights & RIGHT_WRITE != 0 {
                max |= PROT_WRITE;
            }
        }
        #[cfg(feature = "executable-memory-experiment")]
        let executable_request = request.protection & u64::from(PROT_EXEC) != 0;
        #[cfg(not(feature = "executable-memory-experiment"))]
        let executable_request = false;
        #[cfg(feature = "executable-memory-experiment")]
        {
            if zero != 0 {
                return ERROR_INVALID;
            }
            if executable_request {
                if let Err(code) = crate::executable_memory::require(self.table, current) {
                    return code;
                }
                max = (max & !PROT_WRITE) | PROT_EXEC;
            }
        }
        #[cfg(not(feature = "executable-memory-experiment"))]
        let _ = executable_request;
        #[cfg(feature = "executable-memory-experiment")]
        let allowed = u64::from(PROT_READ | PROT_WRITE | PROT_EXEC);
        #[cfg(not(feature = "executable-memory-experiment"))]
        let allowed = u64::from(PROT_READ | PROT_WRITE);
        let wanted = request.protection & allowed;
        if wanted as u8 & !max != 0 {
            return ERROR_RIGHTS;
        }
        if request.protection & !allowed != 0
            || !crate::memory_object::valid_protection(request.protection as u8)
            || request.flags & !MEM_MAP_FIXED != 0
        {
            return ERROR_INVALID;
        }
        let protection = request.protection as u8;
        let fixed = request.flags & MEM_MAP_FIXED != 0;
        let mapper = self.identity(current);
        if let Err(refusal) = self.objects.can_map(
            index,
            mapper,
            request.first_page,
            request.pages,
            protection,
            max,
        ) {
            return error(refusal);
        }
        let pages = request.pages;
        let pid = mapper.pid as u32;
        #[cfg(feature = "frame-admission-core")]
        let reserved = self.frames.reservation(pid).is_some();
        #[cfg(not(feature = "frame-admission-core"))]
        let reserved = false;
        // R1: the bound `map` uses for this process, not the whole window.
        let window_end = if cfg!(absd_mutant_memobj_fixed_unbounded) {
            crate::layout::USER_HEAP_END
        } else {
            self.machine.heap_search_end(current, pid, reserved)
        };
        let process = &mut self.table.entries[current];
        let start = process.address_space.heap_hint.max(USER_HEAP_BASE);
        let base = if fixed {
            if !request.address.is_multiple_of(PAGE_SIZE) {
                return ERROR_INVALID;
            }
            request.address
        } else {
            if request.address != 0 {
                return ERROR_INVALID;
            }
            match unsafe {
                self.machine
                    .find_unmapped_run(&process.address_space, start, window_end, pages)
            } {
                Some(base) => base,
                None => return ERROR_NO_MEMORY,
            }
        };
        let Some(end) = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| base.checked_add(bytes))
        else {
            return ERROR_INVALID;
        };
        if base < USER_HEAP_BASE
            || end > window_end
            || !(0..pages).all(|page| {
                #[cfg(feature = "executable-memory-experiment")]
                if executable_request {
                    return process.runtime_region_allows(
                        mapper,
                        base + page * PAGE_SIZE,
                        protection & PROT_WRITE != 0,
                        true,
                    );
                }
                process.region_allows(mapper, base + page * PAGE_SIZE, true, false)
            })
        {
            return ERROR_INVALID;
        }
        // R3: every target entry exactly zero, for the whole range, before
        // the first write.
        let tables = match unsafe {
            self.machine
                .shared_mapping_tables(&process.address_space, base, pages)
        } {
            Ok(tables) => tables,
            Err(Placement::Occupied) => return MEM_ERROR_OCCUPIED,
            Err(Placement::Bad) => return ERROR_INVALID,
        };
        if tables != 0
            && !self
                .frames
                .can_allocate_pages(FrameOwner::PageTable(pid), tables)
        {
            return ERROR_NO_MEMORY;
        }
        for page in 0..pages {
            // R5: the frame comes only from the object's own list.
            let mapped = match unsafe {
                self.objects
                    .frame(index, (request.first_page + page) as u32)
            } {
                Some(frame) => unsafe {
                    #[cfg(feature = "executable-memory-experiment")]
                    {
                        self.machine.map_shared_page_exec(
                            self.frames,
                            &mut process.address_space,
                            pid,
                            base + page * PAGE_SIZE,
                            frame,
                            protection & PROT_READ != 0,
                            protection & PROT_WRITE != 0,
                            executable_request,
                        )
                    }
                    #[cfg(not(feature = "executable-memory-experiment"))]
                    {
                        self.machine.map_shared_page(
                            self.frames,
                            &mut process.address_space,
                            pid,
                            base + page * PAGE_SIZE,
                            frame,
                            protection & PROT_READ != 0,
                            protection & PROT_WRITE != 0,
                        )
                    }
                },
                None => false,
            };
            if !mapped {
                // Only the leaf-table bound can refuse here. Nothing ran
                // on these entries yet; take them out again.
                for undo in 0..page {
                    let address = base + undo * PAGE_SIZE;
                    unsafe {
                        self.machine
                            .unmap_shared_page(&mut process.address_space, address)
                    };
                    self.machine.invalidate(address);
                }
                return ERROR_NO_MEMORY;
            }
        }
        if self
            .objects
            .add_mapping(
                index,
                mapper,
                base,
                request.first_page,
                pages,
                protection,
                max,
            )
            .is_err()
        {
            for undo in 0..pages {
                let address = base + undo * PAGE_SIZE;
                unsafe {
                    self.machine
                        .unmap_shared_page(&mut process.address_space, address)
                };
                self.machine.invalidate(address);
            }
            return ERROR_NO_MEMORY;
        }
        if !fixed && base == start {
            process.address_space.heap_hint = end;
        }
        #[cfg(feature = "executable-memory-experiment")]
        if executable_request && !cfg!(absd_mutant_exec_no_isync) {
            self.machine.synchronize_instructions();
        }
        base as i64
    }

    unsafe fn unmap(&mut self, current: usize, address: u64, pages: u64, zero: u64) -> i64 {
        if zero != 0 {
            return ERROR_INVALID;
        }
        let mapper = self.identity(current);
        // Exactly one whole record of the caller, mapped or revoked.
        let Some(record) = self.objects.find(mapper, address, pages) else {
            return ERROR_INVALID;
        };
        let mapping = self.objects.mapping(record).expect("found mapping");
        if self.machine.acknowledged_smp() && mapping.state == MappingState::Mapped {
            let root = self.table.entries[current].address_space.root;
            let transition = runtime_request(root, TransitionKind::Unmap, address, pages, 0);
            let start = match self.transition_begin(current, transition) {
                Ok(start) => start,
                Err(code) => return code,
            };
            if matches!(start, Start::New(_)) {
                let process = &mut self.table.entries[current];
                for page in 0..pages {
                    let at = address + page * PAGE_SIZE;
                    if !unsafe {
                        self.machine
                            .unmap_shared_page(&mut process.address_space, at)
                    } {
                        panic!(
                            "memory object record of pid {} has no shared entry at {at:#x}",
                            mapper.pid
                        );
                    }
                    self.machine.invalidate(at);
                }
            }
            #[cfg(feature = "executable-memory-experiment")]
            if mapping.max_protection & PROT_EXEC != 0 && !cfg!(absd_mutant_exec_no_isync) {
                self.machine.synchronize_instructions();
            }
            self.transition_publish(transition, start);
            if let Err(code) = self.transition_wait(transition) {
                return code;
            }
            self.transition_commit(transition);
            if address < self.table.entries[current].address_space.heap_hint {
                self.table.entries[current].address_space.heap_hint = address;
            }
            if let Some(ended) = unsafe { self.objects.remove_mapping(self.frames, record) } {
                log_end(self.machine, ended);
            }
            return 0;
        }
        let process = &mut self.table.entries[current];
        for page in 0..pages {
            let at = address + page * PAGE_SIZE;
            if !unsafe {
                self.machine
                    .unmap_shared_page(&mut process.address_space, at)
            } {
                panic!(
                    "memory object record of pid {} has no shared entry at {at:#x}",
                    mapper.pid
                );
            }
            self.machine.invalidate(at);
        }
        #[cfg(feature = "executable-memory-experiment")]
        if mapping.max_protection & PROT_EXEC != 0 && !cfg!(absd_mutant_exec_no_isync) {
            self.machine.synchronize_instructions();
        }
        if address < process.address_space.heap_hint {
            process.address_space.heap_hint = address;
        }
        if let Some(ended) = unsafe { self.objects.remove_mapping(self.frames, record) } {
            log_end(self.machine, ended);
        }
        0
    }

    unsafe fn protect(&mut self, current: usize, address: u64, pages: u64, protection: u64) -> i64 {
        let mapper = self.identity(current);
        let Some(record) = self.objects.find(mapper, address, pages) else {
            return ERROR_INVALID;
        };
        let mapping = self.objects.mapping(record).expect("found record");
        if mapping.state != MappingState::Mapped || protection > 0xff {
            return ERROR_INVALID;
        }
        #[cfg(feature = "executable-memory-experiment")]
        if mapping.max_protection & PROT_EXEC != 0 {
            return ERROR_RIGHTS;
        }
        if let Err(refusal) = self.objects.can_set_protection(record, protection as u8) {
            return error(refusal);
        }
        if self.machine.acknowledged_smp() {
            let root = self.table.entries[current].address_space.root;
            let transition = runtime_request(
                root,
                TransitionKind::Protect,
                address,
                pages,
                protection as u8,
            );
            let start = match self.transition_begin(current, transition) {
                Ok(start) => start,
                Err(code) => return code,
            };
            if matches!(start, Start::New(_)) {
                let process = &mut self.table.entries[current];
                for page in 0..pages {
                    let at = address + page * PAGE_SIZE;
                    let rewritten = unsafe {
                        self.machine.protect_shared_page(
                            &mut process.address_space,
                            at,
                            self.objects
                                .frame(mapping.object_index(), mapping.first_page + page as u32)
                                .expect("mapping outside its object"),
                            false,
                            false,
                        )
                    };
                    assert!(rewritten, "shared break preflight diverged");
                    self.machine.invalidate(at);
                }
            }
            self.transition_publish(transition, start);
            if let Err(code) = self.transition_wait(transition) {
                return code;
            }
            let process = &mut self.table.entries[current];
            for page in 0..pages {
                let at = address + page * PAGE_SIZE;
                let frame = unsafe {
                    self.objects
                        .frame(mapping.object_index(), mapping.first_page + page as u32)
                }
                .expect("mapping outside its object");
                let rewritten = unsafe {
                    self.machine.protect_shared_page(
                        &mut process.address_space,
                        at,
                        frame,
                        protection as u8 & PROT_READ != 0,
                        protection as u8 & PROT_WRITE != 0,
                    )
                };
                assert!(rewritten, "shared make preflight diverged");
                self.machine.invalidate(at);
            }
            self.objects
                .set_protection(record, protection as u8)
                .expect("preflighted shared protection");
            self.transition_commit(transition);
            return 0;
        }
        // Within the maximum fixed at map time; the handle is not consulted.
        if let Err(refusal) = self.objects.set_protection(record, protection as u8) {
            return error(refusal);
        }
        let protection = protection as u8;
        let process = &mut self.table.entries[current];
        for page in 0..pages {
            let at = address + page * PAGE_SIZE;
            // The same frame again, from the object's list: contents are
            // whatever they were. Nothing is allocated or freed.
            let rewritten = match unsafe {
                self.objects
                    .frame(mapping.object_index(), mapping.first_page + page as u32)
            } {
                Some(frame) => unsafe {
                    self.machine.protect_shared_page(
                        &mut process.address_space,
                        at,
                        frame,
                        protection & PROT_READ != 0,
                        protection & PROT_WRITE != 0,
                    )
                },
                None => false,
            };
            if !rewritten {
                panic!(
                    "memory object record of pid {} has no shared entry at {at:#x}",
                    mapper.pid
                );
            }
            self.machine.invalidate(at);
        }
        0
    }

    unsafe fn info(&mut self, current: usize, handle: u64, out: u64, zero: u64) -> i64 {
        if zero != 0 {
            return ERROR_INVALID;
        }
        let bytes = if handle == 0 {
            let (objects, mappings) = self.objects.counts();
            ObjectInfo::global(
                objects as u64,
                mappings as u64,
                self.frames.shared_frames() as u64,
            )
        } else {
            // Any right suffices: nothing here reveals contents or holders.
            let (id, _) = match self.handle(current, handle) {
                Ok(found) => found,
                Err(refusal) => return refusal,
            };
            let index = match self.objects.resolve_info(id) {
                Ok(index) => index,
                Err(refusal) => return error(refusal),
            };
            let info = self.objects.info(index).expect("resolved object");
            #[cfg(feature = "executable-memory-experiment")]
            let seal_info = if info.write_sealed {
                crate::memory_object_abi::MEM_INFO_SEAL_WRITE
            } else {
                0
            };
            #[cfg(not(feature = "executable-memory-experiment"))]
            let seal_info = 0;
            ObjectInfo {
                id: index as u64,
                generation: u64::from(info.generation),
                state: match info.state {
                    ObjectState::Dead => MEM_STATE_DEAD,
                    _ => MEM_STATE_LIVE,
                },
                pages: u64::from(info.pages),
                scope: match info.scope {
                    Scope::Creator => MEM_SCOPE_CREATOR,
                    Scope::Custodian => 0,
                } | seal_info,
                custodian_pid: info.custodian.pid,
                custodian_incarnation: info.custodian.incarnation,
                handles: info.handles,
                mappings: info.mappings,
            }
            .to_bytes()
        };
        self.copy_out::<OBJECT_INFO_BYTES>(current, out, &bytes)
    }

    fn copy_out<const N: usize>(&self, current: usize, out: u64, bytes: &[u8; N]) -> i64 {
        match unsafe { copy_to_user(&self.table.entries[current].address_space, out, bytes) } {
            Ok(()) => 0,
            Err(_) => ERROR_FAULT,
        }
    }

    unsafe fn mappings(&mut self, current: usize, handle: u64, nth: u64, out: u64) -> i64 {
        let (id, _, rights) = match self.live(current, handle) {
            Ok(found) => found,
            Err(refusal) => return refusal,
        };
        // Manage: the list reveals who else uses the object.
        if rights & RIGHT_MANAGE == 0 {
            return ERROR_RIGHTS;
        }
        let Some(mapping) = self.objects.nth_mapping(id, nth) else {
            return ERROR_NOT_FOUND;
        };
        let bytes = MappingInfo {
            mapper_pid: mapping.mapper.pid,
            mapper_incarnation: mapping.mapper.incarnation,
            base: mapping.base,
            first_page: u64::from(mapping.first_page),
            pages: u64::from(mapping.pages),
            protection: mapping.protection,
            max_protection: mapping.max_protection,
            state: match mapping.state {
                MappingState::Revoked => MEM_MAPPING_REVOKED,
                _ => MEM_MAPPING_MAPPED,
            },
        }
        .to_bytes();
        self.copy_out::<MAPPING_INFO_BYTES>(current, out, &bytes)
    }

    /// Whether `slot` could be executing user code now. The caller is; no
    /// one else may be, or clearing its entries would not end its access.
    fn may_be_executing(&self, slot: usize, current: usize) -> bool {
        slot != current && self.table.entries[slot].cpu_owner.is_some()
    }

    unsafe fn revoke(&mut self, current: usize, handle: u64, request: u64, zero: u64) -> i64 {
        if zero != 0 {
            return ERROR_INVALID;
        }
        let mut bytes = [0; REVOKE_REQUEST_BYTES];
        if unsafe {
            copy_from_user(
                &self.table.entries[current].address_space,
                request,
                &mut bytes,
            )
        }
        .is_err()
        {
            return ERROR_FAULT;
        }
        let request = RevokeRequest::from_bytes(bytes);
        let (id, index, rights) = match self.live(current, handle) {
            Ok(found) => found,
            Err(refusal) => return refusal,
        };
        if rights & RIGHT_MANAGE == 0 {
            return ERROR_RIGHTS;
        }
        let caller = self.identity(current);
        let holders = match request.scope {
            MEM_REVOKE_HOLDER => {
                let target = Identity {
                    pid: request.pid,
                    incarnation: request.incarnation,
                };
                if target == caller {
                    return ERROR_INVALID;
                }
                // A holder: it has a handle to this issue or a record of it.
                let holds = self.slot_of(target).is_some_and(|slot| {
                    self.table.entries[slot].handles.holds_memory(id)
                        || (0..crate::memory_object_abi::MEM_MAPPINGS).any(|record| {
                            self.objects
                                .mapping(record)
                                .is_some_and(|m| m.mapper == target && m.object_index() == index)
                        })
                });
                if !holds {
                    return ERROR_NOT_FOUND;
                }
                Holders::Only(target)
            }
            MEM_REVOKE_ALL_OTHERS => {
                if request.pid != 0 || request.incarnation != 0 {
                    return ERROR_INVALID;
                }
                Holders::AllBut(caller)
            }
            _ => return ERROR_INVALID,
        };
        let selected = |who: Identity| match holders {
            Holders::Only(target) => who == target,
            _ => who != caller,
        };
        // Rule E2 makes this unreachable without the acknowledged protocol.
        if !self.machine.acknowledged_smp() {
            for slot in 0..self.table.entries.len() {
                let process = &self.table.entries[slot];
                if process.pid != 0
                    && selected(process.identity())
                    && self.may_be_executing(slot, current)
                {
                    return ERROR_AGAIN;
                }
            }
        }
        let records = if self.machine.acknowledged_smp() {
            let mut revoked = 0;
            let mut from = 0;
            while let Some(record) = self.objects.next_revocable(index, holders, from) {
                let mapping = self.objects.mapping(record).expect("revocable mapping");
                let slot = self.slot_of(mapping.mapper).expect("revocable mapper");
                let root = self.table.entries[slot].address_space.root;
                let transition = runtime_request(
                    root,
                    TransitionKind::Revoke,
                    mapping.base,
                    u64::from(mapping.pages),
                    0,
                );
                let start = match self.transition_begin(current, transition) {
                    Ok(start) => start,
                    Err(code) => return code,
                };
                if matches!(start, Start::New(_)) {
                    unsafe {
                        fence(
                            self.machine,
                            &mut self.table.entries[slot].address_space,
                            &mapping,
                        )
                    };
                }
                self.transition_publish(transition, start);
                if let Err(code) = self.transition_wait(transition) {
                    return code;
                }
                self.objects.mark_revoked(record);
                self.transition_commit(transition);
                revoked += 1;
                from = record + 1;
            }
            revoked
        } else {
            let table = &mut *self.table;
            let machine = &mut *self.machine;
            self.objects.revoke(index, holders, |mapping| {
                let slot = table
                    .entries
                    .iter()
                    .position(|p| p.pid != 0 && p.identity() == mapping.mapper)
                    .expect("memory object record outlived its mapper");
                unsafe { fence(machine, &mut table.entries[slot].address_space, mapping) };
            })
        };
        let table = &mut *self.table;
        let machine = &mut *self.machine;
        // The holder's handles to this object: every later use is stale.
        let mut handles = 0;
        for process in table.entries.iter_mut() {
            if process.pid != 0 && selected(process.identity()) {
                handles += process.handles.revoke_memory(id);
            }
        }
        machine.log(format_args!(
            "MEM REVOKE id={} generation={} scope={} target={} records={} handles={}",
            index,
            id.generation(),
            request.scope,
            request.pid,
            records,
            handles
        ));
        0
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[path = "memory_object_calls_tests.rs"]
mod tests;
