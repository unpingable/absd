//! The memory-object calls end to end on the host: the real call code, the
//! real tables, the real frame allocator and the real x86 page-table source
//! over an owned arena. What stands in for hardware: `touch` reads the leaf
//! entry as the MMU would, and `invalidate` only records. No TLB, CR3,
//! second CPU or fault delivery is exercised here.
extern crate std;
use super::*;
use crate::handle::{RIGHT_GRANT, Transfer};
#[cfg(feature = "frame-admission-core")]
use crate::layout::SERVICE_HEAP_END;
use crate::layout::{
    USER_HEAP_END, USER_IMAGE_MIN, USER_REGION_BASE, USER_STACK_BASE, USER_STACK_TOP,
};
use crate::memory::{ENTRY_NO_EXECUTE, ENTRY_PRESENT, ENTRY_WRITABLE};
use crate::memory_object::tests::Arena;
use crate::memory_object_abi::{MEM_PROT_READ, MEM_PROT_WRITE};
use crate::regions::{Kind, Permissions, Region, RegionPlan};
use crate::syscall::{SPAWN_HANDLE_COPY_BYTES, SpawnHandleCopy};
use crate::vm;
use std::boxed::Box;
use std::format;
use std::string::String;
use std::vec::Vec;

const R: u64 = MEM_PROT_READ;
const RW: u64 = MEM_PROT_READ | MEM_PROT_WRITE;
/// A private page in every test process, for call records.
const SCRATCH: u64 = USER_HEAP_BASE + 6000 * PAGE_SIZE;
/// Where the tests place fixed mappings.
const FIXED: u64 = USER_HEAP_BASE + 512 * PAGE_SIZE;

struct Host {
    boot: SingleCpuBoot,
    bootstrap: bool,
    current_cpu: u8,
    log: Vec<String>,
    invalidated: Vec<u64>,
    smp: bool,
    missing_ack: bool,
    ack_after_wait: bool,
    acknowledgements: [(u64, u64); crate::runtime_memory::CPU_LIMIT],
    published: Vec<(Request, u64, u64, bool)>,
    flushed_roots: Vec<(u64, u64, u64)>,
    runtime_waits: usize,
    wait_pauses: usize,
    wait_releases: usize,
    wait_acquires: usize,
    wait_cpu: Option<u8>,
    runtime_serialized: usize,
    runtime_completed: usize,
    #[cfg(feature = "executable-memory-experiment")]
    synchronized: usize,
}

fn placement(error: vm::MapError) -> Placement {
    match error {
        vm::MapError::AlreadyMapped => Placement::Occupied,
        _ => Placement::Bad,
    }
}

impl Machine for Host {
    fn single_cpu_boot(&self) -> bool {
        self.boot.holds()
    }
    fn on_bootstrap_cpu(&self) -> bool {
        self.bootstrap
    }
    fn runtime_current_cpu(&self) -> u8 {
        self.current_cpu
    }
    fn invalidate(&mut self, address: u64) {
        self.invalidated.push(address);
    }
    fn log(&mut self, line: core::fmt::Arguments<'_>) {
        self.log.push(format!("{line}"));
    }
    fn acknowledged_smp(&self) -> bool {
        self.smp && cfg!(feature = "runtime-memory-smp")
    }
    fn runtime_flush_root(&mut self, root: u64, base: u64, pages: u64) {
        self.flushed_roots.push((root, base, pages));
        self.runtime_serialized += 1;
    }
    fn runtime_publish(&mut self, request: Request, sequence: u64, waiting: u64, resume: bool) {
        if resume {
            let &(published, published_sequence, published_waiting, _) =
                self.published.last().expect("resume after publication");
            crate::runtime_memory::validate_publication_resume(
                true,
                published.root,
                published_sequence,
                published_waiting,
                request,
                sequence,
                waiting,
            );
        }
        self.published.push((request, sequence, waiting, resume));
        if self.missing_ack {
            return;
        }
        for cpu in 0..crate::runtime_memory::CPU_LIMIT {
            if waiting & (1u64 << cpu) != 0 {
                self.acknowledgements[cpu] = (request.root, sequence);
            }
        }
    }
    fn runtime_ack(&mut self, cpu: u8) -> Option<(u64, u64)> {
        let acknowledgement = self.acknowledgements[cpu as usize];
        (acknowledgement.1 != 0).then_some(acknowledgement)
    }
    fn runtime_wait(&mut self) -> bool {
        self.runtime_waits += 1;
        if !self.ack_after_wait {
            return false;
        }
        let &(request, sequence, waiting, _) = self.published.last().expect("wait after publish");
        for cpu in 0..crate::runtime_memory::CPU_LIMIT {
            if waiting & (1u64 << cpu) != 0 {
                self.acknowledgements[cpu] = (request.root, sequence);
            }
        }
        true
    }
    fn runtime_serialize(&mut self) {
        self.runtime_serialized += 1;
    }
    fn runtime_complete(&mut self) {
        self.runtime_completed += 1;
    }
    unsafe fn find_unmapped_run(
        &self,
        space: &AddressSpace,
        base: u64,
        end: u64,
        count: u64,
    ) -> Option<u64> {
        unsafe { vm::find_unmapped_run(space, base, end, count) }
    }
    unsafe fn shared_mapping_tables(
        &self,
        space: &AddressSpace,
        address: u64,
        pages: u64,
    ) -> Result<usize, Placement> {
        unsafe { vm::shared_mapping_tables(space, address, pages) }.map_err(placement)
    }
    unsafe fn map_shared_page(
        &mut self,
        frames: &mut FrameAllocator,
        space: &mut AddressSpace,
        pid: u32,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool {
        unsafe { vm::map_shared_page(frames, space, pid, address, frame, readable, writable) }
            .is_ok()
    }
    unsafe fn protect_shared_page(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
    ) -> bool {
        unsafe { vm::protect_shared_page(space, address, frame, readable, writable) }.is_ok()
    }
    unsafe fn tombstone_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool {
        unsafe { vm::tombstone_shared_page(space, address) }.is_ok()
    }
    unsafe fn unmap_shared_page(&mut self, space: &mut AddressSpace, address: u64) -> bool {
        unsafe { vm::unmap_shared_page(space, address) }.is_ok()
    }
    #[cfg(feature = "executable-memory-experiment")]
    fn synchronize_instructions(&mut self) {
        if !cfg!(absd_mutant_exec_no_isync) {
            self.synchronized += 1;
        }
    }
    #[cfg(feature = "executable-memory-experiment")]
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
    ) -> bool {
        unsafe {
            vm::map_shared_page_exec(
                frames, space, pid, address, frame, readable, writable, executable,
            )
        }
        .is_ok()
    }
    #[cfg(feature = "executable-memory-experiment")]
    unsafe fn protect_shared_page_exec(
        &mut self,
        space: &mut AddressSpace,
        address: u64,
        frame: u64,
        readable: bool,
        writable: bool,
        executable: bool,
    ) -> bool {
        unsafe {
            vm::protect_shared_page_exec(space, address, frame, readable, writable, executable)
        }
        .is_ok()
    }
    unsafe fn shared_page_matches(&self, space: &AddressSpace, address: u64, frame: u64) -> bool {
        unsafe { vm::shared_page_matches(space, address, frame) }
    }
}

struct HostWait<'a> {
    host: &'a mut Host,
    process: &'a crate::process::Process,
    held: bool,
}

impl crate::runtime_memory::WaitWindow for HostWait<'_> {
    type Pin = (u64, crate::process::CpuClaim);

    fn current_cpu(&self) -> u8 {
        self.host.current_cpu
    }

    fn assert_held(&self, cpu: u8) {
        assert!(self.held);
        assert_eq!(self.host.current_cpu, cpu);
    }

    fn wait_pin(&self, cpu: u8) -> Self::Pin {
        assert!(self.process.has_execution_claim());
        let claim = self.process.cpu_owner.expect("host wait claim");
        assert_eq!(claim.cpu, cpu);
        (self.process.pid, claim)
    }

    fn release(&mut self, cpu: u8) {
        self.assert_held(cpu);
        self.held = false;
        self.host.wait_releases += 1;
    }

    fn bounded_pause(&mut self) {
        self.host.wait_pauses += 1;
        self.host.wait_cpu = Some(self.host.current_cpu);
    }

    fn acquire(&mut self, cpu: u8) {
        assert!(!self.held);
        self.held = true;
        self.host.wait_acquires += 1;
        self.assert_held(cpu);
    }

    fn assert_wait_pin(&self, cpu: u8, pin: Self::Pin) {
        assert_eq!(self.wait_pin(cpu), pin);
    }
}

struct World {
    frames: Box<FrameAllocator>,
    table: Box<ProcessTable>,
    objects: Box<MemoryObjects>,
    host: Host,
    runtime: Runtime,
    _arena: Arena,
}

impl World {
    fn new() -> Self {
        let (arena, frames) = Arena::new(1536);
        Self {
            frames,
            table: Box::new(ProcessTable::new()),
            objects: Box::new(MemoryObjects::new()),
            host: Host {
                boot: SingleCpuBoot::new(),
                bootstrap: true,
                current_cpu: 0,
                log: Vec::new(),
                invalidated: Vec::new(),
                smp: false,
                missing_ack: false,
                ack_after_wait: false,
                acknowledgements: [(0, 0); crate::runtime_memory::CPU_LIMIT],
                published: Vec::new(),
                flushed_roots: Vec::new(),
                runtime_waits: 0,
                wait_pauses: 0,
                wait_releases: 0,
                wait_acquires: 0,
                wait_cpu: None,
                runtime_serialized: 0,
                runtime_completed: 0,
                #[cfg(feature = "executable-memory-experiment")]
                synchronized: 0,
            },
            runtime: Runtime::new(),
            _arena: arena,
        }
    }
    /// A process with an address space, the native region plan's shape and
    /// one private page for call records.
    fn process(&mut self) -> usize {
        let slot = self.table.claim(1, 0).unwrap();
        self.initialize_process(slot);
        slot
    }
    #[cfg(feature = "runtime-memory-smp")]
    fn bound_process(&mut self, parent: u64, binding: crate::process::SpawnBinding) -> usize {
        let slot = self
            .table
            .claim_with_binding(parent, 0, u64::MAX - 1, binding)
            .unwrap();
        self.initialize_process(slot);
        self.table.entries[slot].state = crate::process::ProcessState::Runnable;
        slot
    }
    fn initialize_process(&mut self, slot: usize) {
        let identity = self.table.entries[slot].identity();
        let pid = identity.pid as u32;
        let mut plan = RegionPlan::EMPTY;
        for (start, end, initial, permissions, kind) in [
            (
                USER_STACK_BASE - PAGE_SIZE,
                USER_STACK_BASE,
                USER_STACK_BASE,
                Permissions::NONE,
                Kind::Guard,
            ),
            (
                USER_STACK_BASE,
                USER_STACK_TOP,
                USER_STACK_TOP - PAGE_SIZE,
                Permissions::READ_WRITE,
                Kind::Stack,
            ),
            (
                USER_HEAP_BASE,
                USER_HEAP_END,
                USER_HEAP_END,
                Permissions::READ_WRITE,
                Kind::Anonymous,
            ),
        ] {
            plan.insert(Region::new(start, end, initial, permissions, kind).unwrap())
                .unwrap();
        }
        assert!(self.table.entries[slot].bind_regions(identity, plan));
        let mut space = unsafe { vm::create(&mut self.frames, pid, 0) }.unwrap();
        unsafe { vm::map_user_page(&mut self.frames, &mut space, pid, SCRATCH, true, false) }
            .unwrap();
        self.table.entries[slot].address_space = space;
    }
    fn who(&self, slot: usize) -> Identity {
        self.table.entries[slot].identity()
    }
    fn call(&mut self, slot: usize, number: u64, a0: u64, a1: u64, a2: u64) -> i64 {
        let mut wait_retry = false;
        let result = loop {
            let result = unsafe {
                Kernel {
                    table: &mut self.table,
                    frames: &mut self.frames,
                    objects: &mut self.objects,
                    machine: &mut self.host,
                    runtime: &mut self.runtime,
                    wait_retry,
                }
                .call(slot, number, a0, a1, a2)
            };
            if result != RUNTIME_WAIT_RETRY {
                break result;
            }
            let mut wait = HostWait {
                host: &mut self.host,
                process: &self.table.entries[slot],
                held: true,
            };
            crate::runtime_memory::runtime_memory_wait(&mut wait);
            wait_retry = true;
        };
        self.audit();
        result
    }
    #[cfg(feature = "runtime-memory-smp")]
    fn flush_return(&mut self, slot: usize) {
        Kernel {
            table: &mut self.table,
            frames: &mut self.frames,
            objects: &mut self.objects,
            machine: &mut self.host,
            runtime: &mut self.runtime,
            wait_retry: false,
        }
        .flush_before_return(slot);
        self.audit();
    }
    #[cfg(feature = "runtime-memory-smp")]
    fn depart(&mut self, slot: usize) {
        Kernel {
            table: &mut self.table,
            frames: &mut self.frames,
            objects: &mut self.objects,
            machine: &mut self.host,
            runtime: &mut self.runtime,
            wait_retry: false,
        }
        .cpu_departure(slot);
        self.table.entries[slot].cpu_owner = None;
        self.audit();
    }
    fn put(&mut self, slot: usize, bytes: &[u8]) -> u64 {
        unsafe { copy_to_user(&self.table.entries[slot].address_space, SCRATCH, bytes) }.unwrap();
        SCRATCH
    }
    fn get<const N: usize>(&self, slot: usize) -> [u8; N] {
        let mut bytes = [0; N];
        unsafe {
            copy_from_user(
                &self.table.entries[slot].address_space,
                SCRATCH + 1024,
                &mut bytes,
            )
        }
        .unwrap();
        bytes
    }
    fn create(&mut self, slot: usize, pages: u64) -> u64 {
        let handle = self.call(slot, SYS_MEM_CREATE, pages, MEM_SCOPE_CREATOR, 0);
        assert!(handle > 0, "create: {handle}");
        handle as u64
    }
    #[allow(clippy::too_many_arguments)]
    fn map_at(
        &mut self,
        slot: usize,
        handle: u64,
        first_page: u64,
        pages: u64,
        protection: u64,
        flags: u64,
        address: u64,
    ) -> i64 {
        let request = MapRequest {
            first_page,
            pages,
            address,
            protection,
            flags,
        };
        let at = self.put(slot, &request.to_bytes());
        self.call(slot, SYS_MEM_MAP, handle, at, 0)
    }
    fn map(&mut self, slot: usize, handle: u64, pages: u64, protection: u64) -> u64 {
        let base = self.map_at(slot, handle, 0, pages, protection, 0, 0);
        assert!(base > 0, "map: {base}");
        base as u64
    }
    fn revoke(&mut self, slot: usize, handle: u64, scope: u64, target: Identity) -> i64 {
        let request = RevokeRequest {
            scope,
            pid: target.pid,
            incarnation: target.incarnation,
        };
        let at = self.put(slot, &request.to_bytes());
        self.call(slot, SYS_MEM_REVOKE, handle, at, 0)
    }
    fn info(&mut self, slot: usize, handle: u64) -> Result<ObjectInfo, i64> {
        match self.call(slot, SYS_MEM_INFO, handle, SCRATCH + 1024, 0) {
            0 => Ok(ObjectInfo::from_bytes(self.get(slot))),
            refusal => Err(refusal),
        }
    }
    fn global(&mut self, slot: usize) -> [u64; 3] {
        assert_eq!(self.call(slot, SYS_MEM_INFO, 0, SCRATCH + 1024, 0), 0);
        ObjectInfo::global_counts(self.get(slot))
    }
    fn mapping(&mut self, slot: usize, handle: u64, nth: u64) -> Result<MappingInfo, i64> {
        match self.call(slot, SYS_MEM_MAPPINGS, handle, nth, SCRATCH + 1024) {
            0 => Ok(MappingInfo::from_bytes(self.get(slot))),
            refusal => Err(refusal),
        }
    }
    /// What `spawn_many_copy` does with one record: validate against the
    /// parent's table, install in the child, take any object reference.
    fn spawn_copy(
        &mut self,
        from: usize,
        handle: u64,
        to: usize,
        rights: crate::handle::Rights,
    ) -> Result<u64, i64> {
        let mut bytes = [0u8; SPAWN_HANDLE_COPY_BYTES];
        let copy = SpawnHandleCopy::new(handle, u64::from(rights));
        for (chunk, word) in
            bytes
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip([copy.source, copy.rights, copy.flags])
        {
            *chunk = word.to_le_bytes();
        }
        let mut out = [Transfer::EMPTY];
        self.table.entries[from]
            .handles
            .spawn_copy_transfers(&bytes, &mut out)?;
        let issued = self.table.entries[to]
            .handles
            .insert(out[0].object, out[0].rights)
            .unwrap();
        if let Object::Memory(id) = out[0].object {
            handle_retained(&mut self.objects, id);
        }
        self.audit();
        Ok(issued)
    }
    fn grant(
        &mut self,
        from: usize,
        handle: u64,
        to: usize,
        rights: crate::handle::Rights,
    ) -> Result<u64, i64> {
        self.spawn_copy(from, handle, to, rights)
    }
    fn close(&mut self, slot: usize, handle: u64) {
        let closed = self.table.entries[slot].handles.close(handle).unwrap();
        let Object::Memory(id) = closed.object else {
            panic!("not a memory handle");
        };
        unsafe { handle_released(&mut self.objects, &mut self.frames, &mut self.host, id) };
        self.audit();
    }
    /// The kernel's teardown order: the memory-object hook, the address
    /// space, then the handles; afterwards the PID owns no frame.
    fn exit(&mut self, slot: usize) {
        if self.host.smp {
            assert!(self.try_exit(slot));
            return;
        }
        let exiting = self.who(slot);
        let table = &mut *self.table;
        let entries = table.entries.as_mut_ptr();
        let count = table.entries.len();
        unsafe {
            process_exit(
                &mut self.objects,
                &mut self.frames,
                &mut self.host,
                exiting,
                |who| {
                    (0..count)
                        .map(|index| entries.add(index))
                        .find(|&entry| (*entry).pid != 0 && (*entry).identity() == who)
                        .map(|entry| core::ptr::addr_of_mut!((*entry).address_space))
                },
            );
        }
        self.finish_exit(slot);
    }
    fn try_exit(&mut self, slot: usize) -> bool {
        let complete = Kernel {
            table: &mut self.table,
            frames: &mut self.frames,
            objects: &mut self.objects,
            machine: &mut self.host,
            runtime: &mut self.runtime,
            wait_retry: false,
        }
        .process_exit_smp(slot);
        self.audit();
        if complete {
            self.finish_exit(slot);
        }
        complete
    }
    fn finish_exit(&mut self, slot: usize) {
        self.release_exit_resources(slot);
        self.table.release(slot);
        self.audit();
    }
    fn release_exit_resources(&mut self, slot: usize) {
        let pid = self.who(slot).pid as u32;
        unsafe {
            vm::destroy(
                &mut self.frames,
                &mut self.table.entries[slot].address_space,
                pid,
            )
            .unwrap();
        }
        while let Some(handle) = self.table.entries[slot].handles.take_any() {
            if let Object::Memory(id) = handle.object {
                unsafe { handle_released(&mut self.objects, &mut self.frames, &mut self.host, id) };
            }
        }
        assert_eq!(self.frames.check_reclaimed(pid), 0, "pid {pid} leaked");
        self.audit();
    }
    /// One access as the processor would decide it from the leaf entry.
    fn touch(&self, slot: usize, address: u64, write: bool) -> Option<*mut u8> {
        let entry = unsafe { vm::leaf_entry(&self.table.entries[slot].address_space, address) };
        #[cfg(not(feature = "executable-memory-experiment"))]
        assert!(entry & ENTRY_PRESENT == 0 || entry & ENTRY_NO_EXECUTE != 0);
        (entry & ENTRY_PRESENT != 0 && (!write || entry & ENTRY_WRITABLE != 0))
            .then(|| ((entry & vm::ADDRESS_MASK) + (address & 0xfff)) as *mut u8)
    }
    fn read(&self, slot: usize, address: u64) -> Option<u8> {
        self.touch(slot, address, false).map(|p| unsafe { *p })
    }
    fn write(&self, slot: usize, address: u64, byte: u8) -> bool {
        self.touch(slot, address, true)
            .map(|p| unsafe { *p = byte })
            .is_some()
    }
    /// Every accounting invariant, after every step.
    fn audit(&self) {
        let table = &self.table;
        unsafe {
            self.objects.audit(&self.frames, |index| {
                table
                    .entries
                    .iter()
                    .filter(|p| p.pid != 0)
                    .map(|p| p.handles.memory_handles_to(index))
                    .sum()
            })
        }
        .unwrap();
        for process in table.entries.iter().filter(|p| p.pid != 0) {
            let custody = self.objects.frames_in_custody_of(process.pid);
            assert!(self.frames.frames_owned_by(process.pid as u32) >= custody);
        }
    }
    /// Observable state a refusal must leave alone.
    fn snapshot(&self, slots: &[usize]) -> (usize, usize, (usize, usize), Vec<u64>, usize) {
        let mut entries = Vec::new();
        for &slot in slots {
            let space = &self.table.entries[slot].address_space;
            entries.push(space.heap_hint);
            for page in 0..1100 {
                entries.push(unsafe { vm::leaf_entry(space, USER_HEAP_BASE + page * PAGE_SIZE) });
            }
            entries.push(self.table.entries[slot].handles.live_count() as u64);
        }
        (
            self.frames.allocated_frames(),
            self.frames.shared_frames(),
            self.objects.counts(),
            entries,
            self.host.invalidated.len(),
        )
    }
}

#[cfg(feature = "runtime-memory-smp")]
struct BoundRetirement<'a> {
    world: &'a mut World,
    reaped: Vec<u64>,
}

#[cfg(feature = "runtime-memory-smp")]
impl BoundRetirement<'_> {
    fn new(world: &mut World) -> BoundRetirement<'_> {
        BoundRetirement {
            world,
            reaped: Vec::new(),
        }
    }
}

#[cfg(feature = "runtime-memory-smp")]
impl crate::session_retirement::Effects for BoundRetirement<'_> {
    fn table(&mut self) -> &mut ProcessTable {
        &mut self.world.table
    }

    fn drain_resources(&mut self, slot: usize, pid: u64) -> bool {
        assert_eq!(self.world.table.entries[slot].pid, pid);
        let complete = Kernel {
            table: &mut self.world.table,
            frames: &mut self.world.frames,
            objects: &mut self.world.objects,
            machine: &mut self.world.host,
            runtime: &mut self.world.runtime,
            wait_retry: false,
        }
        .process_exit_smp(slot);
        if complete {
            self.world.table.entries[slot].complete_runtime_exit();
            self.world.release_exit_resources(slot);
        } else {
            self.world.table.entries[slot].defer_runtime_exit();
            self.world.audit();
        }
        complete
    }

    fn before_reap(&mut self, slot: usize, pid: u64, _published: bool) {
        assert_eq!(self.world.table.entries[slot].pid, pid);
        assert!(!self.reaped.contains(&pid), "pid {pid} reaped twice");
        self.reaped.push(pid);
    }

    fn terminal_ready(&mut self, slot: usize, pid: u64, outcome: crate::syscall::Outcome) {
        assert_eq!(self.world.table.entries[slot].pid, pid);
        assert_eq!(self.world.table.entries[slot].outcome(), Some(outcome));
    }

    fn spawn_aborted(&mut self, _slot: usize, pid: u64) {
        panic!("published bound process {pid} aborted")
    }
}

#[test]
fn every_call_is_refused_off_the_bootstrap_cpu() {
    let mut w = World::new();
    let a = w.process();
    let handle = w.create(a, 2);
    let base = w.map(a, handle, 2, RW);
    let other = w.who(a);
    let request = MapRequest {
        first_page: 0,
        pages: 1,
        address: 0,
        protection: R,
        flags: 0,
    };
    w.put(a, &request.to_bytes());
    let before = w.snapshot(&[a]);
    w.host.bootstrap = false;
    for (number, a0, a1, a2) in [
        (SYS_MEM_CREATE, 1, MEM_SCOPE_CREATOR, 0),
        (SYS_MEM_MAP, handle, SCRATCH, 0),
        (SYS_MEM_UNMAP, base, 2, 0),
        (SYS_MEM_PROTECT, base, 2, R),
        (SYS_MEM_INFO, handle, SCRATCH + 1024, 0),
        (SYS_MEM_INFO, 0, SCRATCH + 1024, 0),
        (SYS_MEM_MAPPINGS, handle, 0, SCRATCH + 1024),
        (SYS_MEM_REVOKE, handle, SCRATCH, 0),
        (SYS_MEM_TAKE_CUSTODY, handle, other.pid, 0),
        #[cfg(feature = "executable-memory-experiment")]
        (crate::executable_memory_abi::SYS_MEM_SEAL, handle, 0, 0),
        #[cfg(feature = "executable-memory-experiment")]
        (0x7f99, 0, 0, 0),
        #[cfg(feature = "executable-memory-experiment")]
        (
            crate::executable_memory_abi::SYS_EXEC_PROTECT,
            0,
            SCRATCH,
            0,
        ),
    ] {
        assert_eq!(
            w.call(a, number, a0, a1, a2),
            ERROR_NOT_IMPLEMENTED,
            "{number:#x}"
        );
        assert_eq!(w.snapshot(&[a]), before, "{number:#x} changed state");
    }
    // The same calls are accepted on the bootstrap CPU, except the reserved
    // custody number: no custody change is reachable from userspace.
    w.host.bootstrap = true;
    assert_eq!(
        w.call(a, SYS_MEM_TAKE_CUSTODY, handle, other.pid, 0),
        ERROR_NOT_IMPLEMENTED
    );
    assert_eq!(w.call(a, 0x7f9b, 0, 0, 0), ERROR_NOT_IMPLEMENTED);
    assert_eq!(w.call(a, SYS_MEM_PROTECT, base, 2, R), 0);
    assert_eq!(w.snapshot(&[a]).2, before.2);
}

/// The Stage 1 boot bound (H1): once any application processor has been
/// admitted, no call does anything, on any CPU, for the rest of the boot.
#[test]
fn every_call_is_refused_in_a_boot_with_any_application_processor() {
    let mut w = World::new();
    let a = w.process();
    assert!(w.host.boot.holds());
    w.host.boot.admit_application_processor(&w.objects);
    assert!(!w.host.boot.holds());
    let request = MapRequest {
        first_page: 0,
        pages: 1,
        address: 0,
        protection: R,
        flags: 0,
    };
    w.put(a, &request.to_bytes());
    let before = w.snapshot(&[a]);
    for bootstrap in [true, false] {
        w.host.bootstrap = bootstrap;
        for number in SYS_MEM_CREATE..=SYS_MEM_TAKE_CUSTODY {
            for (a0, a1, a2) in [
                (1, MEM_SCOPE_CREATOR, 0),
                (1, SCRATCH, 0),
                (0, SCRATCH + 1024, 0),
                (USER_HEAP_BASE, 1, 0),
            ] {
                assert_eq!(
                    w.call(a, number, a0, a1, a2),
                    ERROR_NOT_IMPLEMENTED,
                    "{number:#x}"
                );
            }
        }
    }
    assert_eq!(w.snapshot(&[a]), before);
    assert_eq!(w.objects.counts(), (0, 0));
    // The latch is one-way.
    w.host.boot.admit_application_processor(&w.objects);
    assert!(!w.host.boot.holds());
}

/// The other direction: a processor cannot be admitted once an object
/// exists, so the bound cannot stop holding under a live mapping.
#[test]
#[should_panic(expected = "application processor admitted while memory objects exist")]
fn an_application_processor_cannot_be_admitted_once_an_object_exists() {
    let mut w = World::new();
    let a = w.process();
    w.create(a, 1);
    w.host.boot.admit_application_processor(&w.objects);
}

#[test]
fn create_refuses_before_it_allocates() {
    let mut w = World::new();
    let a = w.process();
    let before = w.snapshot(&[a]);
    for (pages, scope, zero, expected) in [
        (0, MEM_SCOPE_CREATOR, 0, ERROR_INVALID),
        (
            MEM_OBJECT_MAX_PAGES + 1,
            MEM_SCOPE_CREATOR,
            0,
            ERROR_INVALID,
        ),
        (u64::MAX, MEM_SCOPE_CREATOR, 0, ERROR_INVALID),
        (1, MEM_SCOPE_CREATOR, 1, ERROR_INVALID),
        // Any other scope is a named refusal, not an approximation.
        (1, 0, 0, ERROR_NOT_IMPLEMENTED),
        (1, 2, 0, ERROR_NOT_IMPLEMENTED),
        // More frames than the pool has.
        (4000, MEM_SCOPE_CREATOR, 0, ERROR_NO_MEMORY),
    ] {
        assert_eq!(
            w.call(a, SYS_MEM_CREATE, pages, scope, zero),
            expected,
            "{pages} {scope} {zero}"
        );
        assert_eq!(w.snapshot(&[a]), before);
    }
    let handle = w.create(a, 3);
    let info = w.info(a, handle).unwrap();
    assert_eq!(
        (info.pages, info.scope, info.state),
        (3, MEM_SCOPE_CREATOR, MEM_STATE_LIVE)
    );
    assert_eq!((info.handles, info.mappings), (1, 0));
    assert_eq!(info.custodian_pid, w.who(a).pid);
    assert_eq!(w.global(a), [1, 0, w.frames.shared_frames() as u64]);
    assert!(
        w.host.log[0].starts_with("MEM CREATE id=0 "),
        "{}",
        w.host.log[0]
    );
    // A full handle table refuses before any frame is taken.
    while w.table.entries[a].handles.has_free_slot() {
        w.table.entries[a]
            .handles
            .insert(Object::Diagnostics, RIGHT_READ)
            .unwrap();
    }
    let before = w.snapshot(&[a]);
    assert_eq!(
        w.call(a, SYS_MEM_CREATE, 1, MEM_SCOPE_CREATOR, 0),
        ERROR_TOO_MANY_HANDLES
    );
    assert_eq!(w.snapshot(&[a]), before);
}

/// The lifetime contract: protection and lifetime are separate, and ending
/// one holder's access ends nothing else.
#[test]
fn three_processes_revoking_one_holder_leaves_the_other_and_the_object() {
    let mut w = World::new();
    let (a, b, c) = (w.process(), w.process(), w.process());
    let ha = w.create(a, 4);
    let hb = w.grant(a, ha, b, RIGHT_READ | RIGHT_WRITE).unwrap();
    let hc = w.grant(a, ha, c, RIGHT_READ | RIGHT_WRITE).unwrap();
    let (ma, mb, mc) = (
        w.map(a, ha, 4, RW),
        w.map(b, hb, 4, RW),
        w.map(c, hc, 4, RW),
    );
    // One set of frames behind three address spaces.
    assert!(w.write(a, ma + 5, 0x11));
    assert_eq!(w.read(b, mb + 5), Some(0x11));
    assert!(w.write(b, mb + PAGE_SIZE, 0x22));
    assert_eq!(w.read(c, mc + PAGE_SIZE), Some(0x22));
    assert_eq!(
        w.frames.shared_frames(),
        w.objects.frames_in_custody_of(w.who(a).pid)
    );
    let shared = w.frames.shared_frames();
    let invalidated = w.host.invalidated.len();

    let target = w.who(b);
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, target), 0);
    // B: the next touch of any page faults, read or write.
    for page in 0..4 {
        assert_eq!(w.read(b, mb + page * PAGE_SIZE), None);
        assert!(!w.write(b, mb + page * PAGE_SIZE, 1));
    }
    // Each of B's four pages was invalidated, and nothing else.
    assert_eq!(
        w.host.invalidated[invalidated..],
        [mb, mb + PAGE_SIZE, mb + 2 * PAGE_SIZE, mb + 3 * PAGE_SIZE]
    );
    // B's handle is stale for every use, and stays in its slot.
    assert_eq!(w.map_at(b, hb, 0, 1, R, 0, 0), ERROR_STALE);
    assert_eq!(w.info(b, hb), Err(ERROR_STALE));
    assert_eq!(w.mapping(b, hb, 0), Err(ERROR_STALE));
    assert_eq!(
        w.revoke(
            b,
            hb,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0
            }
        ),
        ERROR_STALE
    );
    assert_eq!(w.grant(b, hb, c, RIGHT_READ), Err(ERROR_RIGHTS));
    assert!(w.table.entries[b].handles.lookup(hb).is_ok());
    // B cannot bring the pages back by changing protection.
    assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 4, RW), ERROR_INVALID);
    assert_eq!(w.read(b, mb), None);
    // C and A: untouched, same bytes, still writable; the object is live
    // and holds the same frames.
    assert_eq!(w.read(c, mc + 5), Some(0x11));
    assert!(w.write(c, mc + 9, 0x33));
    assert_eq!(w.read(a, ma + 9), Some(0x33));
    assert_eq!(w.frames.shared_frames(), shared);
    let info = w.info(a, ha).unwrap();
    assert_eq!(
        (info.state, info.handles, info.mappings),
        (MEM_STATE_LIVE, 3, 3)
    );
    // The manager sees B's record as revoked: no record claims access that
    // has ended, and none is hidden.
    let states: Vec<(u64, u64)> = (0..3)
        .map(|nth| w.mapping(a, ha, nth).unwrap())
        .map(|m| (m.mapper_pid, m.state))
        .collect();
    assert!(states.contains(&(target.pid, MEM_MAPPING_REVOKED)));
    assert!(states.contains(&(w.who(c).pid, MEM_MAPPING_MAPPED)));
    assert!(states.contains(&(w.who(a).pid, MEM_MAPPING_MAPPED)));
    assert_eq!(w.mapping(a, ha, 3), Err(ERROR_NOT_FOUND));
    assert!(
        w.host
            .log
            .iter()
            .any(|l| l.starts_with("MEM REVOKE id=0 ") && l.ends_with("records=1 handles=1")),
        "{:?}",
        w.host.log
    );
    // The stale range stays occupied until B itself unmaps it: nothing can
    // be placed under a stale pointer.
    assert_eq!(
        w.map_at(c, hc, 0, 1, R, MEM_MAP_FIXED, mc),
        MEM_ERROR_OCCUPIED
    );
    let hb2 = w.create(b, 1);
    assert_eq!(
        w.map_at(b, hb2, 0, 1, R, MEM_MAP_FIXED, mb),
        MEM_ERROR_OCCUPIED
    );
    assert_eq!(w.call(b, SYS_MEM_UNMAP, mb, 4, 0), 0);
    assert_eq!(w.map_at(b, hb2, 0, 1, R, MEM_MAP_FIXED, mb), mb as i64);
    // A second revocation of the same holder finds it still a holder (its
    // handle is there) and changes nothing more.
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, target), 0);
    assert_eq!(w.read(c, mc + 5), Some(0x11));
    for slot in [b, c, a] {
        w.exit(slot);
    }
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

#[test]
fn revocation_needs_manage_a_real_other_holder_and_a_stopped_one() {
    let mut w = World::new();
    let (a, b, c, d) = (w.process(), w.process(), w.process(), w.process());
    let ha = w.create(a, 2);
    let hb = w.grant(a, ha, b, RIGHT_READ | RIGHT_GRANT).unwrap();
    let hc = w.grant(a, ha, c, RIGHT_READ).unwrap();
    let mb = w.map(b, hb, 2, R);
    let mc = w.map(c, hc, 2, R);
    let none = Identity {
        pid: 0,
        incarnation: 0,
    };
    let before = w.snapshot(&[a, b, c]);
    // Without manage: nothing, however the request is shaped.
    assert_eq!(w.revoke(b, hb, MEM_REVOKE_HOLDER, w.who(c)), ERROR_RIGHTS);
    assert_eq!(w.revoke(b, hb, MEM_REVOKE_ALL_OTHERS, none), ERROR_RIGHTS);
    assert_eq!(w.mapping(b, hb, 0), Err(ERROR_RIGHTS));
    // Malformed, self-directed, or naming a process that holds nothing.
    assert_eq!(w.revoke(a, ha, 0, none), ERROR_INVALID);
    assert_eq!(w.revoke(a, ha, 3, none), ERROR_INVALID);
    assert_eq!(
        w.revoke(a, ha, MEM_REVOKE_ALL_OTHERS, w.who(b)),
        ERROR_INVALID
    );
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, w.who(a)), ERROR_INVALID);
    assert_eq!(
        w.revoke(a, ha, MEM_REVOKE_HOLDER, w.who(d)),
        ERROR_NOT_FOUND
    );
    let stale_b = Identity {
        incarnation: w.who(b).incarnation + 1,
        ..w.who(b)
    };
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, stale_b), ERROR_NOT_FOUND);
    assert_eq!(w.call(a, SYS_MEM_REVOKE, ha, SCRATCH, 1), ERROR_INVALID);
    assert_eq!(w.call(a, SYS_MEM_REVOKE, ha, 0x1000, 0), ERROR_FAULT);
    assert_eq!(
        w.revoke(a, 9999, MEM_REVOKE_ALL_OTHERS, none),
        ERROR_BAD_HANDLE
    );
    assert_eq!(w.snapshot(&[a, b, c]).3, before.3);
    // A holder that might be executing cannot be fenced by this CPU alone:
    // refused whole, before any entry changes.
    let claim = {
        let process = &mut w.table.entries[c];
        process.state = crate::process::ProcessState::Runnable;
        process.claim_cpu(1)
    };
    let before = w.snapshot(&[a, b, c]);
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_ALL_OTHERS, none), ERROR_AGAIN);
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, w.who(c)), ERROR_AGAIN);
    assert_eq!(w.snapshot(&[a, b, c]), before);
    assert_eq!(w.read(b, mb), Some(0));
    w.table.entries[c].depart_cpu(claim);
    // Everyone but the caller, handles and records alike.
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_ALL_OTHERS, none), 0);
    assert_eq!((w.read(b, mb), w.read(c, mc)), (None, None));
    assert_eq!(w.info(b, hb), Err(ERROR_STALE));
    assert_eq!(w.info(c, hc), Err(ERROR_STALE));
    assert_eq!(w.info(a, ha).unwrap().state, MEM_STATE_LIVE);
    for slot in [a, c, b, d] {
        w.exit(slot);
    }
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

/// Maximum protection comes from the handle when the mapping is made and
/// is never raised: not by `protect`, not by a later handle.
#[test]
fn a_read_only_handle_never_yields_a_writable_mapping() {
    let mut w = World::new();
    let (a, b) = (w.process(), w.process());
    let ha = w.create(a, 2);
    let ma = w.map(a, ha, 2, RW);
    assert!(w.write(a, ma, 0x5a));
    let hb = w.grant(a, ha, b, RIGHT_READ | RIGHT_GRANT).unwrap();
    // No writable mapping from a read-only handle, by any spelling.
    assert_eq!(w.map_at(b, hb, 0, 2, RW, 0, 0), ERROR_RIGHTS);
    assert_eq!(w.map_at(b, hb, 0, 2, MEM_PROT_WRITE, 0, 0), ERROR_RIGHTS);
    let mb = w.map(b, hb, 2, R);
    assert_eq!(w.read(b, mb), Some(0x5a));
    assert!(!w.write(b, mb, 1));
    assert_eq!(u64::from(w.mapping(a, ha, 1).unwrap().max_protection), R);
    // No self-upgrade.
    assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 2, RW), ERROR_RIGHTS);
    assert!(!w.write(b, mb, 1));
    assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 2, 0), 0);
    assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 2, RW), ERROR_RIGHTS);
    assert_eq!(w.read(b, mb), None);
    assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 2, R), 0);
    assert_eq!(w.read(b, mb), Some(0x5a));
    // Nor can a read-only holder hand on more than it has.
    let c = w.process();
    assert_eq!(
        w.grant(b, hb, c, RIGHT_READ | RIGHT_WRITE),
        Err(ERROR_RIGHTS)
    );
    let hc = w.grant(b, hb, c, RIGHT_READ).unwrap();
    assert_eq!(w.map_at(c, hc, 0, 1, RW, 0, 0), ERROR_RIGHTS);
    // A handle without the read right maps nothing at all.
    let (wo, _) = w.table.entries[a]
        .handles
        .duplicate(ha, RIGHT_WRITE)
        .unwrap();
    let Object::Memory(id) = w.table.entries[a].handles.lookup(wo).unwrap().object else {
        panic!()
    };
    handle_retained(&mut w.objects, id);
    assert_eq!(w.map_at(a, wo, 0, 1, R, 0, 0), ERROR_RIGHTS);
    assert_eq!(w.map_at(a, wo, 0, 1, RW, 0, 0), ERROR_RIGHTS);
    // The maximum was fixed when the mapping was made: a mapping made
    // read-write keeps that bound after its handle is closed.
    assert_eq!(w.call(a, SYS_MEM_PROTECT, ma, 2, R), 0);
    w.close(a, wo);
    assert_eq!(w.call(a, SYS_MEM_PROTECT, ma, 2, RW), 0);
    assert!(w.write(a, ma, 0x5b));
    for slot in [a, b, c] {
        w.exit(slot);
    }
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

/// The spike freed the frame on protect-to-none. Here protection never
/// allocates, frees or moves anything.
#[test]
fn protecting_to_none_and_back_keeps_the_frames_and_their_contents() {
    let mut w = World::new();
    let a = w.process();
    let handle = w.create(a, 3);
    let base = w.map(a, handle, 3, RW);
    for page in 0..3 {
        assert!(w.write(a, base + page * PAGE_SIZE + 7, 0x40 + page as u8));
    }
    let frames = (w.frames.allocated_frames(), w.frames.shared_frames());
    let physical: Vec<*mut u8> = (0..3)
        .map(|page| w.touch(a, base + page * PAGE_SIZE, false).unwrap())
        .collect();
    for round in 0..3 {
        assert_eq!(w.call(a, SYS_MEM_PROTECT, base, 3, 0), 0, "round {round}");
        for page in 0..3 {
            assert_eq!(w.read(a, base + page * PAGE_SIZE), None);
        }
        assert_eq!(
            (w.frames.allocated_frames(), w.frames.shared_frames()),
            frames
        );
        assert_eq!(w.info(a, handle).unwrap().mappings, 1);
        assert_eq!(w.mapping(a, handle, 0).unwrap().state, MEM_MAPPING_MAPPED);
        // Still the caller's range: nothing else can be placed there.
        assert_eq!(
            w.map_at(a, handle, 0, 1, R, MEM_MAP_FIXED, base),
            MEM_ERROR_OCCUPIED
        );
        assert_eq!(
            w.call(a, SYS_MEM_PROTECT, base, 3, if round == 1 { R } else { RW }),
            0
        );
        for page in 0..3 {
            let address = base + page * PAGE_SIZE;
            assert_eq!(w.read(a, address + 7), Some(0x40 + page as u8));
            assert_eq!(w.touch(a, address, false), Some(physical[page as usize]));
        }
    }
    // Only whole records, only defined bits, never executable.
    for (address, pages, protection, expected) in [
        (base, 2, R, ERROR_INVALID),
        (base + PAGE_SIZE, 2, R, ERROR_INVALID),
        (base, 4, R, ERROR_INVALID),
        (base + 1, 3, R, ERROR_INVALID),
        (SCRATCH, 1, R, ERROR_INVALID),
        (base, 3, MEM_PROT_WRITE, ERROR_INVALID),
        (base, 3, 4, ERROR_INVALID),
        (base, 3, RW | 4, ERROR_INVALID),
        (base, 3, 0x100 | R, ERROR_INVALID),
        (base, 3, u64::MAX, ERROR_INVALID),
    ] {
        let before = w.snapshot(&[a]);
        assert_eq!(
            w.call(a, SYS_MEM_PROTECT, address, pages, protection),
            expected,
            "{address:#x} {pages} {protection:#x}"
        );
        assert_eq!(w.snapshot(&[a]), before);
    }
    // A reservation (a mapping made with no access) can be unmapped.
    let reserved = w.map_at(a, handle, 0, 2, 0, MEM_MAP_FIXED, FIXED);
    assert_eq!(reserved, FIXED as i64);
    assert_eq!(w.read(a, FIXED), None);
    assert_eq!(w.call(a, SYS_MEM_UNMAP, FIXED, 2, 0), 0);
    assert_eq!(
        w.map_at(a, handle, 0, 2, R, MEM_MAP_FIXED, FIXED),
        FIXED as i64
    );
    w.exit(a);
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

#[cfg(not(feature = "executable-memory-experiment"))]
#[test]
fn no_request_makes_memory_executable() {
    let mut w = World::new();
    let a = w.process();
    let handle = w.create(a, 1);
    for protection in [4, 5, 7, RW | 4, 8, 1 << 63] {
        let before = w.snapshot(&[a]);
        assert_eq!(
            w.map_at(a, handle, 0, 1, protection, 0, 0),
            ERROR_INVALID,
            "{protection:#x}"
        );
        assert_eq!(w.snapshot(&[a]).3, before.3);
    }
    let base = w.map(a, handle, 1, RW);
    let entry = unsafe { vm::leaf_entry(&w.table.entries[a].address_space, base) };
    assert_ne!(entry & ENTRY_NO_EXECUTE, 0);
    // The private path stays what it was: `map` has no executable request
    // and this experiment adds none.
    assert!(!w.table.entries[a].region_allows(w.who(a), base, true, true));
    assert!(!w.table.entries[a].region_allows(w.who(a), base, false, true));
}

/// Fixed placement lands only on empty heap inside the caller's own bound.
/// Everything else is refused whole, with nothing changed.
#[test]
fn fixed_placement_refuses_everything_but_empty_heap_inside_the_callers_bound() {
    let mut w = World::new();
    let (a, b) = (w.process(), w.process());
    let ha = w.create(a, 8);
    let other = w.create(a, 2);
    let hb = w.grant(a, ha, b, RIGHT_READ).unwrap();
    // Occupants: a private page, another object's mapping, a tombstone, a
    // no-access record.
    let pid = w.who(a).pid as u32;
    let private = FIXED + 16 * PAGE_SIZE;
    unsafe {
        vm::map_user_page(
            &mut w.frames,
            &mut w.table.entries[a].address_space,
            pid,
            private,
            true,
            false,
        )
    }
    .unwrap();
    let foreign = FIXED + 32 * PAGE_SIZE;
    assert_eq!(
        w.map_at(a, other, 0, 2, RW, MEM_MAP_FIXED, foreign),
        foreign as i64
    );
    let closed = FIXED + 48 * PAGE_SIZE;
    assert_eq!(
        w.map_at(a, other, 0, 2, 0, MEM_MAP_FIXED, closed),
        closed as i64
    );
    let stale = w.map(b, hb, 2, R);
    assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, w.who(b)), 0);
    let hb2 = w.grant(a, ha, b, RIGHT_READ).unwrap();

    let end = USER_HEAP_END;
    let hostile = [
        // Null, the identity-mapped low region, kernel half, non-canonical.
        (0, 1, ERROR_INVALID),
        (PAGE_SIZE, 1, ERROR_INVALID),
        (0x10_0000, 1, ERROR_INVALID),
        (0xffff_8000_0000_0000, 1, ERROR_INVALID),
        (0xffff_ffff_8000_0000, 1, ERROR_INVALID),
        (0x0000_8000_0000_0000, 1, ERROR_INVALID),
        (!0xfff_u64, 1, ERROR_INVALID),
        (!0xfff_u64, 8, ERROR_INVALID),
        // The user region outside the heap: image, guard, stack, and the
        // page below the heap.
        (USER_REGION_BASE, 1, ERROR_INVALID),
        (USER_IMAGE_MIN, 1, ERROR_INVALID),
        (USER_STACK_BASE - PAGE_SIZE, 1, ERROR_INVALID),
        (USER_STACK_BASE, 1, ERROR_INVALID),
        (USER_STACK_TOP - PAGE_SIZE, 1, ERROR_INVALID),
        (USER_HEAP_BASE - PAGE_SIZE, 1, ERROR_INVALID),
        (USER_HEAP_BASE - PAGE_SIZE, 2, ERROR_INVALID),
        // Unaligned, and the heap's end from both sides.
        (FIXED + 1, 1, ERROR_INVALID),
        (FIXED + 0x800, 1, ERROR_INVALID),
        (end, 1, ERROR_INVALID),
        (end - PAGE_SIZE, 2, ERROR_INVALID),
        (end - 4 * PAGE_SIZE, 8, ERROR_INVALID),
        // Every kind of occupant, exactly and by one page of overlap.
        (private, 1, MEM_ERROR_OCCUPIED),
        (private - 3 * PAGE_SIZE, 4, MEM_ERROR_OCCUPIED),
        (SCRATCH - PAGE_SIZE, 2, MEM_ERROR_OCCUPIED),
        (foreign, 2, MEM_ERROR_OCCUPIED),
        (foreign + PAGE_SIZE, 4, MEM_ERROR_OCCUPIED),
        (foreign - 7 * PAGE_SIZE, 8, MEM_ERROR_OCCUPIED),
        (closed, 1, MEM_ERROR_OCCUPIED),
        (closed - PAGE_SIZE, 2, MEM_ERROR_OCCUPIED),
    ];
    for (address, pages, expected) in hostile {
        let before = w.snapshot(&[a, b]);
        for protection in [0, R, RW] {
            assert_eq!(
                w.map_at(a, ha, 0, pages, protection, MEM_MAP_FIXED, address),
                expected,
                "{address:#x} x{pages}"
            );
        }
        assert_eq!(
            w.snapshot(&[a, b]),
            before,
            "{address:#x} x{pages} changed state"
        );
    }
    // B's own tombstones hold their range against B's new mapping.
    for (address, pages) in [(stale, 1), (stale + PAGE_SIZE, 1), (stale + PAGE_SIZE, 2)] {
        let before = w.snapshot(&[a, b]);
        assert_eq!(
            w.map_at(b, hb2, 0, pages, R, MEM_MAP_FIXED, address),
            MEM_ERROR_OCCUPIED,
            "{address:#x}"
        );
        assert_eq!(w.snapshot(&[a, b]), before);
    }
    // Malformed requests around a valid address.
    for (first_page, pages, protection, flags, address, expected) in [
        (0, 0, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (0, 9, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (8, 1, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (7, 2, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (u64::MAX, 2, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (0, u64::MAX, R, MEM_MAP_FIXED, FIXED, ERROR_INVALID),
        (0, 1, R, 2, FIXED, ERROR_INVALID),
        (0, 1, R, MEM_MAP_FIXED | 4, FIXED, ERROR_INVALID),
        // Without the fixed flag the address must be zero.
        (0, 1, R, 0, FIXED, ERROR_INVALID),
    ] {
        let before = w.snapshot(&[a, b]);
        assert_eq!(
            w.map_at(a, ha, first_page, pages, protection, flags, address),
            expected,
            "{first_page} {pages} {flags} {address:#x}"
        );
        assert_eq!(w.snapshot(&[a, b]), before);
    }
    // What is accepted: empty heap, wherever it is inside the bound.
    assert_eq!(
        w.map_at(a, ha, 2, 6, RW, MEM_MAP_FIXED, FIXED),
        FIXED as i64
    );
    assert_eq!(
        w.map_at(a, ha, 0, 1, R, MEM_MAP_FIXED, end - PAGE_SIZE),
        (end - PAGE_SIZE) as i64
    );
    // A fixed mapping never moves the search hint, and the search steps
    // over it like any other occupant.
    let next = w.map(a, ha, 1, R);
    assert_eq!(next, USER_HEAP_BASE);
    for slot in [a, b] {
        w.exit(slot);
    }
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

/// The spike bounded fixed addresses by the whole heap window, so a
/// reserved service could map outside the heap its budget covers. The
/// bound here is the one `map` uses for the same process.
#[cfg(feature = "frame-admission-core")]
#[test]
fn a_reserved_process_cannot_place_a_mapping_beyond_its_own_heap_bound() {
    let mut w = World::new();
    let (a, service) = (w.process(), w.process());
    let pid = w.who(service).pid as u32;
    w.frames.admit(pid, 64).unwrap();
    let handle = w.create(service, 2);
    for address in [
        SERVICE_HEAP_END,
        SERVICE_HEAP_END - PAGE_SIZE,
        SERVICE_HEAP_END + 512 * PAGE_SIZE,
        USER_HEAP_END - 2 * PAGE_SIZE,
    ] {
        let before = w.snapshot(&[service]);
        assert_eq!(
            w.map_at(service, handle, 0, 2, RW, MEM_MAP_FIXED, address),
            ERROR_INVALID,
            "{address:#x}"
        );
        assert_eq!(w.snapshot(&[service]), before);
    }
    let last = SERVICE_HEAP_END - 2 * PAGE_SIZE;
    assert_eq!(
        w.map_at(service, handle, 0, 2, RW, MEM_MAP_FIXED, last),
        last as i64
    );
    // The same address is ordinary heap for a process without a reservation.
    let other = w.create(a, 2);
    assert_eq!(
        w.map_at(a, other, 0, 2, RW, MEM_MAP_FIXED, SERVICE_HEAP_END),
        SERVICE_HEAP_END as i64
    );
    // The object's frames are charged to the reservation, once.
    assert_eq!(
        w.frames.reservation(pid).unwrap().1,
        w.frames.frames_owned_by(pid)
    );
    w.exit(service);
    w.frames.retire_reservation(pid).unwrap();
    w.exit(a);
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

/// Rule E1 at the calls of this block (open question N1): a record or
/// result buffer inside shared memory is a fault, and nothing happens.
#[test]
fn the_calls_themselves_refuse_buffers_inside_shared_memory() {
    let mut w = World::new();
    let (a, b) = (w.process(), w.process());
    let handle = w.create(a, 2);
    let hb = w.grant(a, handle, b, RIGHT_READ).unwrap();
    let shared = w.map(a, handle, 2, RW);
    let gone = w.map(b, hb, 2, R);
    // A well-formed request, written through the mapping by the caller.
    let request = MapRequest {
        first_page: 0,
        pages: 1,
        address: 0,
        protection: R,
        flags: 0,
    };
    for (index, byte) in request.to_bytes().iter().enumerate() {
        assert!(w.write(a, shared + index as u64, *byte));
    }
    let revoke = RevokeRequest {
        scope: MEM_REVOKE_ALL_OTHERS,
        pid: 0,
        incarnation: 0,
    };
    for (index, byte) in revoke.to_bytes().iter().enumerate() {
        assert!(w.write(a, shared + 256 + index as u64, *byte));
    }
    let before = w.snapshot(&[a, b]);
    assert_eq!(w.call(a, SYS_MEM_MAP, handle, shared, 0), ERROR_FAULT);
    assert_eq!(
        w.call(a, SYS_MEM_REVOKE, handle, shared + 256, 0),
        ERROR_FAULT
    );
    assert_eq!(
        w.call(a, SYS_MEM_INFO, handle, shared + 512, 0),
        ERROR_FAULT
    );
    assert_eq!(w.call(a, SYS_MEM_INFO, 0, shared + 512, 0), ERROR_FAULT);
    assert_eq!(
        w.call(a, SYS_MEM_MAPPINGS, handle, 0, shared + 512),
        ERROR_FAULT
    );
    // Straddling the private page below a shared one.
    let low = unsafe {
        let pid = w.who(a).pid as u32;
        vm::map_user_page(
            &mut w.frames,
            &mut w.table.entries[a].address_space,
            pid,
            FIXED,
            true,
            false,
        )
    };
    low.unwrap();
    assert_eq!(
        w.map_at(a, handle, 0, 1, R, MEM_MAP_FIXED, FIXED + PAGE_SIZE),
        (FIXED + PAGE_SIZE) as i64
    );
    let before_straddle = w.snapshot(&[a, b]);
    assert_eq!(
        w.call(a, SYS_MEM_MAP, handle, FIXED + PAGE_SIZE - 8, 0),
        ERROR_FAULT
    );
    assert_eq!(
        w.call(a, SYS_MEM_INFO, handle, FIXED + PAGE_SIZE - 8, 0),
        ERROR_FAULT
    );
    assert_eq!(w.snapshot(&[a, b]), before_straddle);
    assert_eq!(w.call(a, SYS_MEM_UNMAP, FIXED + PAGE_SIZE, 1, 0), 0);
    // B's mapping was not revoked by the refused call, and after a real
    // revocation its tombstone is refused the same way.
    assert_eq!(w.read(b, gone), Some(request.to_bytes()[0]));
    assert_eq!(
        w.revoke(
            a,
            handle,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0
            }
        ),
        0
    );
    assert_eq!(w.call(b, SYS_MEM_INFO, 0, gone, 0), ERROR_FAULT);
    assert_eq!(w.call(b, SYS_MEM_MAP, hb, gone, 0), ERROR_FAULT);
    // The shared bytes were not written by any refused result.
    assert_eq!(w.read(a, shared + 512), Some(0));
    let _ = before;
}

#[test]
fn unmap_takes_exactly_one_whole_record_of_the_caller() {
    let mut w = World::new();
    let (a, b) = (w.process(), w.process());
    let ha = w.create(a, 4);
    let hb = w.grant(a, ha, b, RIGHT_READ).unwrap();
    let first = w.map(a, ha, 2, RW);
    let second = w.map(a, ha, 2, RW);
    let theirs = w.map(b, hb, 4, R);
    assert_eq!(second, first + 2 * PAGE_SIZE);
    for (slot, address, pages, zero) in [
        (a, first, 1, 0),
        (a, first, 4, 0),
        (a, first + PAGE_SIZE, 2, 0),
        (a, first + PAGE_SIZE, 1, 0),
        (a, first, 0, 0),
        (a, first + 1, 2, 0),
        (a, first, 2, 1),
        (a, SCRATCH, 1, 0),
        (a, 0, 1, 0),
        (a, !0xfff_u64, 2, 0),
        (a, first, u64::MAX, 0),
        // Another process's record at the same number means nothing here.
        (b, first + 8 * PAGE_SIZE, 2, 0),
    ] {
        let before = w.snapshot(&[a, b]);
        assert_eq!(
            w.call(slot, SYS_MEM_UNMAP, address, pages, zero),
            ERROR_INVALID,
            "{address:#x} x{pages}"
        );
        assert_eq!(w.snapshot(&[a, b]), before);
    }
    // The private unmap path cannot remove a shared page (its validation
    // sees no mapping there).
    assert!(!unsafe { vm::is_mapped(&w.table.entries[a].address_space, first) });
    let shared = w.frames.shared_frames();
    assert_eq!(w.call(a, SYS_MEM_UNMAP, first, 2, 0), 0);
    assert_eq!(w.read(a, first), None);
    assert_eq!(w.read(a, second), Some(0));
    assert_eq!(w.frames.shared_frames(), shared);
    assert_eq!(w.table.entries[a].address_space.heap_hint, first);
    // The lowest free run is found again.
    assert_eq!(w.map(a, ha, 2, R), first);
    assert_eq!(w.read(b, theirs), Some(0));
    for slot in [a, b] {
        w.exit(slot);
    }
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

/// Every order of ending three parties, with mappings, a revocation and a
/// no-access record in play: no frame is lost, none is freed twice (the
/// allocator would refuse), and the tables end empty.
#[test]
fn teardown_in_every_order_returns_every_frame() {
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        for variant in 0..4 {
            let mut w = World::new();
            let slots = [w.process(), w.process(), w.process()];
            let [a, b, c] = slots;
            let ha = w.create(a, 5);
            let hb = w
                .grant(a, ha, b, RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT)
                .unwrap();
            let hc = w.grant(b, hb, c, RIGHT_READ).unwrap();
            let own = w.create(b, 2);
            let granted = w.grant(b, own, a, RIGHT_READ | RIGHT_WRITE).unwrap();
            let ma = w.map(a, ha, 5, RW);
            let mb = w.map(b, hb, 3, RW);
            let mc = w.map(c, hc, 5, R);
            let cross = w.map(a, granted, 2, RW);
            assert!(w.write(a, ma, 0x7e));
            if variant & 1 != 0 {
                assert_eq!(w.revoke(a, ha, MEM_REVOKE_HOLDER, w.who(b)), 0);
            }
            if variant & 2 != 0 {
                assert_eq!(w.call(c, SYS_MEM_PROTECT, mc, 5, 0), 0);
                w.close(a, ha);
            }
            let creator = w.who(a).pid;
            let mut alive = [true; 3];
            for index in order {
                let ends = w
                    .host
                    .log
                    .iter()
                    .filter(|l| l.starts_with("MEM END"))
                    .count();
                w.exit(slots[index]);
                alive[index] = false;
                if index == 0 {
                    // The creator's object ended with it, whoever still
                    // mapped it; survivors fault and their handles are stale.
                    assert!(
                        w.host.log[ends..]
                            .iter()
                            .any(|l| l.starts_with("MEM END reason=custodian-ended ")
                                && l.contains(&format!("custodian={creator} "))),
                        "{:?}",
                        &w.host.log[ends..]
                    );
                    if alive[1] {
                        assert_eq!(w.read(b, mb), None);
                        assert_eq!(w.map_at(b, hb, 0, 1, R, 0, 0), ERROR_STALE);
                        assert_eq!(w.call(b, SYS_MEM_PROTECT, mb, 3, R), ERROR_INVALID);
                    }
                    if alive[2] {
                        assert_eq!(w.read(c, mc), None);
                        assert_eq!(w.info(c, hc), Err(ERROR_STALE));
                        // The stale range is still C's to give up.
                        assert_eq!(w.call(c, SYS_MEM_UNMAP, mc, 5, 0), 0);
                    }
                }
                if index == 1 && alive[0] {
                    // B's object ended under A's mapping of it; A's own
                    // object is untouched.
                    assert_eq!(w.read(a, cross), None);
                    assert_eq!(w.read(a, ma), Some(0x7e));
                    assert_eq!(w.info(a, granted), Err(ERROR_STALE));
                }
            }
            assert_eq!(
                (
                    w.frames.allocated_frames(),
                    w.frames.shared_frames(),
                    w.objects.counts()
                ),
                (0, 0, (0, 0)),
                "order {order:?} variant {variant}"
            );
        }
    }
}

#[test]
fn an_object_ends_when_its_last_handle_and_mapping_are_gone() {
    let mut w = World::new();
    let a = w.process();
    let baseline = w.frames.allocated_frames();
    let handle = w.create(a, 3);
    let base = w.map(a, handle, 3, RW);
    w.close(a, handle);
    // The mapping keeps the object; the handle was only authority.
    assert!(w.write(a, base, 9));
    assert_eq!(w.global(a)[0], 1);
    assert_eq!(w.call(a, SYS_MEM_UNMAP, base, 3, 0), 0);
    assert_eq!(w.global(a), [0, 0, 0]);
    // Only the leaf table the mapping needed is still the process's.
    assert_eq!(w.frames.allocated_frames(), baseline + 1);
    assert!(
        w.host
            .log
            .last()
            .unwrap()
            .starts_with("MEM END reason=unreferenced ")
    );
    // Slot reuse: the old handle value names nothing, and a new object in
    // the same slot is a different issue.
    assert_eq!(w.info(a, handle), Err(ERROR_BAD_HANDLE));
    let again = w.create(a, 1);
    assert_ne!(w.info(a, again).unwrap().generation, 0);
    w.exit(a);
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

#[test]
fn the_per_process_record_limit_and_the_leaf_bound_refuse_cleanly() {
    let mut w = World::new();
    let a = w.process();
    let handle = w.create(a, 1);
    let mut bases = Vec::new();
    loop {
        let before = w.snapshot(&[a]);
        let base = w.map_at(a, handle, 0, 1, R, 0, 0);
        if base < 0 {
            assert_eq!(base, ERROR_NO_MEMORY);
            assert_eq!(w.snapshot(&[a]), before);
            break;
        }
        bases.push(base as u64);
    }
    assert_eq!(
        bases.len(),
        crate::memory_object_abi::MEM_MAPPINGS_PER_PROCESS
    );
    for base in bases {
        assert_eq!(w.call(a, SYS_MEM_UNMAP, base, 1, 0), 0);
    }
    w.exit(a);
    assert_eq!(
        (w.frames.allocated_frames(), w.objects.counts()),
        (0, (0, 0))
    );
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_protect_unmap_and_revoke_preserve_pending_accounting() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;

    assert_eq!(w.call(manager, SYS_MEM_PROTECT, FIXED, 1, R), 0);
    assert_eq!(w.host.published.len(), 1);
    assert_eq!(w.call(manager, SYS_MEM_UNMAP, FIXED, 1, 0), 0);
    assert_eq!(w.host.published.len(), 2);
    assert_eq!(w.host.runtime_completed, 2);

    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.missing_ack = true;
    let shared = w.frames.shared_frames();
    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        ERROR_AGAIN
    );
    let pending = w.runtime.operation().unwrap();
    let sequence = w.runtime.spaces.transition(pending.root).unwrap().sequence;
    assert_eq!(w.frames.shared_frames(), shared);
    assert_eq!(
        w.mapping(manager, memory, 0).unwrap().state,
        MEM_MAPPING_MAPPED
    );
    assert_eq!(w.read(peer, FIXED + PAGE_SIZE), None);
    assert_eq!(
        w.runtime
            .spaces
            .transition(pending.root)
            .unwrap()
            .waiting_cpus,
        2
    );
    w.depart(peer);
    assert_eq!(
        w.runtime
            .spaces
            .transition(pending.root)
            .unwrap()
            .waiting_cpus,
        0
    );

    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        0
    );
    assert_eq!(w.runtime.operation(), None);
    assert_eq!(w.host.published.len(), 4);
    assert!(w.host.published[3].3);
    assert_eq!(w.host.published[2].1, sequence);
    assert_eq!(w.host.published[3].1, sequence);
    assert_eq!(
        w.mapping(manager, memory, 0).unwrap().state,
        MEM_MAPPING_REVOKED
    );
    assert_eq!(w.frames.shared_frames(), shared);

    w.table.entries[peer].cpu_owner = None;
    w.exit(peer);
    w.exit(manager);
    assert_eq!(w.frames.shared_frames(), 0);
}

#[cfg(feature = "runtime-memory-smp")]
fn object_index(w: &World, slot: usize, handle: u64) -> usize {
    let Object::Memory(id) = w.table.entries[slot].handles.lookup(handle).unwrap().object else {
        panic!("memory handle expected");
    };
    id.index()
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_unmap_cannot_complete_a_pending_manager_revoke() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.missing_ack = true;
    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        ERROR_AGAIN
    );
    let pending = w.runtime.operation().unwrap();
    w.depart(peer);
    w.host.missing_ack = false;

    assert_eq!(
        w.call(peer, SYS_MEM_UNMAP, FIXED + PAGE_SIZE, 1, 0),
        ERROR_AGAIN
    );
    assert_eq!(w.runtime.operation(), Some(pending));
    assert_eq!(
        w.mapping(manager, memory, 1).unwrap().state,
        MEM_MAPPING_MAPPED
    );
    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        0
    );
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_wait_revalidates_the_same_call_without_republishing() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.table.entries[manager].state = crate::process::ProcessState::Running;
    w.table.entries[manager].claim_epoch = 1;
    w.table.entries[manager].cpu_owner = Some(crate::process::CpuClaim { cpu: 0, epoch: 1 });
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.smp = true;
    w.host.missing_ack = true;
    w.host.ack_after_wait = true;

    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        0
    );
    assert_eq!(w.host.published.len(), 1);
    assert_eq!(w.host.runtime_waits, 1);
    assert_eq!(w.host.runtime_completed, 1);
    assert_eq!(w.runtime.operation(), None);
    assert_eq!(
        w.mapping(manager, memory, 1).unwrap().state,
        MEM_MAPPING_REVOKED
    );
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_ap_wait_uses_its_own_claim_and_a_bounded_pause() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;
    w.host.bootstrap = false;
    w.host.current_cpu = 1;
    w.table.entries[manager].state = crate::process::ProcessState::Running;
    w.table.entries[manager].claim_epoch = 3;
    w.table.entries[manager].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 3 });
    w.table.entries[peer].state = crate::process::ProcessState::Running;
    w.table.entries[peer].claim_epoch = 4;
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 2, epoch: 4 });
    w.host.missing_ack = true;
    w.host.ack_after_wait = true;

    assert_eq!(
        w.revoke(
            manager,
            memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0,
            },
        ),
        0
    );
    assert_eq!(w.host.wait_cpu, Some(1));
    assert_eq!(w.host.wait_pauses, 1);
    assert_eq!(w.host.wait_releases, 1);
    assert_eq!(w.host.wait_acquires, 1);
    assert_eq!(w.host.runtime_waits, 1);
    assert_eq!(w.host.published.len(), 1);
    assert_eq!(w.runtime.operation(), None);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_protect_checks_the_permission_ceiling_before_any_rewrite() {
    let mut w = World::new();
    let manager = w.process();
    let reader = w.process();
    let memory = w.create(manager, 1);
    let read_only = w.grant(manager, memory, reader, RIGHT_READ).unwrap();
    assert!(w.map_at(reader, read_only, 0, 1, R, MEM_MAP_FIXED, FIXED) > 0);
    w.host.smp = true;
    let before = w.snapshot(&[reader]);

    assert_eq!(w.call(reader, SYS_MEM_PROTECT, FIXED, 1, RW), ERROR_RIGHTS);
    assert_eq!(w.snapshot(&[reader]), before);
    assert_eq!(
        u64::from(w.mapping(manager, memory, 0).unwrap().protection),
        R
    );
    assert!(w.host.published.is_empty());
    assert_eq!(w.runtime.operation(), None);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_protect_rejects_an_invalid_value_before_any_rewrite() {
    let mut w = World::new();
    let manager = w.process();
    let memory = w.create(manager, 1);
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    w.host.smp = true;
    let before = w.snapshot(&[manager]);

    assert_eq!(
        w.call(manager, SYS_MEM_PROTECT, FIXED, 1, MEM_PROT_WRITE),
        ERROR_INVALID
    );
    assert_eq!(w.snapshot(&[manager]), before);
    assert_eq!(
        u64::from(w.mapping(manager, memory, 0).unwrap().protection),
        RW
    );
    assert!(w.host.published.is_empty());
    assert_eq!(w.runtime.operation(), None);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_custodian_exit_waits_for_ack_and_frees_exactly_once() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let index = object_index(&w, manager, memory);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.smp = true;
    w.host.missing_ack = true;
    let shared = w.frames.shared_frames();

    assert!(!w.try_exit(manager));
    assert_eq!(w.objects.info(index).unwrap().state, ObjectState::Revoking);
    assert_eq!(w.frames.shared_frames(), shared);
    assert_eq!(w.info(manager, memory).unwrap().state, MEM_STATE_LIVE);
    let peer_identity = w.who(peer);
    assert_eq!(
        unsafe { w.objects.set_custodian(&mut w.frames, index, peer_identity) },
        Err(Error::Stale)
    );
    assert_eq!(w.frames.shared_frames(), shared);

    w.host.missing_ack = false;
    assert!(w.try_exit(manager));
    assert_eq!(w.objects.info(index).unwrap().state, ObjectState::Dead);
    assert_eq!(w.frames.shared_frames(), 0);
    assert_eq!(
        unsafe { w.objects.complete_end(&mut w.frames, index) },
        Err(Error::Stale)
    );
    assert_eq!(w.frames.shared_frames(), 0);
    w.table.entries[peer].cpu_owner = None;
    w.exit(peer);
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_end_after_return_fence_can_precede_mapper_fault_and_departure() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    let index = object_index(&w, manager, memory);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;
    let shared = w.frames.shared_frames();

    assert!(!w.try_exit(manager));
    assert_eq!(
        w.objects.info(index).unwrap().state,
        ObjectState::EndPending
    );
    assert_eq!(w.frames.shared_frames(), shared);
    assert!(!w.try_exit(manager));
    assert_eq!(w.frames.shared_frames(), shared);

    w.flush_return(peer);
    assert!(w.table.entries[peer].runtime_return.is_none());
    assert!(w.try_exit(manager));
    assert_eq!(w.objects.info(index).unwrap().state, ObjectState::Dead);
    assert_eq!(w.frames.shared_frames(), 0);
    assert!(w.read(peer, FIXED + PAGE_SIZE).is_none());
    w.exit(peer);
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn killed_mapper_and_custodian_both_finish_after_return_registration() {
    let mut w = World::new();
    let manager = w.process();
    let mapper = w.process();
    let memory = w.create(manager, 1);
    let mapper_memory = w
        .grant(manager, memory, mapper, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            mapper,
            mapper_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;
    let shared = w.frames.shared_frames();

    assert!(!w.try_exit(manager));
    assert!(w.table.entries[mapper].runtime_return.is_some());
    assert_eq!(w.frames.shared_frames(), shared);

    w.table.entries[mapper].state = crate::process::ProcessState::Killed;
    assert!(!w.try_exit(mapper));
    assert!(w.try_exit(manager));
    assert!(w.try_exit(mapper));
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
}

#[cfg(feature = "runtime-memory-smp")]
fn bound_custodian_and_mapper_world(custodian_first: bool) -> (World, usize, usize, usize) {
    use crate::process::SpawnBinding;

    let mut w = World::new();
    let root = w.bound_process(0, SpawnBinding::ParentBoundV1);
    let root_pid = w.table.entries[root].pid;
    let (custodian, mapper) = if custodian_first {
        (
            w.bound_process(root_pid, SpawnBinding::Inherit),
            w.bound_process(root_pid, SpawnBinding::Inherit),
        )
    } else {
        let mapper = w.bound_process(root_pid, SpawnBinding::Inherit);
        let custodian = w.bound_process(root_pid, SpawnBinding::Inherit);
        (custodian, mapper)
    };
    let memory = w.create(custodian, 1);
    let mapper_memory = w
        .grant(custodian, memory, mapper, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(custodian, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            mapper,
            mapper_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.host.smp = true;
    (w, root, custodian, mapper)
}

#[cfg(feature = "runtime-memory-smp")]
fn assert_bound_custodian_and_mapper_drained(
    retirement: BoundRetirement<'_>,
    root: usize,
    custodian: usize,
    mapper: usize,
    custodian_pid: u64,
    mapper_pid: u64,
) {
    let BoundRetirement { world: w, reaped } = retirement;
    let root_pid = w.table.entries[root].pid;
    assert_eq!(
        w.table.entries[root].state,
        crate::process::ProcessState::Exited
    );
    assert_eq!(w.table.entries[root].pending_end, None);
    assert_eq!(
        w.table.entries[custodian].state,
        crate::process::ProcessState::Empty
    );
    assert_eq!(
        w.table.entries[mapper].state,
        crate::process::ProcessState::Empty
    );
    assert_eq!(w.table.slot_of(custodian_pid), None);
    assert_eq!(w.table.slot_of(mapper_pid), None);
    assert_eq!(w.table.expired_bound_end(100), None, "root {root_pid}");
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
    assert_eq!(
        w.host
            .log
            .iter()
            .filter(|line| line.starts_with("MEM END reason="))
            .count(),
        1
    );
    let mut reaped = reaped;
    reaped.sort_unstable();
    let mut expected = [custodian_pid, mapper_pid];
    expected.sort_unstable();
    assert_eq!(reaped, expected);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn bound_custodian_and_mapper_drain_with_custodian_in_the_lower_slot() {
    let (mut w, root, custodian, mapper) = bound_custodian_and_mapper_world(true);
    let root_pid = w.table.entries[root].pid;
    let custodian_pid = w.table.entries[custodian].pid;
    let mapper_pid = w.table.entries[mapper].pid;
    assert!(
        w.table
            .begin_bound_end(root_pid, crate::syscall::Outcome::Exited(0), 100)
    );
    let mut retirement = BoundRetirement::new(&mut w);

    for _ in 0..4 {
        crate::session_retirement::progress(&mut retirement);
    }

    assert_bound_custodian_and_mapper_drained(
        retirement,
        root,
        custodian,
        mapper,
        custodian_pid,
        mapper_pid,
    );
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn bound_custodian_and_mapper_drain_with_mapper_in_the_lower_slot() {
    let (mut w, root, custodian, mapper) = bound_custodian_and_mapper_world(false);
    let root_pid = w.table.entries[root].pid;
    let custodian_pid = w.table.entries[custodian].pid;
    let mapper_pid = w.table.entries[mapper].pid;
    w.table.entries[mapper].claim_cpu(1);
    w.host.missing_ack = true;
    assert!(
        w.table
            .begin_bound_end(root_pid, crate::syscall::Outcome::Exited(0), 100)
    );
    let mut retirement = BoundRetirement::new(&mut w);

    crate::session_retirement::progress(&mut retirement);
    retirement.world.depart(mapper);
    for _ in 0..3 {
        crate::session_retirement::progress(&mut retirement);
    }

    assert_bound_custodian_and_mapper_drained(
        retirement,
        root,
        custodian,
        mapper,
        custodian_pid,
        mapper_pid,
    );
}

#[test]
fn departing_shared_root_passes_the_landed_frame_audit() {
    for acknowledged_smp in [false, cfg!(feature = "runtime-memory-smp")] {
        let mut w = World::new();
        let owner = w.process();
        let mapper = w.process();
        w.host.smp = acknowledged_smp;
        let memory = w.create(owner, 1);
        let mapper_handle = w.grant(owner, memory, mapper, RIGHT_READ).unwrap();
        let base = w.map(mapper, mapper_handle, 1, R);
        let space = &w.table.entries[mapper].address_space;
        let pid = w.who(mapper).pid as u32;
        let ranges = crate::memory::KernelRanges {
            kept: &[],
            ram: &[],
        };
        let check = |frames: &FrameAllocator, space: &AddressSpace| unsafe {
            vm::check_user_frames_as(frames, space, pid, &ranges, false)
        };
        assert!(check(&w.frames, space).is_err());

        let table = &mut *w.table;
        if acknowledged_smp {
            assert!(
                Kernel {
                    table,
                    frames: &mut w.frames,
                    objects: &mut w.objects,
                    machine: &mut w.host,
                    runtime: &mut w.runtime,
                    wait_retry: false,
                }
                .process_exit_smp(mapper)
            );
        } else {
            let entries = table.entries.as_mut_ptr();
            let count = table.entries.len();
            let identity = table.entries[mapper].identity();
            unsafe {
                process_exit(
                    &mut w.objects,
                    &mut w.frames,
                    &mut w.host,
                    identity,
                    |who| {
                        (0..count)
                            .map(|index| entries.add(index))
                            .find(|&entry| (*entry).pid != 0 && (*entry).identity() == who)
                            .map(|entry| core::ptr::addr_of_mut!((*entry).address_space))
                    },
                );
            }
        }

        let space = &w.table.entries[mapper].address_space;
        assert_eq!(unsafe { vm::leaf_entry(space, base) }, vm::SHARED_NO_ACCESS);
        assert!(check(&w.frames, space).is_ok());
        w.finish_exit(mapper);
        w.exit(owner);
    }
}

#[cfg(all(
    feature = "runtime-memory-smp",
    feature = "executable-memory-experiment"
))]
#[test]
fn withheld_ack_self_exit_preserves_the_scheduler_bridge() {
    use crate::executable_memory_abi::{MEM_SEAL_FOR_EXEC, MEM_SEAL_WRITE, SYS_MEM_SEAL};

    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    let memory = w.create(manager, 1);
    w.table.entries[manager].execute_memory = true;
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    assert!(
        w.map_at(
            peer,
            peer_memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + PAGE_SIZE,
        ) > 0
    );
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.smp = true;
    w.host.missing_ack = true;
    let shared = w.frames.shared_frames();

    assert_eq!(
        w.call(
            manager,
            SYS_MEM_SEAL,
            memory,
            MEM_SEAL_WRITE | MEM_SEAL_FOR_EXEC,
            0,
        ),
        ERROR_AGAIN
    );
    assert!(w.runtime.operation().is_some());
    assert!(
        w.host
            .log
            .iter()
            .any(|line| line.contains("MEM TRANSITION PENDING"))
    );
    assert_eq!(w.frames.shared_frames(), shared);

    w.table.entries[manager].exit_status = 1;
    w.table.entries[manager].state = crate::process::ProcessState::Exited;
    assert!(!w.try_exit(manager));
    w.table.entries[manager].defer_runtime_exit();
    assert_eq!(
        w.table.entries[manager].state,
        crate::process::ProcessState::RuntimeExitPending
    );
    w.table.entries[manager].assert_pending_end_bridge();
    assert!(w.table.entries[manager].is_live());
    assert!(!w.table.entries[manager].is_terminal());
    assert!(w.table.entries[manager].outcome_record(32).is_none());
    assert!(w.runtime.operation().is_some());
    assert_eq!(w.frames.shared_frames(), shared);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_feature_replaces_the_boot_and_cpu_refusals() {
    let mut w = World::new();
    let process = w.process();
    w.host.boot.admit_application_processor(&w.objects);
    assert_eq!(
        w.call(process, SYS_MEM_CREATE, 1, MEM_SCOPE_CREATOR, 0),
        ERROR_NOT_IMPLEMENTED
    );

    w.host.smp = true;
    let memory = w.create(process, 1);
    assert!(memory > 0);
    w.host.bootstrap = false;
    assert_eq!(w.call(process, SYS_MEM_INFO, 0, SCRATCH + 1024, 0), 0);
    w.host.bootstrap = true;
    w.exit(process);
}

/// Source check for the boot bound: the one function that starts an
/// application processor tells the latch first, and nothing else starts one.
#[test]
fn the_only_application_processor_start_sets_the_boot_latch_first() {
    let main = include_str!("main.rs");
    let start = main
        .find("fn start_kernel_only_ap(")
        .expect("application processor start function");
    let body = &main[start..];
    let latch = body
        .find("crate::syscalls::memory_object::application_processor_admitted();")
        .expect("latch call");
    let first_use = body
        .find("validated_ap_page(")
        .expect("first step of the start");
    assert!(latch < first_use, "the latch must precede every start step");
    assert!(body[..latch].ends_with("#[cfg(feature = \"memory-object-experiment\")]\n    "));
    assert_eq!(main.matches("start_kernel_only_ap(").count(), 3);
    // That function is the only caller of the one routine that sends the
    // INIT and STARTUP IPIs, so no processor starts without the latch,
    // whether or not it will ever run a user task.
    let ap = include_str!("ap.rs");
    assert_eq!(main.matches("ap::start_kernel_only()").count(), 1);
    assert!(body.contains("ap::start_kernel_only()"));
    assert_eq!(ap.matches("start_kernel_only()").count(), 1);
    assert_eq!(ap.matches("start_one(").count(), 2);
    let sender = &ap[ap.find("fn start_one(").expect("start routine")..];
    let sender = &sender[..sender.find("\n}\n").expect("end of start routine")];
    assert_eq!(ap.matches("INIT_ASSERT").count(), 2);
    assert_eq!(sender.matches("INIT_ASSERT").count(), 1);
    assert_eq!(
        ap.matches("STARTUP |").count(),
        sender.matches("STARTUP |").count()
    );
    // The two other writers of the command register send a fixed vector,
    // which cannot start a processor.
    assert_eq!(
        ap.matches("STARTUP").count(),
        1 + sender.matches("STARTUP").count()
    );
}

#[test]
fn acknowledged_smp_teardown_does_not_assert_bootstrap_ownership() {
    let source = include_str!("syscalls/memory_object.rs");
    let start = source
        .find("pub(crate) unsafe fn process_exit(")
        .expect("process exit wrapper");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("end of process exit wrapper")];
    assert!(
        !body.contains("is_bootstrap_processor"),
        "an AP user fault must enter deferred teardown rather than panic"
    );
    assert!(body.contains("BOOT.holds() || cpu.acknowledged_smp()"));
}

#[test]
fn runtime_teardown_uses_one_table_borrow_and_a_slot_index() {
    let scheduler = include_str!("sched.rs");
    let release = scheduler
        .split("unsafe fn release_resources(")
        .nth(1)
        .expect("resource release");
    let release = &release[..release.find("\n}\n").expect("end of resource release")];
    assert!(
        release
            .starts_with("frames: &mut FrameAllocator, table: &mut ProcessTable, current: usize"),
        "the adapter must derive every narrower borrow from one table borrow"
    );
    let hook = release
        .find("crate::syscalls::memory_object::process_exit(frames, table, current)")
        .expect("memory teardown hook with the caller's table and slot");
    let reborrow = release
        .find("let process = &mut table.entries[current];")
        .expect("process reborrow after the table hook");
    assert!(hook < reborrow);
    assert!(!release.contains("addr_of_mut!(PROCESSES)"));

    let wrapper = include_str!("syscalls/memory_object.rs");
    let exit = wrapper
        .split("pub(crate) unsafe fn process_exit(")
        .nth(1)
        .expect("memory teardown adapter");
    let exit = &exit[..exit.find("\n}\n").expect("end of memory teardown adapter")];
    assert!(exit.contains("table: &mut absd_kernel::process::ProcessTable,"));
    assert!(exit.contains("current: usize"));
    assert!(!exit.contains("exiting: *mut"));
}

#[test]
fn runtime_lock_wait_is_outside_the_kernel_borrow_scope() {
    let source = include_str!("syscalls/memory_object.rs");
    let start = source
        .find("pub(crate) unsafe fn call(")
        .expect("production memory call wrapper");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("end of call wrapper")];
    assert!(
        body.contains("let result = {") && body.contains("RUNTIME_WAIT_RETRY"),
        "the outer wrapper must finish each Kernel borrow before waiting"
    );
    let machine = source
        .split("fn runtime_wait(&mut self) -> bool {")
        .nth(1)
        .expect("machine wait method");
    let machine = &machine[..machine.find("\n    }\n").expect("end of machine wait")];
    assert!(
        !machine.contains("runtime_memory_wait"),
        "Machine methods run with live table, allocator, object and runtime borrows"
    );
}

#[test]
fn invalidation_ipi_acts_only_for_waiting_cpus_without_loading_a_foreign_root() {
    let source = include_str!("syscalls/memory_object.rs");
    let start = source
        .find("pub(crate) fn invalidation_ipi()")
        .expect("invalidation handler");
    let body = &source[start..];
    let body = &body[..body.find("\n}\n").expect("end of invalidation handler")];
    assert!(
        body.contains("SHOOT.snapshot"),
        "an unrelated task IPI must use the validated publication snapshot"
    );
    assert!(
        !body.contains("cr3"),
        "the handler must flush only the CPU's current root"
    );
}

#[cfg(feature = "executable-memory-experiment")]
#[path = "executable_memory_transition_tests.rs"]
mod transitions;
