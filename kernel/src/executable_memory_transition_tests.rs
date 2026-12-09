//! Runtime private and shared W^X transitions through the real call layer.
use super::*;
use crate::executable_memory_abi::{
    EXEC_PROT_EXEC, EXEC_PROT_READ, MEM_SEAL_FOR_EXEC, MEM_SEAL_WRITE, ProtectRequest,
    SYS_EXEC_PROTECT, SYS_MEM_SEAL,
};

const RX: u64 = EXEC_PROT_READ | EXEC_PROT_EXEC;
fn grant_execute_memory(w: &mut World, slot: usize) {
    w.table.entries[slot].execute_memory = true;
}

fn protect(
    w: &mut World,
    slot: usize,
    subject: u64,
    address: u64,
    pages: u64,
    protection: u64,
) -> i64 {
    let request = ProtectRequest {
        subject,
        address,
        pages,
        protection,
    };
    let at = w.put(slot, &request.to_bytes());
    w.call(slot, SYS_EXEC_PROTECT, 0, at, 0)
}

fn seal(w: &mut World, slot: usize, memory: u64, for_exec: bool) -> i64 {
    w.call(
        slot,
        SYS_MEM_SEAL,
        memory,
        MEM_SEAL_WRITE | if for_exec { MEM_SEAL_FOR_EXEC } else { 0 },
        0,
    )
}

fn map_exec(w: &mut World, slot: usize, memory: u64, address: u64) -> i64 {
    let request = MapRequest {
        first_page: 0,
        pages: 1,
        address,
        protection: RX,
        flags: MEM_MAP_FIXED,
    };
    let at = w.put(slot, &request.to_bytes());
    w.call(slot, SYS_MEM_MAP, memory, at, 0)
}

fn entry(w: &World, slot: usize, address: u64) -> u64 {
    unsafe { vm::leaf_entry(&w.table.entries[slot].address_space, address) }
}

fn byte(w: &World, slot: usize, address: u64) -> u8 {
    let physical = entry(w, slot, address) & vm::ADDRESS_MASK;
    unsafe { *((physical + (address & 0xfff)) as *const u8) }
}

// Wire values for the additive selectors on syscall 83.
const READ_ONLY: u64 = 2;
const NO_ACCESS: u64 = 3;

fn protect_anonymous(w: &mut World, slot: usize, address: u64, pages: u64, selector: u64) -> i64 {
    unsafe {
        crate::protect::apply(
            &mut w.table.entries[slot],
            &w.frames,
            address,
            pages,
            selector,
            USER_HEAP_END,
            w.host.single_cpu_boot(),
            |page| w.host.invalidated.push(page),
            || w.host.synchronized += 1,
        )
    }
}

fn protect_private(w: &mut World, slot: usize, address: u64, pages: u64, rx: bool) -> i64 {
    protect_anonymous(w, slot, address, pages, u64::from(rx))
}

#[test]
fn private_ro_none_refuse_after_ap_admission_without_changing_rw_rx() {
    let mut w = World::new();
    let process = w.process();
    grant_execute_memory(&mut w, process);
    private_page(&mut w, process, FIXED);
    let rw = entry(&w, process, FIXED);
    let allocated = w.frames.allocated_frames();
    w.host.boot.admit_application_processor(&w.objects);

    let attempts = [READ_ONLY, NO_ACCESS].map(|selector| {
        let result = protect_anonymous(&mut w, process, FIXED, 1, selector);
        (result, entry(&w, process, FIXED))
    });
    assert_eq!(attempts, [(ERROR_NOT_IMPLEMENTED, rw); 2]);
    assert_eq!(w.frames.allocated_frames(), allocated);
    assert!(w.host.invalidated.is_empty());
    assert_eq!(w.host.synchronized, 0);

    assert_eq!(protect_private(&mut w, process, FIXED, 1, true), 0);
    assert_eq!(protect_private(&mut w, process, FIXED, 1, false), 0);
}

fn private_page(w: &mut World, slot: usize, address: u64) {
    let pid = w.who(slot).pid as u32;
    unsafe {
        vm::map_anonymous_user_page(
            &mut w.frames,
            &mut w.table.entries[slot].address_space,
            pid,
            address,
            true,
            false,
        )
    }
    .unwrap();
}

#[test]
fn private_rw_rx_rw_preserves_contents_and_accounting() {
    let mut w = World::new();
    let a = w.process();
    grant_execute_memory(&mut w, a);
    for page in 0..2 {
        let address = FIXED + page * PAGE_SIZE;
        private_page(&mut w, a, address);
        let physical = entry(&w, a, address) & vm::ADDRESS_MASK;
        unsafe { (physical as *mut u8).write(0x40 + page as u8) };
    }
    let allocated = w.frames.allocated_frames();
    for (index, rx) in [true, false, true].into_iter().enumerate() {
        assert_eq!(protect_private(&mut w, a, FIXED, 2, rx), 0);
        assert_eq!(w.host.invalidated.len(), (index + 1) * 2);
        assert_eq!(w.frames.allocated_frames(), allocated);
        for page in 0..2 {
            let address = FIXED + page * PAGE_SIZE;
            let pte = entry(&w, a, address);
            assert_eq!(pte & ENTRY_WRITABLE == 0, rx);
            assert_eq!(pte & ENTRY_NO_EXECUTE == 0, rx);
            assert_ne!(pte & ENTRY_PRESENT, 0);
            assert_eq!(byte(&w, a, address), 0x40 + page as u8);
        }
    }
    let pid = w.who(a).pid as u32;
    assert!(unsafe { vm::is_mapped(&w.table.entries[a].address_space, FIXED) });
    unsafe {
        vm::unmap_user_page(
            &mut w.frames,
            &mut w.table.entries[a].address_space,
            pid,
            FIXED,
        )
    }
    .unwrap();
    assert_eq!(entry(&w, a, FIXED), 0);
    assert_eq!(w.frames.allocated_frames(), allocated - 1);
    w.exit(a);
}

#[test]
fn private_read_only_denies_writes() {
    let mut w = World::new();
    let process = w.process();
    grant_execute_memory(&mut w, process);
    private_page(&mut w, process, FIXED);
    assert!(w.write(process, FIXED, 42));

    for prior in [0, 1, NO_ACCESS] {
        if prior != 0 {
            assert_eq!(protect_anonymous(&mut w, process, FIXED, 1, prior), 0);
        }
        let fences = w.host.invalidated.len();
        let syncs = w.host.synchronized;
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 1, READ_ONLY), 0);
        assert_eq!(w.read(process, FIXED), Some(42));
        assert!(!w.write(process, FIXED, 99));
        assert_ne!(entry(&w, process, FIXED) & ENTRY_NO_EXECUTE, 0);
        assert_eq!(&w.host.invalidated[fences..], &[FIXED]);
        assert_eq!(w.host.synchronized, syncs + 1);
        assert!(
            unsafe {
                crate::user_memory::copy_to_user(
                    &w.table.entries[process].address_space,
                    FIXED,
                    &[99],
                )
            }
            .is_err()
        );
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 1, 0), 0);
    }
    assert_eq!(protect_anonymous(&mut w, process, FIXED, 1, READ_ONLY), 0);
    assert_eq!(protect_anonymous(&mut w, process, FIXED, 1, 1), 0);
    assert!(unsafe { vm::page_is_executable(&w.table.entries[process].address_space, FIXED) });
    w.exit(process);
}

#[test]
fn private_none_revokes_access_until_a_granted_transition() {
    let mut w = World::new();
    let parent = w.process();
    grant_execute_memory(&mut w, parent);
    let process = w.process();
    let right = crate::syscall::RIGHT_EXECUTE_MEMORY;
    let grant = w.table.entries[parent]
        .execute_memory_request(right)
        .unwrap();
    w.table.entries[process].execute_memory = grant;
    let pid = w.who(process).pid as u32;
    let second = FIXED + PAGE_SIZE;
    for address in [FIXED, second] {
        private_page(&mut w, process, address);
        assert!(w.write(process, address, 42));
    }
    let allocated = w.frames.allocated_frames();

    // Exercise loss of write, execute and read, starting from each accessible state.
    for (prior, next) in [(0, 1), (1, 0), (READ_ONLY, 0)] {
        if prior == READ_ONLY {
            assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, prior), 0);
        }
        let fences = w.host.invalidated.len();
        let syncs = w.host.synchronized;
        let frames = [entry(&w, process, FIXED), entry(&w, process, second)]
            .map(|pte| pte & vm::ADDRESS_MASK);
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, NO_ACCESS), 0);
        assert_eq!(&w.host.invalidated[fences..], &[FIXED, second]);
        assert_eq!(w.host.synchronized, syncs + 1);
        for (index, address) in [FIXED, second].into_iter().enumerate() {
            let space = &w.table.entries[process].address_space;
            assert_eq!(w.read(process, address), None);
            assert!(!w.write(process, address, 99));
            assert!(!unsafe { vm::page_is_executable(space, address) });
            assert!(unsafe { vm::is_mapped(space, address) });
            assert_eq!(unsafe { vm::translate(space, address) }, None);
            assert!(
                unsafe { crate::user_memory::copy_from_user(space, address, &mut [0]) }.is_err()
            );
            assert_eq!(
                entry(&w, process, address) & vm::ADDRESS_MASK,
                frames[index]
            );
        }
        let space = &mut w.table.entries[process].address_space;
        assert_eq!(
            unsafe { vm::map_anonymous_user_page(&mut w.frames, space, pid, FIXED, true, false) },
            Err(vm::MapError::AlreadyMapped),
        );
        assert_eq!(w.frames.allocated_frames(), allocated);
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, next), 0);
        for address in [FIXED, second] {
            assert_eq!(w.read(process, address), Some(42));
        }
    }

    for narrow in [READ_ONLY, NO_ACCESS] {
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, narrow), 0);
        let before = [entry(&w, process, FIXED), entry(&w, process, second)];
        let fences = w.host.invalidated.len();
        let syncs = w.host.synchronized;
        // Model loss of the reviewed authority, which the landed spawn grant represents.
        w.table.entries[process].execute_memory = false;
        for wider in [0, 1, READ_ONLY] {
            assert_eq!(
                protect_anonymous(&mut w, process, FIXED, 2, wider),
                ERROR_RIGHTS
            );
            assert_eq!(
                [entry(&w, process, FIXED), entry(&w, process, second)],
                before
            );
            assert_eq!(w.host.invalidated.len(), fences);
            assert_eq!(w.host.synchronized, syncs);
        }
        w.table.entries[process].execute_memory = grant;
        assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, 0), 0);
        assert!(w.write(process, FIXED, 42));
    }
    assert_eq!(protect_anonymous(&mut w, process, FIXED, 2, NO_ACCESS), 0);
    unsafe {
        vm::unmap_user_page(
            &mut w.frames,
            &mut w.table.entries[process].address_space,
            pid,
            FIXED,
        )
    }
    .unwrap();
    assert_eq!(entry(&w, process, FIXED), 0);
    assert_eq!(w.frames.allocated_frames(), allocated - 1);
    w.exit(process); // Reclaims the second page while it is still NONE.
    w.exit(parent);
}

#[test]
fn private_transition_refuses_before_touching_a_mixed_range() {
    let mut w = World::new();
    let a = w.process();
    grant_execute_memory(&mut w, a);
    private_page(&mut w, a, FIXED);
    let private = entry(&w, a, FIXED);
    let memory = w.create(a, 1);
    let shared = w.map_at(a, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED + PAGE_SIZE);
    assert!(shared > 0);
    let shared_entry = entry(&w, a, FIXED + PAGE_SIZE);
    let invalidated = w.host.invalidated.len();
    let synchronized = w.host.synchronized;
    for selector in [1, READ_ONLY, NO_ACCESS] {
        for (address, pages) in [
            (FIXED, 2),
            (FIXED + 1, 1),
            (FIXED + 2 * PAGE_SIZE, 1),
            (SCRATCH, 1), // Unmarked page, like an image or stack page.
        ] {
            assert_eq!(
                protect_anonymous(&mut w, a, address, pages, selector),
                ERROR_INVALID
            );
            assert_eq!(entry(&w, a, FIXED), private);
            assert_eq!(entry(&w, a, FIXED + PAGE_SIZE), shared_entry);
            assert_eq!(w.host.invalidated.len(), invalidated);
            assert_eq!(w.host.synchronized, synchronized);
        }
    }
    assert_eq!(protect_anonymous(&mut w, a, FIXED, 1, 4), ERROR_INVALID);
    assert_eq!(entry(&w, a, FIXED), private);
    assert_eq!(protect(&mut w, a, memory, FIXED, 1, RX), ERROR_INVALID);
    let other = w.create(a, 1);
    let other_base = w.map_at(a, other, 0, 1, RW, MEM_MAP_FIXED, FIXED + 2 * PAGE_SIZE);
    assert!(other_base > 0);
    assert_eq!(
        protect(&mut w, a, memory, FIXED + 2 * PAGE_SIZE, 1, RX),
        ERROR_BAD_HANDLE
    );
    assert_eq!(entry(&w, a, FIXED), private);
    w.exit(a);
}

#[test]
fn shared_seal_removes_every_writer_before_any_rx_alias() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    grant_execute_memory(&mut w, manager);
    grant_execute_memory(&mut w, peer);
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    let manager_base = w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED);
    assert!(manager_base > 0);
    let peer_base = w.map_at(
        peer,
        peer_memory,
        0,
        1,
        RW,
        MEM_MAP_FIXED,
        FIXED + PAGE_SIZE,
    );
    assert!(peer_base > 0);
    assert!(w.write(manager, FIXED, 0x6a));
    assert_eq!(w.read(peer, FIXED + PAGE_SIZE), Some(0x6a));
    assert_eq!(
        map_exec(&mut w, peer, peer_memory, FIXED + 2 * PAGE_SIZE),
        ERROR_RIGHTS
    );
    assert_eq!(seal(&mut w, manager, memory, false), ERROR_AGAIN);
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    assert_eq!(seal(&mut w, manager, memory, true), ERROR_AGAIN);
    w.table.entries[peer].cpu_owner = None;
    assert!(w.write(manager, FIXED, 0x6a));

    let invalidations_before_seal = w.host.invalidated.len();
    assert_eq!(seal(&mut w, manager, memory, true), 0);
    assert_eq!(w.host.invalidated.len(), invalidations_before_seal + 2);
    assert!(w.info(manager, memory).unwrap().write_sealed());
    assert!(!w.write(manager, FIXED, 0x70));
    assert!(!w.write(peer, FIXED + PAGE_SIZE, 0x70));
    assert_eq!(byte(&w, peer, FIXED + PAGE_SIZE), 0x6a);
    for (nth, slot, base) in [(0, manager, FIXED), (1, peer, FIXED + PAGE_SIZE)] {
        let mapping = w.mapping(manager, memory, nth).unwrap();
        assert_eq!(mapping.max_protection, RX as u8);
        assert_eq!(mapping.protection, R as u8);
        assert_eq!(entry(&w, slot, base) & ENTRY_WRITABLE, 0);
        assert_ne!(entry(&w, slot, base) & ENTRY_NO_EXECUTE, 0);
    }

    assert_eq!(
        protect(&mut w, peer, peer_memory, FIXED + PAGE_SIZE, 1, RX),
        0
    );
    assert_eq!(entry(&w, peer, FIXED + PAGE_SIZE) & ENTRY_NO_EXECUTE, 0);
    assert_eq!(byte(&w, peer, FIXED + PAGE_SIZE), 0x6a);
    let second_rx = map_exec(&mut w, manager, memory, FIXED + 2 * PAGE_SIZE);
    assert!(second_rx > 0, "second RX alias: {second_rx}");
    assert_eq!(
        w.map_at(
            manager,
            memory,
            0,
            1,
            RW,
            MEM_MAP_FIXED,
            FIXED + 3 * PAGE_SIZE
        ),
        ERROR_RIGHTS
    );
    assert_eq!(
        protect(&mut w, peer, peer_memory, FIXED + PAGE_SIZE, 1, RW),
        ERROR_RIGHTS
    );
    assert_eq!(
        w.call(peer, SYS_MEM_PROTECT, FIXED + PAGE_SIZE, 1, RX),
        ERROR_RIGHTS
    );
    assert_eq!(
        w.call(peer, SYS_MEM_PROTECT, FIXED + PAGE_SIZE, 1, R),
        ERROR_RIGHTS
    );
    assert_eq!(
        protect(&mut w, peer, peer_memory, FIXED + PAGE_SIZE, 1, R),
        0
    );
    assert_eq!(byte(&w, peer, FIXED + PAGE_SIZE), 0x6a);
    assert_eq!(w.host.synchronized, 4);
    assert_eq!(w.call(peer, SYS_MEM_UNMAP, FIXED + PAGE_SIZE, 1, 0), 0);
    assert_eq!(w.call(manager, SYS_MEM_UNMAP, second_rx as u64, 1, 0), 0);
    assert_eq!(w.host.synchronized, 6);

    w.exit(peer);
    w.exit(manager);
}

#[test]
fn plain_seal_is_one_way_and_requires_no_writers() {
    let mut w = World::new();
    let a = w.process();
    let memory = w.create(a, 1);
    assert_eq!(seal(&mut w, a, memory, false), 0);
    assert!(w.info(a, memory).unwrap().write_sealed());
    assert_eq!(w.map_at(a, memory, 0, 1, RW, 0, 0), ERROR_RIGHTS);
    assert_eq!(seal(&mut w, a, memory, false), 0);
    w.exit(a);
}

#[test]
fn explicit_spawn_grant_is_required_at_each_generation() {
    use crate::process::ProcessState;
    use crate::syscall::RIGHT_EXECUTE_MEMORY;

    let mut w = World::new();
    let init = w.process();
    let child = w.process();
    let grandchild = w.process();
    grant_execute_memory(&mut w, init);
    private_page(&mut w, child, FIXED);
    private_page(&mut w, grandchild, FIXED);
    assert_eq!(protect_private(&mut w, child, FIXED, 1, true), ERROR_RIGHTS);
    assert_eq!(
        w.table.entries[child].execute_memory_request(RIGHT_EXECUTE_MEMORY),
        Err(ERROR_RIGHTS)
    );
    for (parent, target) in [(init, child), (child, grandchild)] {
        assert_eq!(
            protect_private(&mut w, target, FIXED, 1, true),
            ERROR_RIGHTS
        );
        let granted = w.table.entries[parent]
            .execute_memory_request(RIGHT_EXECUTE_MEMORY)
            .unwrap();
        let target_process = &mut w.table.entries[target];
        let state = target_process.state;
        target_process.state = ProcessState::Created;
        target_process.set_execute_memory(granted);
        target_process.state = state;
        assert_eq!(protect_private(&mut w, target, FIXED, 1, true), 0);
        assert_eq!(entry(&w, target, FIXED) & ENTRY_NO_EXECUTE, 0);
    }
    w.exit(grandchild);
    w.exit(child);
    w.exit(init);
}

#[test]
fn ordinary_executable_image_mapping_needs_no_runtime_grant() {
    let image = crate::elf::parse(include_bytes!(env!("ABSD_USER_HELLO_B_ELF"))).unwrap();
    let text = image.segments[0];
    assert_eq!(text.flags, crate::elf::PF_READ | crate::elf::PF_EXECUTE);
    let mut w = World::new();
    let process = w.process();
    let identity = w.who(process);
    w.table.entries[process].region_plan =
        crate::regions::RegionPlan::native(&image, USER_HEAP_END).unwrap();
    assert_eq!(w.table.entries[process].handles.live_count(), 0);
    assert!(w.table.entries[process].region_allows(identity, text.virtual_address, false, true));
    unsafe {
        vm::map_user_page(
            &mut w.frames,
            &mut w.table.entries[process].address_space,
            identity.pid as u32,
            text.virtual_address,
            false,
            true,
        )
    }
    .unwrap();
    let loaded = entry(&w, process, text.virtual_address);
    assert_eq!(loaded & ENTRY_WRITABLE, 0);
    assert_eq!(loaded & ENTRY_NO_EXECUTE, 0);
    assert_eq!(w.table.entries[process].handles.live_count(), 0);
    w.exit(process);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_seal_waits_for_ack_and_recovers_the_same_request() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    grant_execute_memory(&mut w, manager);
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
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });
    w.host.smp = true;
    w.host.missing_ack = true;
    let allocated = w.frames.allocated_frames();

    assert_eq!(seal(&mut w, manager, memory, true), ERROR_AGAIN);
    let pending = w.runtime.operation().unwrap();
    let sequence = w.runtime.spaces.transition(pending.root).unwrap().sequence;
    assert_ne!(entry(&w, manager, FIXED) & ENTRY_PRESENT, 0);
    assert_eq!(entry(&w, manager, FIXED) & ENTRY_WRITABLE, 0);
    assert_eq!(entry(&w, peer, FIXED + PAGE_SIZE) & ENTRY_PRESENT, 0);
    assert!(!w.info(manager, memory).unwrap().write_sealed());
    assert_eq!(w.frames.allocated_frames(), allocated);
    assert_eq!(w.host.published.len(), 2);
    assert!(!w.host.published[1].3);

    assert_eq!(w.runtime.spaces.resume(pending), Some(sequence));
    let peer_record = w.mapping(manager, memory, 1).unwrap();
    assert_eq!(peer_record.protection, RW as u8);
    let rebuilt = Request {
        root: w.table.entries[peer].address_space.root,
        kind: TransitionKind::Protect,
        base: peer_record.base,
        pages: peer_record.pages,
        target: Protection::R,
    };
    assert_eq!(rebuilt, pending);
    assert_eq!(
        w.runtime.begin(rebuilt, 1 << 1, 0, 0),
        Ok(Start::Resume(sequence))
    );
    w.host.missing_ack = false;
    let recovered = seal(&mut w, manager, memory, true);
    assert_eq!(
        recovered,
        0,
        "operation={:?} published={:?} acknowledgements={:?}",
        w.runtime.operation(),
        w.host.published,
        w.host.acknowledgements,
    );
    assert_eq!(w.runtime.operation(), None);
    assert_eq!(w.host.published.len(), 3);
    assert!(w.host.published[2].3);
    assert_eq!(w.host.published[1].1, sequence);
    assert_eq!(w.host.published[2].1, sequence);
    assert_eq!(w.host.runtime_completed, 2);
    assert!(w.info(manager, memory).unwrap().write_sealed());
    assert_eq!(w.frames.allocated_frames(), allocated);
    for (slot, base) in [(manager, FIXED), (peer, FIXED + PAGE_SIZE)] {
        assert_eq!(entry(&w, slot, base) & ENTRY_WRITABLE, 0);
        assert_ne!(entry(&w, slot, base) & ENTRY_NO_EXECUTE, 0);
        assert_ne!(entry(&w, slot, base) & ENTRY_PRESENT, 0);
    }

    grant_execute_memory(&mut w, peer);
    assert_eq!(
        protect(&mut w, peer, peer_memory, FIXED + PAGE_SIZE, 1, RX,),
        0
    );
    assert_eq!(byte(&w, peer, FIXED + PAGE_SIZE), 0);
    w.table.entries[peer].cpu_owner = None;
    w.exit(peer);
    w.exit(manager);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn smp_inactive_mapper_flushes_again_before_user_return() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    grant_execute_memory(&mut w, manager);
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
    assert_eq!(seal(&mut w, manager, memory, true), 0);

    let registration = w.table.entries[peer].runtime_return.unwrap();
    assert_eq!(registration.base, FIXED + PAGE_SIZE);
    assert_eq!(registration.pages, 1);
    assert!(
        w.host
            .flushed_roots
            .contains(&(registration.token.root, registration.base, 1))
    );
    let flushed = w.host.flushed_roots.len();
    let invalidated = w.host.invalidated.len();
    let serialized = w.host.runtime_serialized;
    w.flush_return(peer);
    assert_eq!(w.host.flushed_roots.len(), flushed + 1);
    assert_eq!(
        w.host.flushed_roots.last(),
        Some(&(registration.token.root, 0, 0))
    );
    assert_eq!(w.host.invalidated.len(), invalidated);
    assert_eq!(w.host.runtime_serialized, serialized + 1);
    assert_eq!(w.table.entries[peer].runtime_return, None);

    w.flush_return(peer);
    assert_eq!(w.host.flushed_roots.len(), flushed + 1);
    assert_eq!(w.host.invalidated.len(), invalidated);
    assert_eq!(w.host.runtime_serialized, serialized + 1);
    w.exit(peer);
    w.exit(manager);
}

#[cfg(feature = "runtime-memory-smp")]
#[test]
fn acknowledged_ap_can_map_protect_and_unmap_shared_memory() {
    let mut w = World::new();
    let manager = w.process();
    let peer = w.process();
    w.host.smp = true;
    grant_execute_memory(&mut w, manager);
    grant_execute_memory(&mut w, peer);
    let memory = w.create(manager, 1);
    let peer_memory = w
        .grant(manager, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    assert!(w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED) > 0);
    w.table.entries[peer].cpu_owner = Some(crate::process::CpuClaim { cpu: 1, epoch: 1 });

    w.host.bootstrap = false;
    w.host.current_cpu = 1;
    let peer_base = w.map_at(
        peer,
        peer_memory,
        0,
        1,
        RW,
        MEM_MAP_FIXED,
        FIXED + PAGE_SIZE,
    );
    assert!(peer_base > 0, "AP map: {peer_base}");

    w.host.bootstrap = true;
    w.host.current_cpu = 0;
    assert_eq!(seal(&mut w, manager, memory, true), 0);

    w.host.bootstrap = false;
    w.host.current_cpu = 1;
    assert_eq!(
        protect(&mut w, peer, peer_memory, peer_base as u64, 1, RX,),
        0
    );
    assert_eq!(w.call(peer, SYS_MEM_UNMAP, peer_base as u64, 1, 0), 0);
    w.table.entries[peer].cpu_owner = None;
    w.host.bootstrap = true;
    w.host.current_cpu = 0;
    w.exit(peer);
    w.exit(manager);
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
}

#[cfg(feature = "runtime-memory-smp")]
#[path = "runtime_smp_scenario_tests.rs"]
mod scenarios;
