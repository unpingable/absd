use super::*;

const CODE: [u8; 6] = [0xb8, 0x2a, 0, 0, 0, 0xc3];
const PATTERN: u64 = 0x4d45_534d_5055_0001;

struct Shared {
    manager: usize,
    memory: u64,
    base: u64,
}

fn world() -> World {
    let mut w = World::new();
    let init = w.process();
    w.table.entries[init].program = crate::program::INIT as usize;
    w.host.smp = true;
    w
}

fn on_ap<R>(w: &mut World, cpu: u8, call: impl FnOnce(&mut World) -> R) -> R {
    w.host.bootstrap = false;
    w.host.current_cpu = cpu;
    let result = call(w);
    w.host.bootstrap = true;
    w.host.current_cpu = 0;
    result
}

fn place_peer(
    w: &mut World,
    manager: usize,
    cursor: &mut crate::operator_policy::PlacementCursor,
    count: u8,
) -> (usize, u8) {
    let slot = w.process();
    w.table.entries[slot].parent = w.table.entries[manager].pid;
    w.table.entries[slot].program = crate::program::EXTERNAL_WORKLOAD as usize;
    w.table.entries[slot].state = crate::process::ProcessState::Created;
    let mut pin = crate::operator_policy::Placement::EMPTY;
    let cpu = cursor
        .publish(&mut pin, &w.table.entries[slot], count)
        .unwrap();
    assert_ne!(cpu, 0);
    w.table.entries[slot].state = crate::process::ProcessState::Running;
    w.table.entries[slot].claim_epoch = 1;
    w.table.entries[slot].cpu_owner = Some(crate::process::CpuClaim { cpu, epoch: 1 });
    pin.validate(&w.table.entries[slot], cpu).unwrap();
    (slot, cpu)
}

fn shared(w: &mut World) -> Shared {
    let input = w.table.entries[0]
        .handles
        .insert(
            Object::Pipe(crate::object::PipeId::for_tests(90)),
            RIGHT_READ,
        )
        .unwrap();
    w.table.entries[0].execute_memory = true;
    let capture = w.table.entries[0]
        .handles
        .insert(
            Object::Pipe(crate::object::PipeId::for_tests(91)),
            RIGHT_WRITE,
        )
        .unwrap();
    let (manager, _) = crate::runtime_smp_fixture_tests::spawn_installed(
        &mut w.table,
        0,
        crate::runtime_smp_fixture_tests::protocol::external_manager_copies(
            SpawnHandleCopy::new(input, RIGHT_READ as u64),
            capture,
        ),
    );
    w.initialize_process(manager);
    let mut pin = crate::operator_policy::Placement::EMPTY;
    assert_eq!(pin.publish(&w.table.entries[manager]), Ok(0));
    w.table.entries[manager].state = crate::process::ProcessState::Running;
    w.table.entries[manager].claim_epoch = 1;
    w.table.entries[manager].cpu_owner = Some(crate::process::CpuClaim { cpu: 0, epoch: 1 });
    pin.validate(&w.table.entries[manager], 0).unwrap();
    w.table.entries[manager].cpu_owner = None;
    let memory = w.create(manager, 1);
    let base = w.map_at(manager, memory, 0, 1, RW, MEM_MAP_FIXED, FIXED);
    assert!(base > 0);
    let base = base as u64;
    for (offset, value) in CODE.iter().enumerate() {
        assert!(w.write(manager, base + offset as u64, *value));
    }
    for (offset, value) in PATTERN.to_le_bytes().iter().enumerate() {
        assert!(w.write(manager, base + PAGE_SIZE - 8 + offset as u64, *value));
    }
    Shared {
        manager,
        memory,
        base,
    }
}

fn map_peer_handle(w: &mut World, peer: usize, cpu: u8, memory: u64, base: u64) -> u64 {
    on_ap(w, cpu, |w| {
        let mapped = w.map_at(peer, memory, 0, 1, RW, MEM_MAP_FIXED, base);
        assert!(mapped > 0, "AP map: {mapped}");
        let mut retained = 0;
        assert_eq!(
            crate::runtime_smp_fixture_tests::protocol::map_reply(mapped, &mut retained),
            0
        );
        assert_eq!(retained, mapped as u64);
        retained
    })
}

fn grant_and_map(
    w: &mut World,
    owner: usize,
    peer: usize,
    cpu: u8,
    memory: u64,
    base: u64,
) -> (u64, u64) {
    let peer_memory = w
        .grant(owner, memory, peer, RIGHT_READ | RIGHT_WRITE)
        .unwrap();
    let peer_base = map_peer_handle(w, peer, cpu, peer_memory, base);
    (peer_memory, peer_base)
}

fn host_enter(w: &World, slot: usize, address: u64) -> Option<u32> {
    let leaf = entry(w, slot, address);
    if leaf & (ENTRY_PRESENT | ENTRY_NO_EXECUTE) != ENTRY_PRESENT {
        return None;
    }
    CODE.iter()
        .enumerate()
        .all(|(offset, value)| byte(w, slot, address + offset as u64) == *value)
        .then_some(42)
}

fn read_word(w: &World, slot: usize, address: u64) -> Option<u64> {
    let mut bytes = [0; 8];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        *byte = w.read(slot, address + offset as u64)?;
    }
    Some(u64::from_le_bytes(bytes))
}

fn fault_vector<T>(access: Option<T>) -> u64 {
    access.map_or(14, |_| 0)
}

fn unmap_peer(w: &mut World, peer: usize, cpu: u8, base: u64) {
    on_ap(w, cpu, |w| {
        assert_eq!(w.call(peer, SYS_MEM_UNMAP, base, 1, 0), 0);
    });
}

fn exit_peer(w: &mut World, peer: usize, cpu: u8) {
    w.table.entries[peer].cpu_owner = None;
    on_ap(w, cpu, |w| w.exit(peer));
}

fn finish_shared(w: &mut World, shared: &Shared, peers: &[(usize, u8, u64)]) {
    for &(peer, cpu, base) in peers {
        unmap_peer(w, peer, cpu, base);
    }
    assert_eq!(w.call(shared.manager, SYS_MEM_UNMAP, shared.base, 1, 0), 0);
    for &(peer, cpu, _) in peers {
        exit_peer(w, peer, cpu);
    }
    w.exit(shared.manager);
    assert_zero(w);
}

fn assert_zero(w: &World) {
    assert_eq!((w.objects.counts(), w.frames.shared_frames()), ((0, 0), 0));
}

#[test]
fn scenario_one_command_sequence_reaches_rx_and_two_ap_readers() {
    let mut w = world();
    let shared = shared(&mut w);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    let (a, cpu_a) = place_peer(&mut w, shared.manager, &mut cursor, 4);
    let (b, cpu_b) = place_peer(&mut w, shared.manager, &mut cursor, 4);
    assert_eq!((cpu_a, cpu_b), (1, 2));
    let (_, base_a) = grant_and_map(
        &mut w,
        shared.manager,
        a,
        cpu_a,
        shared.memory,
        FIXED + PAGE_SIZE,
    );
    let (_, base_b) = grant_and_map(
        &mut w,
        shared.manager,
        b,
        cpu_b,
        shared.memory,
        FIXED + 2 * PAGE_SIZE,
    );
    grant_execute_memory(&mut w, a);
    grant_execute_memory(&mut w, b);

    assert_eq!(seal(&mut w, shared.manager, shared.memory, true), 0);
    assert_eq!(
        protect(&mut w, shared.manager, shared.memory, shared.base, 1, RX),
        0
    );
    assert_eq!(host_enter(&w, shared.manager, shared.base), Some(42));
    assert_eq!(read_word(&w, a, base_a + PAGE_SIZE - 8), Some(PATTERN));
    assert_eq!(read_word(&w, b, base_b + PAGE_SIZE - 8), Some(PATTERN));

    finish_shared(&mut w, &shared, &[(a, cpu_a, base_a), (b, cpu_b, base_b)]);
}

#[test]
fn scenario_two_command_sequence_revokes_ap_execution() {
    let mut w = world();
    let shared = shared(&mut w);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    let (peer, cpu) = place_peer(&mut w, shared.manager, &mut cursor, 2);
    grant_execute_memory(&mut w, peer);
    let (peer_memory, peer_base) = grant_and_map(
        &mut w,
        shared.manager,
        peer,
        cpu,
        shared.memory,
        FIXED + PAGE_SIZE,
    );
    assert_eq!(seal(&mut w, shared.manager, shared.memory, true), 0);
    on_ap(&mut w, cpu, |w| {
        assert_eq!(protect(w, peer, peer_memory, peer_base, 1, RX), 0);
    });
    assert_eq!(host_enter(&w, peer, peer_base), Some(42));

    assert_eq!(
        w.revoke(
            shared.manager,
            shared.memory,
            MEM_REVOKE_ALL_OTHERS,
            Identity {
                pid: 0,
                incarnation: 0
            }
        ),
        0
    );
    assert_eq!(fault_vector(host_enter(&w, peer, peer_base)), 14);

    assert_eq!(w.call(shared.manager, SYS_MEM_UNMAP, shared.base, 1, 0), 0);
    exit_peer(&mut w, peer, cpu);
    w.exit(shared.manager);
    assert_zero(&w);
}

#[test]
fn scenario_three_command_sequence_ends_after_ack_before_fault_and_departure() {
    let mut w = world();
    let shared = shared(&mut w);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    let (peer, cpu) = place_peer(&mut w, shared.manager, &mut cursor, 2);
    let (_, peer_base) = grant_and_map(
        &mut w,
        shared.manager,
        peer,
        cpu,
        shared.memory,
        FIXED + PAGE_SIZE,
    );
    let shared_frames = w.frames.shared_frames();
    w.host.missing_ack = true;

    assert!(!w.try_exit(shared.manager));
    assert_eq!(w.frames.shared_frames(), shared_frames);

    w.host.missing_ack = false;
    assert!(w.try_exit(shared.manager));
    assert_eq!(w.frames.shared_frames(), 0);
    assert_eq!(fault_vector(read_word(&w, peer, peer_base)), 14);

    exit_peer(&mut w, peer, cpu);
    assert_zero(&w);
}

#[test]
fn scenario_four_command_sequence_fences_inactive_return_before_fault() {
    let mut w = world();
    let shared = shared(&mut w);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    let (peer, cpu) = place_peer(&mut w, shared.manager, &mut cursor, 2);
    let (_, peer_base) = grant_and_map(
        &mut w,
        shared.manager,
        peer,
        cpu,
        shared.memory,
        FIXED + PAGE_SIZE,
    );
    w.table.entries[peer].cpu_owner = None;
    let shared_frames = w.frames.shared_frames();

    assert!(!w.try_exit(shared.manager));
    assert!(!w.try_exit(shared.manager));
    assert_eq!(w.frames.shared_frames(), shared_frames);
    w.flush_return(peer);
    assert!(w.try_exit(shared.manager));
    assert_eq!(fault_vector(w.read(peer, peer_base)), 14);

    exit_peer(&mut w, peer, cpu);
    assert_zero(&w);
}

#[test]
fn scenario_five_command_sequence_retries_pending_seal_without_duplicate_free() {
    let mut w = world();
    let shared = shared(&mut w);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    let (peer, cpu) = place_peer(&mut w, shared.manager, &mut cursor, 2);
    let (_, peer_base) = grant_and_map(
        &mut w,
        shared.manager,
        peer,
        cpu,
        shared.memory,
        FIXED + PAGE_SIZE,
    );
    let shared_frames = w.frames.shared_frames();
    w.host.missing_ack = true;

    assert_eq!(
        seal(&mut w, shared.manager, shared.memory, true),
        ERROR_AGAIN
    );
    assert_eq!(w.frames.shared_frames(), shared_frames);
    w.host.missing_ack = false;
    assert_eq!(seal(&mut w, shared.manager, shared.memory, true), 0);
    assert_eq!(
        protect(&mut w, shared.manager, shared.memory, shared.base, 1, RX),
        0
    );
    assert_eq!(host_enter(&w, shared.manager, shared.base), Some(42));
    assert_eq!(
        read_word(&w, peer, peer_base + PAGE_SIZE - 8),
        Some(PATTERN)
    );
    assert_eq!(w.frames.shared_frames(), shared_frames);

    finish_shared(&mut w, &shared, &[(peer, cpu, peer_base)]);
}
