use crate::init_entry::RootGrants;
pub(crate) use crate::runtime_memory_protocol as protocol;

#[test]
fn runtime_peer_map_reply_is_zero_and_retains_the_address() {
    let mut base = 0;
    assert_eq!(protocol::map_reply(0x5000, &mut base), 0);
    assert_eq!(base, 0x5000);
    assert_eq!(protocol::map_reply(-38, &mut base), -38);
    assert_eq!(base, 0x5000);
}

#[test]
fn custodian_spin_has_no_completion_reply() {
    assert!(protocol::completion_reply(b's'));
    assert!(!protocol::completion_reply(protocol::CUSTODIAN_SPIN));
}

fn copy_transfers<const N: usize>(
    source: &crate::handle::HandleTable,
    copies: [crate::syscall::SpawnHandleCopy; N],
) -> (crate::handle::SpawnCopy, [crate::handle::Transfer; N]) {
    let mut bytes = std::vec::Vec::new();
    for copy in copies {
        for word in [copy.source, copy.rights, copy.flags] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    let mut transfers = [crate::handle::Transfer::EMPTY; N];
    let request = source.spawn_copy_transfers(&bytes, &mut transfers).unwrap();
    (request, transfers)
}

pub(crate) fn spawn_installed<const N: usize>(
    table: &mut crate::process::ProcessTable,
    parent: usize,
    copies: [crate::syscall::SpawnHandleCopy; N],
) -> (usize, std::vec::Vec<u64>) {
    use crate::arch::ExecutionState;
    use crate::handle::Object;

    let parent_pid = table.entries[parent].pid;
    let (request, transfers) = copy_transfers(&table.entries[parent].handles, copies);
    use crate::syscall::RIGHT_EXECUTE_MEMORY;
    let rights = if request.execute_memory {
        RIGHT_EXECUTE_MEMORY
    } else {
        0
    };
    let execute_memory = table.entries[parent]
        .execute_memory_request(rights)
        .unwrap();
    let child = table
        .claim(parent_pid, crate::program::EXTERNAL_WORKLOAD as usize)
        .unwrap();
    let inherited =
        crate::spawn_startup::default_console_rights(table, parent_pid, RootGrants::Withheld);
    if inherited != 0 {
        let default = table.entries[child]
            .handles
            .insert(Object::Console, inherited)
            .unwrap();
        table.entries[child].task.context.set_argument(0, default);
    }
    let mut issued = std::vec![0; request.handle_count];
    crate::spawn_startup::install(
        &mut table.entries[child],
        &transfers[..request.handle_count],
        &mut issued,
    )
    .unwrap();
    table.entries[child].set_execute_memory(execute_memory);
    (child, issued)
}

#[test]
fn manager_and_reader_spawns_use_only_capture_consoles() {
    use crate::arch::ExecutionState;
    use crate::handle::{Object, RIGHT_GRANT};
    use crate::memory_object::MemoryId;
    use crate::object::PipeId;
    use crate::process::{Process, ProcessState, ProcessTable};
    use crate::syscall::{RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};

    let mut table = ProcessTable::new();
    let init = table.claim(0, crate::program::INIT as usize).unwrap();
    let input = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(1)), RIGHT_READ as u32)
        .unwrap();
    table.grant_bootstrap_execute_memory(init);
    let capture = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(2)), RIGHT_WRITE as u32)
        .unwrap();
    table.entries[init]
        .handles
        .insert(Object::Console, (RIGHT_READ | RIGHT_WRITE) as u32)
        .unwrap();

    let copies =
        protocol::external_manager_copies(SpawnHandleCopy::new(input, RIGHT_READ), capture);
    let (request, transfers) = copy_transfers(&table.entries[init].handles, copies);
    let manager = table
        .claim(
            table.entries[init].pid,
            crate::program::EXTERNAL_WORKLOAD as usize,
        )
        .unwrap();
    let inherited = crate::spawn_startup::default_console_rights(
        &table,
        table.entries[manager].parent,
        RootGrants::Withheld,
    );
    let default = table.entries[manager]
        .handles
        .insert(Object::Console, inherited)
        .unwrap();
    table.entries[manager].task.context.set_argument(0, default);
    let mut manager_issued = [0; 3];
    crate::spawn_startup::install(
        &mut table.entries[manager],
        &transfers[..request.handle_count],
        &mut manager_issued,
    )
    .unwrap();
    let granted = table.entries[init]
        .execute_memory_request(crate::syscall::RIGHT_EXECUTE_MEMORY)
        .unwrap();
    assert!(request.execute_memory && granted);
    table.entries[manager].set_execute_memory(granted);

    let manager_pid = table.entries[manager].pid;
    assert_eq!(table.entries[manager].handles.live_count(), 3);
    assert_eq!(table.entries[manager].handles.console_rights(), 0);
    assert_eq!(
        table.entries[manager].task.context.argument(0),
        manager_issued[1]
    );
    assert_eq!(
        table.entries[manager]
            .handles
            .lookup(manager_issued[1])
            .unwrap()
            .rights,
        RIGHT_WRITE as u32
    );
    assert!(!crate::operator_policy::eligible(&table.entries[manager]));
    let mut manager_pin = crate::operator_policy::Placement::EMPTY;
    assert_eq!(manager_pin.publish(&table.entries[manager]), Ok(0));

    let memory = table.entries[manager]
        .handles
        .insert(
            Object::Memory(MemoryId::for_tests(7)),
            (RIGHT_READ | RIGHT_WRITE | u64::from(RIGHT_GRANT)) as u32,
        )
        .unwrap();
    let commands = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(3)), RIGHT_READ as u32)
        .unwrap();
    let replies = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(4)), RIGHT_WRITE as u32)
        .unwrap();
    let marker = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(5)), RIGHT_READ as u32)
        .unwrap();
    let copies =
        protocol::runtime_peer_copies(memory, commands, replies, marker, manager_issued[1]);
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    for expected_cpu in [1, 2] {
        let (request, transfers) = copy_transfers(&table.entries[manager].handles, copies);
        let mut reader = Process {
            pid: 100 + expected_cpu as u64,
            parent: manager_pid,
            program: crate::program::EXTERNAL_WORKLOAD as usize,
            state: ProcessState::Created,
            ..Process::EMPTY
        };
        let inherited =
            crate::spawn_startup::default_console_rights(&table, manager_pid, RootGrants::Withheld);
        if inherited != 0 {
            let default = reader.handles.insert(Object::Console, inherited).unwrap();
            reader.task.context.set_argument(0, default);
        }
        let mut issued = [0; 5];
        crate::spawn_startup::install(&mut reader, &transfers[..request.handle_count], &mut issued)
            .unwrap();
        assert!(request.execute_memory);
        assert_eq!(reader.handles.live_count(), 5);
        assert_eq!(reader.handles.console_rights(), 0);
        assert_eq!(reader.task.context.argument(0), issued[4]);
        assert_eq!(
            reader.handles.lookup(issued[4]).unwrap().object,
            Object::Pipe(PipeId::for_tests(2))
        );
        assert_eq!(
            reader.handles.lookup(issued[4]).unwrap().rights,
            RIGHT_WRITE as u32
        );
        assert!(crate::operator_policy::eligible(&reader));
        let mut pin = crate::operator_policy::Placement::EMPTY;
        assert_eq!(cursor.publish(&mut pin, &reader, 4), Ok(expected_cpu));
    }
}

#[test]
fn creator_spawn_selects_the_copied_capture_as_startup_console() {
    use crate::arch::ExecutionState;
    use crate::handle::{HandleTable, Object};
    use crate::object::PipeId;
    use crate::process::{Process, ProcessState};
    use crate::syscall::{RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};

    let mut manager = HandleTable::new(2);
    let commands = manager
        .insert(Object::Pipe(PipeId::for_tests(11)), RIGHT_READ as u32)
        .unwrap();
    let replies = manager
        .insert(Object::Pipe(PipeId::for_tests(12)), RIGHT_WRITE as u32)
        .unwrap();
    let go = manager
        .insert(Object::Pipe(PipeId::for_tests(13)), RIGHT_READ as u32)
        .unwrap();
    let capture = manager
        .insert(Object::Pipe(PipeId::for_tests(14)), RIGHT_WRITE as u32)
        .unwrap();
    let marker = manager
        .insert(Object::Pipe(PipeId::for_tests(15)), RIGHT_READ as u32)
        .unwrap();
    let (request, transfers) = copy_transfers(
        &manager,
        [
            SpawnHandleCopy::new(commands, RIGHT_READ),
            SpawnHandleCopy::new(replies, RIGHT_WRITE),
            SpawnHandleCopy::new(go, RIGHT_READ),
            SpawnHandleCopy::execute_memory(),
            protocol::creator_console_copy(capture),
            SpawnHandleCopy::new(marker, RIGHT_READ),
        ],
    );
    let mut creator = Process {
        pid: 42,
        parent: 2,
        program: crate::program::EXTERNAL_WORKLOAD as usize,
        state: ProcessState::Created,
        ..Process::EMPTY
    };
    let inherited = creator
        .handles
        .insert(Object::Console, (RIGHT_READ | RIGHT_WRITE) as u32)
        .unwrap();
    creator.task.context.set_argument(0, inherited);
    let mut issued = [0; 5];
    crate::spawn_startup::install(
        &mut creator,
        &transfers[..request.handle_count],
        &mut issued,
    )
    .unwrap();
    assert!(request.execute_memory);

    assert_eq!(creator.task.context.argument(0), issued[3]);
    assert_eq!(
        creator.handles.lookup(issued[3]).unwrap().object,
        Object::Pipe(PipeId::for_tests(14))
    );
    assert_eq!(creator.handles.console_rights(), 0);
    assert!(crate::operator_policy::eligible(&creator));
}

#[test]
fn manager_creator_and_mapper_all_match_their_entry_guards() {
    use crate::arch::ExecutionState;
    use crate::handle::{Object, RIGHT_GRANT};
    use crate::memory_object::MemoryId;
    use crate::object::PipeId;
    use crate::process::ProcessTable;
    use crate::syscall::{RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};

    let mut table = ProcessTable::new();
    let init = table.claim(0, crate::program::INIT as usize).unwrap();
    let input = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(31)), RIGHT_READ as u32)
        .unwrap();
    table.grant_bootstrap_execute_memory(init);
    let capture = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(32)), RIGHT_WRITE as u32)
        .unwrap();
    table.entries[init]
        .handles
        .insert(Object::Console, (RIGHT_READ | RIGHT_WRITE) as u32)
        .unwrap();

    let (manager, manager_handles) = spawn_installed(
        &mut table,
        init,
        protocol::external_manager_copies(SpawnHandleCopy::new(input, RIGHT_READ), capture),
    );
    assert!(protocol::runtime_manager_entry(
        &manager_handles,
        table.entries[manager].task.context.argument(0)
    ));

    let commands = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(33)), RIGHT_READ as u32)
        .unwrap();
    let replies = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(34)), RIGHT_WRITE as u32)
        .unwrap();
    let go = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(35)), RIGHT_READ as u32)
        .unwrap();
    let marker = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(36)), RIGHT_READ as u32)
        .unwrap();
    let (creator, creator_handles) = spawn_installed(
        &mut table,
        manager,
        protocol::creator_copies(commands, replies, go, manager_handles[1], marker),
    );
    assert!(protocol::creator_entry(
        &creator_handles,
        table.entries[creator].task.context.argument(0)
    ));
    assert_eq!(table.entries[creator].handles.live_count(), 5);

    let memory = table.entries[creator]
        .handles
        .insert(
            Object::Memory(MemoryId::for_tests(37)),
            (RIGHT_READ | RIGHT_WRITE | u64::from(RIGHT_GRANT)) as u32,
        )
        .unwrap();
    let (mapper, mapper_handles) = spawn_installed(
        &mut table,
        creator,
        protocol::runtime_mapper_copies(
            memory,
            creator_handles[0],
            creator_handles[1],
            creator_handles[2],
            creator_handles[3],
        ),
    );
    assert!(protocol::runtime_peer_entry(
        &mapper_handles,
        table.entries[mapper].task.context.argument(0)
    ));
    assert_eq!(mapper_handles.len(), 5);
    assert_eq!(
        table.entries[mapper].task.context.argument(0),
        mapper_handles[4]
    );
}

fn manager_and_creator(
    table: &mut crate::process::ProcessTable,
) -> (usize, usize, std::vec::Vec<u64>, std::vec::Vec<u64>) {
    use crate::handle::Object;
    use crate::object::PipeId;
    use crate::syscall::{RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};

    let init = table.claim(0, crate::program::INIT as usize).unwrap();
    let input = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(41)), RIGHT_READ as u32)
        .unwrap();
    table.grant_bootstrap_execute_memory(init);
    let capture = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(42)), RIGHT_WRITE as u32)
        .unwrap();
    table.entries[init]
        .handles
        .insert(Object::Console, (RIGHT_READ | RIGHT_WRITE) as u32)
        .unwrap();
    let (manager, manager_handles) = spawn_installed(
        table,
        init,
        protocol::external_manager_copies(SpawnHandleCopy::new(input, RIGHT_READ), capture),
    );
    let commands = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(43)), RIGHT_READ as u32)
        .unwrap();
    let replies = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(44)), RIGHT_WRITE as u32)
        .unwrap();
    let go = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(45)), RIGHT_READ as u32)
        .unwrap();
    let marker = table.entries[manager]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(46)), RIGHT_READ as u32)
        .unwrap();
    let (creator, creator_handles) = spawn_installed(
        table,
        manager,
        protocol::creator_copies(commands, replies, go, manager_handles[1], marker),
    );
    (manager, creator, manager_handles, creator_handles)
}

#[test]
fn ap_placement_survives_orphan_adoption_and_manager_reparenting() {
    use crate::process::{CpuClaim, ProcessState, ProcessTable};

    let mut table = ProcessTable::new();
    let (manager, creator, _, _) = manager_and_creator(&mut table);
    let mut creator_pin = crate::operator_policy::Placement::EMPTY;
    let mut cursor = crate::operator_policy::PlacementCursor::new();
    assert_eq!(
        cursor.publish(&mut creator_pin, &table.entries[creator], 2),
        Ok(1)
    );
    table.entries[creator].state = ProcessState::Running;
    table.entries[creator].claim_epoch = 1;
    table.entries[creator].cpu_owner = Some(CpuClaim { cpu: 1, epoch: 1 });

    let manager_pid = table.entries[manager].pid;
    assert_eq!(table.reparent_children_to_live_init(manager_pid), Some(1));
    assert_eq!(table.entries[creator].parent, 1);
    assert_eq!(creator_pin.validate(&table.entries[creator], 1), Ok(()));

    table.entries[manager].parent = 99;
    assert!(!crate::operator_policy::eligible(&table.entries[manager]));
}

#[test]
fn ordinary_exec_memory_launch_is_not_manager_pinned() {
    use crate::arch::ExecutionState;
    use crate::handle::Object;
    use crate::object::PipeId;
    use crate::process::ProcessTable;
    use crate::syscall::{RIGHT_READ, RIGHT_WRITE, SpawnHandleCopy};

    let mut table = ProcessTable::new();
    let init = table.claim(0, crate::program::INIT as usize).unwrap();
    let input = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(47)), RIGHT_READ as u32)
        .unwrap();
    table.grant_bootstrap_execute_memory(init);
    let capture = table.entries[init]
        .handles
        .insert(Object::Pipe(PipeId::for_tests(48)), RIGHT_WRITE as u32)
        .unwrap();
    let (ordinary, ordinary_handles) = spawn_installed(
        &mut table,
        init,
        [
            SpawnHandleCopy::new(input, RIGHT_READ),
            SpawnHandleCopy::execute_memory(),
            SpawnHandleCopy::console(capture, RIGHT_WRITE),
        ],
    );
    assert_eq!(ordinary_handles.len(), 2);
    assert_eq!(
        ordinary_handles[1],
        table.entries[ordinary].task.context.argument(0)
    );
    assert!(table.entries[ordinary].execute_memory);
    assert!(!protocol::runtime_manager_entry(
        &ordinary_handles,
        table.entries[ordinary].task.context.argument(0),
    ));
    assert!(crate::operator_policy::eligible(&table.entries[ordinary]));
    let mut pin = crate::operator_policy::Placement::EMPTY;
    assert_eq!(pin.publish(&table.entries[ordinary]), Ok(1));
}

#[test]
fn creator_commands_and_exit_signal_use_distinct_pipes() {
    let source = include_str!("../user/src/bin/mem_object_test/runtime_smp.rs");
    let scenario = source
        .split("fn creator_scenario(")
        .nth(1)
        .expect("creator scenario");
    let scenario = &scenario[..scenario.find("\n}\n").expect("end of creator scenario")];
    assert!(scenario.contains("creator.mapper.ask(b'm')"));
    assert!(scenario.contains("CUSTODIAN_SPIN"));
    assert!(scenario.contains("creator.mapper.ask(b't')"));
    assert!(scenario.contains("creator.go"));
    assert!(!source.contains("creator.commands = Pipe::from_raw(go_writer)"));
}
