use absd_abi::syscall::{RIGHT_WRITE, SpawnHandleCopy};

pub const CUSTODIAN_SPIN: u8 = b'c';

pub fn completion_reply(command: u8) -> bool {
    command != CUSTODIAN_SPIN
}

#[allow(dead_code)]
pub fn runtime_launch_requested(input: &[u8]) -> bool {
    cfg!(feature = "runtime-memory-smp") && input.starts_with(b"runtime-smp-")
}

pub fn creator_console_copy(source: u64) -> SpawnHandleCopy {
    SpawnHandleCopy::console(source, RIGHT_WRITE)
}

pub fn external_manager_copies(input: SpawnHandleCopy, capture: u64) -> [SpawnHandleCopy; 4] {
    let role = SpawnHandleCopy::new(input.source, input.rights);
    [
        input,
        SpawnHandleCopy::execute_memory(),
        SpawnHandleCopy::console(capture, RIGHT_WRITE),
        role,
    ]
}

pub fn runtime_peer_copies(
    memory: u64,
    commands: u64,
    replies: u64,
    marker: u64,
    capture: u64,
) -> [SpawnHandleCopy; 6] {
    [
        SpawnHandleCopy::new(memory, absd_abi::syscall::RIGHT_READ | RIGHT_WRITE),
        SpawnHandleCopy::execute_memory(),
        SpawnHandleCopy::new(commands, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::new(replies, RIGHT_WRITE),
        SpawnHandleCopy::new(marker, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::console(capture, RIGHT_WRITE),
    ]
}

pub fn creator_copies(
    commands: u64,
    replies: u64,
    go: u64,
    capture: u64,
    marker: u64,
) -> [SpawnHandleCopy; 6] {
    [
        SpawnHandleCopy::new(commands, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::new(replies, RIGHT_WRITE),
        SpawnHandleCopy::new(go, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::execute_memory(),
        creator_console_copy(capture),
        SpawnHandleCopy::new(marker, absd_abi::syscall::RIGHT_READ),
    ]
}

pub fn runtime_mapper_copies(
    memory: u64,
    commands: u64,
    replies: u64,
    go: u64,
    capture: u64,
) -> [SpawnHandleCopy; 6] {
    [
        SpawnHandleCopy::new(memory, absd_abi::syscall::RIGHT_READ | RIGHT_WRITE),
        SpawnHandleCopy::execute_memory(),
        SpawnHandleCopy::new(commands, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::new(replies, RIGHT_WRITE),
        SpawnHandleCopy::new(go, absd_abi::syscall::RIGHT_READ),
        SpawnHandleCopy::console(capture, RIGHT_WRITE),
    ]
}

pub fn runtime_manager_entry(handles: &[u64], console: u64) -> bool {
    handles.len() == 3 && handles[1] == console
}

pub fn creator_entry(handles: &[u64], console: u64) -> bool {
    handles.len() == 5 && handles[3] == console
}

pub fn runtime_peer_entry(handles: &[u64], console: u64) -> bool {
    handles.len() == 5 && handles[4] == console
}

pub fn map_reply(mapped: i64, base: &mut u64) -> i64 {
    if mapped > 0 {
        *base = mapped as u64;
        0
    } else {
        mapped
    }
}
