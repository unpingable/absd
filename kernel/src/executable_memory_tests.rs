use super::*;
use crate::syscall::PERSONALITY_NATIVE;

#[test]
fn shared_execution_requires_the_process_grant_and_foreign_traps_stay_closed() {
    let mut table = ProcessTable::new();
    let init = table.claim(0, crate::program::INIT as usize).unwrap();
    assert_eq!(require(&table, init), Err(ERROR_RIGHTS));
    table.grant_bootstrap_execute_memory(init);
    assert_eq!(require(&table, init), Ok(()));

    // This is the same gate used before native syscall number dispatch.
    table.entries[init].foreign = crate::foreign::ForeignState::LINUX;
    assert!(crate::foreign::native_trap_allowed(PERSONALITY_NATIVE));
    assert!(!crate::foreign::native_trap_allowed(
        table.entries[init].foreign.personality,
    ));
}
