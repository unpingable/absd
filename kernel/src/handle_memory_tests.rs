//! The memory handle kind: what its rights are, and that authority over a
//! memory object travels only as stated (docs/MEMORY-OBJECTS.md).
use super::*;
use crate::memory_object::MemoryId;
use crate::syscall::{
    ERROR_BAD_HANDLE, ERROR_RIGHTS, ERROR_STALE, SPAWN_HANDLE_COPY_BYTES, SPAWN_HANDLE_COPY_CONSOLE,
};

fn memory(index: u16) -> Object {
    Object::Memory(MemoryId::for_tests(index))
}

fn copy(table: &HandleTable, source: u64, rights: u64, flags: u64) -> Result<Transfer, i64> {
    let mut bytes = [0u8; SPAWN_HANDLE_COPY_BYTES];
    for (chunk, word) in bytes
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([source, rights, flags])
    {
        *chunk = word.to_le_bytes();
    }
    let mut out = [Transfer::EMPTY];
    table.spawn_copy_transfers(&bytes, &mut out).map(|copy| {
        assert_eq!(copy.handle_count, 1);
        assert!(!copy.execute_memory);
        out[0]
    })
}

#[test]
fn memory_grant_is_a_distinct_bit_and_wait_keeps_its_existing_meaning() {
    assert_eq!(RIGHT_GRANT, 1 << 8);
    assert_eq!(
        RIGHT_GRANT & (RIGHT_READ | RIGHT_WRITE | RIGHT_WAIT | RIGHT_KILL),
        0
    );
    assert_eq!(
        memory(1).valid_rights(),
        RIGHT_READ | RIGHT_WRITE | RIGHT_KILL | RIGHT_GRANT
    );
    let mut table = HandleTable::new(3);
    for rights in 0..=u8::MAX {
        let rights = u32::from(rights);
        let accepted = table.insert(memory(1), rights).map(|handle| {
            table.close(handle).unwrap();
        });
        assert_eq!(
            accepted.is_ok(),
            rights & !MEMORY_RIGHTS == 0,
            "rights {rights:#x}"
        );
    }
    let grant_only = table.insert(memory(1), RIGHT_GRANT).unwrap();
    assert!(table.close(grant_only).is_ok());
    assert_eq!(
        table.insert(memory(1), RIGHT_WAIT),
        Err(HandleError::Rights)
    );
    for other in [
        Object::Console,
        Object::Diagnostics,
        Object::Clock,
        Object::Block(BlockId::RAM),
        Object::Nic,
    ] {
        assert_eq!(other.valid_rights() & RIGHT_GRANT, 0, "{other:?}");
        assert_eq!(
            table.insert(other, other.valid_rights() | RIGHT_GRANT),
            Err(HandleError::Rights),
            "{other:?}"
        );
    }
    let recovery = table.insert(Object::Machine, RIGHT_WAIT).unwrap();
    let copied = copy(&table, recovery, u64::from(RIGHT_WAIT), 0).unwrap();
    assert_eq!(copied.object, Object::Machine);
    assert_eq!(copied.rights, RIGHT_WAIT);
}

#[test]
fn duplicating_a_memory_handle_can_only_narrow_it() {
    let mut table = HandleTable::new(3);
    let full = table.insert(memory(1), MEMORY_RIGHTS).unwrap();
    let (reader, object) = table.duplicate(full, RIGHT_READ).unwrap();
    assert_eq!(object, memory(1));
    assert_eq!(table.lookup(reader).unwrap().rights, RIGHT_READ);
    assert_eq!(
        table.duplicate(full, RIGHT_READ | RIGHT_GRANT),
        Err(HandleError::Rights)
    );
    for wider in [
        RIGHT_READ | RIGHT_WRITE,
        RIGHT_READ | RIGHT_KILL,
        MEMORY_RIGHTS,
        RIGHT_READ | RIGHT_FOREIGN,
        1 << 6,
    ] {
        assert_eq!(
            table.duplicate(reader, wider),
            Err(HandleError::Rights),
            "{wider:#x}"
        );
    }
    let (plain, _) = table.duplicate(reader, RIGHT_READ).unwrap();
    assert_eq!(
        table.duplicate(plain, RIGHT_READ | RIGHT_GRANT),
        Err(HandleError::Rights)
    );
    // Grant cannot be conjured on another kind by duplication either.
    let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
    assert_eq!(
        table.duplicate(console, RIGHT_WRITE | RIGHT_GRANT),
        Err(HandleError::Rights)
    );
    assert_eq!(table.live_count(), 4);
}

#[test]
fn a_memory_handle_reaches_a_child_only_by_a_granted_stated_subset() {
    let mut table = HandleTable::new(3);
    let full = table.insert(memory(1), MEMORY_RIGHTS).unwrap();
    let reader = table.insert(memory(1), RIGHT_READ | RIGHT_GRANT).unwrap();
    let ungranted = table
        .insert(memory(1), RIGHT_READ | RIGHT_WRITE | RIGHT_KILL)
        .unwrap();
    let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
    // The one route: an explicit copy from a handle that carries grant.
    let granted = copy(&table, full, u64::from(RIGHT_READ), 0).unwrap();
    assert_eq!((granted.object, granted.rights), (memory(1), RIGHT_READ));
    assert!(!granted.as_console);
    assert!(copy(&table, full, u64::from(MEMORY_RIGHTS), 0).is_ok());
    assert!(copy(&table, reader, u64::from(RIGHT_READ | RIGHT_GRANT), 0).is_ok());
    // Read-only attenuation holds across generations of grants: nothing a
    // read-only holder can ask for is writable or manages.
    for wider in [
        RIGHT_WRITE,
        RIGHT_KILL,
        RIGHT_READ | RIGHT_WRITE,
        MEMORY_RIGHTS,
    ] {
        assert_eq!(
            copy(&table, reader, u64::from(wider), 0),
            Err(ERROR_RIGHTS),
            "{wider:#x}"
        );
    }
    // Without grant nothing is copied, whatever else the handle carries.
    for rights in [0, RIGHT_READ, RIGHT_READ | RIGHT_WRITE | RIGHT_KILL] {
        assert_eq!(
            copy(&table, ungranted, u64::from(rights), 0),
            Err(ERROR_RIGHTS),
            "{rights:#x}"
        );
    }
    // Not as a console, not by the all-rights legacy route, and no grant
    // bit on any other kind or beyond the defined bits.
    assert_eq!(
        copy(
            &table,
            full,
            u64::from(RIGHT_WRITE),
            SPAWN_HANDLE_COPY_CONSOLE
        ),
        Err(ERROR_BAD_HANDLE)
    );
    assert_eq!(
        table.legacy_spawn_transfer(full, false),
        Err(ERROR_BAD_HANDLE)
    );
    assert_eq!(
        table.legacy_spawn_transfer(full, true),
        Err(ERROR_BAD_HANDLE)
    );
    assert_eq!(
        copy(&table, console, u64::from(RIGHT_WRITE | RIGHT_GRANT), 0),
        Err(ERROR_RIGHTS)
    );
    assert_eq!(copy(&table, full, 1 << 6, 0), Err(ERROR_RIGHTS));
    assert_eq!(copy(&table, full, 1 << 10, 0), Err(ERROR_RIGHTS));
    // A revoked holder passes nothing on.
    assert_eq!(table.revoke_memory(MemoryId::for_tests(1)), 3);
    assert_eq!(
        copy(&table, full, u64::from(RIGHT_READ), 0),
        Err(ERROR_STALE)
    );
}

/// Rule E2's second half: a granted child is a bootstrap-CPU task.
#[cfg(not(feature = "runtime-memory-smp"))]
#[test]
fn any_memory_handle_pins_its_holder_to_the_bootstrap_cpu() {
    let mut table = HandleTable::new(3);
    let pipe = Object::Diagnostics;
    table.insert(pipe, RIGHT_READ).unwrap();
    assert!(!table.has_bsp_authority());
    let handle = table.insert(memory(4), RIGHT_READ).unwrap();
    assert!(table.has_bsp_authority());
    table.revoke_memory(MemoryId::for_tests(4));
    assert!(table.has_bsp_authority());
    table.close(handle).unwrap();
    assert!(!table.has_bsp_authority());
}

/// Acknowledged SMP uses the existing fixed operator placement instead.
#[cfg(feature = "runtime-memory-smp")]
#[test]
fn runtime_smp_memory_handles_do_not_pin_to_the_bootstrap_cpu() {
    let mut table = HandleTable::new(3);
    table.insert(Object::Diagnostics, RIGHT_READ).unwrap();
    assert!(!table.has_bsp_authority());
    let handle = table.insert(memory(4), RIGHT_READ).unwrap();
    assert!(!table.has_bsp_authority());
    table.revoke_memory(MemoryId::for_tests(4));
    assert!(!table.has_bsp_authority());
    table.close(handle).unwrap();
    assert!(!table.has_bsp_authority());
}

#[test]
fn revoking_marks_every_handle_to_that_issue_and_no_other() {
    let mut table = HandleTable::new(3);
    let a = table.insert(memory(1), MEMORY_RIGHTS).unwrap();
    let b = table.insert(memory(1), RIGHT_READ).unwrap();
    let other = table.insert(memory(2), MEMORY_RIGHTS).unwrap();
    let id = MemoryId::for_tests(1);
    assert!(table.holds_memory(id));
    assert!(!table.holds_memory(MemoryId::for_tests(3)));
    assert_eq!(table.revoke_memory(id), 2);
    assert_eq!(table.revoke_memory(id), 0);
    for (handle, rights) in [(a, MEMORY_RIGHTS), (b, RIGHT_READ)] {
        let found = table.lookup(handle).unwrap();
        // Same slot, value and rights; the name it carries no longer resolves.
        assert_eq!(found.rights, rights);
        assert_eq!(found.object, Object::Memory(id.revoked()));
    }
    assert!(table.holds_memory(id));
    assert_eq!(table.lookup(other).unwrap().object, memory(2));
    assert_eq!(table.live_count(), 3);
}
