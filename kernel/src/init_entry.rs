//! Where init's root grants ride into its entry registers.
//!
//! A process starts with its arguments in the ISA's integer argument
//! registers, in the order `user/src/lib.rs` `entry!` names them: the
//! console, the handed-over handle, the argument word, and for init alone
//! the NIC, the machine and the read-only maintenance target. The slots are
//! named here and bounded at compile time by [`ENTRY_ARGUMENTS`], the exact
//! number of registers each ISA maps (`arch::ExecutionState`): a slot the
//! table cannot carry does not build, instead of indexing past the table
//! when the first boot grants it (bob, 2026-11-09: `MAINTENANCE` was 5 on a
//! five-register x86_64 table and panicked the kernel after the target was
//! published).
use crate::arch::{ENTRY_ARGUMENTS, ExecutionContext, ExecutionState};

/// The console handle, or zero when no console was granted.
pub const CONSOLE: usize = 0;
/// The handed-over handle: init's block device, a child's one transfer.
pub const HANDLE: usize = 1;
/// The argument word, or a startup vector's length.
pub const ARGUMENT: usize = 2;
/// Init only: the NIC, in a `net` boot that found one.
pub const NIC: usize = 3;
/// Init only: the machine object, in every boot.
pub const MACHINE: usize = 4;
/// Init only: the read-only maintenance target, when the boot granted one.
pub const MAINTENANCE: usize = 5;
const _: () = assert!(MAINTENANCE < ENTRY_ARGUMENTS);
const _: () = assert!(
    MACHINE < MAINTENANCE
        && NIC < MACHINE
        && ARGUMENT < NIC
        && HANDLE < ARGUMENT
        && CONSOLE < HANDLE
);

/// Whether a spawn may receive the kernel's root grants at all: every
/// spawn site says. Only the kernel spawns with parent 0, and it does so
/// for init, for the construction probe of `sched::exhaustion_test`, for
/// the SMP startup actors and AP pressure fixtures, and for the stopped-wake
/// sleeper; only init's start passes `Granted`, established by reading the
/// sites (`tests::granted_is_spelled_only_at_the_init_start_sites` guards
/// that spelling against drift; it is not a proof). A granted maintenance target
/// released by the probe's teardown would be its last live holder, and the
/// target would retire before init runs (bob, 2026-11-09, case A).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootGrants {
    Granted,
    Withheld,
}

/// A root-parent spawn that asked for them: init, and nothing the kernel
/// builds only to tear down. Children (parent != 0) never qualify.
pub const fn eligible(parent: u64, root_grants: RootGrants) -> bool {
    parent == 0 && matches!(root_grants, RootGrants::Granted)
}

/// The handles the kernel inserted into init's table for its root grants;
/// `None` where the boot has no such object.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Grants {
    pub block: Option<u64>,
    pub maintenance: Option<u64>,
    pub nic: Option<u64>,
    pub machine: Option<u64>,
}

/// Places each granted handle in its slot and leaves the others untouched.
pub fn place(context: &mut ExecutionContext, grants: Grants) {
    for (slot, handle) in [
        (HANDLE, grants.block),
        (MAINTENANCE, grants.maintenance),
        (NIC, grants.nic),
        (MACHINE, grants.machine),
    ] {
        if let Some(handle) = handle {
            context.set_argument(slot, handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::EMPTY_CONTEXT;

    /// Init's entry state for a durable boot with a maintenance target and
    /// no NIC: the shape of the #63 slice 1 positive case.
    fn durable_with_target() -> ExecutionContext {
        let mut context = EMPTY_CONTEXT;
        place(
            &mut context,
            Grants {
                block: Some(3),
                maintenance: Some(4),
                nic: None,
                machine: Some(5),
            },
        );
        context
    }

    /// A spelling guard, not a proof: `RootGrants::Granted` is written at
    /// init's start and nowhere else (the x86_64 start in `main.rs` once, the
    /// two aarch64 start branches), and `sched` only forwards a caller's
    /// choice. The guard catches a new literal `RootGrants::Granted`; an
    /// alias, a macro or a variable would pass it, so a reviewer still reads
    /// every parent-0 spawn site when one is added.
    #[test]
    fn granted_is_spelled_only_at_the_init_start_sites() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let expected = [("main.rs", 1), ("arch/aarch64/kernel.rs", 2)];
        for (file, count) in expected {
            let text = std::fs::read_to_string(root.join(file)).unwrap();
            assert_eq!(text.matches("RootGrants::Granted").count(), count, "{file}");
        }
        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let relative = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if path.extension().is_some_and(|e| e == "rs")
                    && relative != "init_entry.rs"
                    && !expected.iter().any(|(file, _)| *file == relative)
                {
                    let text = std::fs::read_to_string(&path).unwrap();
                    assert!(
                        !text.contains("RootGrants::Granted"),
                        "{relative} grants root authority"
                    );
                }
            }
        }
    }

    #[test]
    fn kernel_fixtures_receive_no_implicit_console() {
        use crate::handle::{RIGHT_READ, RIGHT_WRITE};
        use crate::spawn_startup::default_console_rights;
        let table = crate::process::ProcessTable::new();
        assert_eq!(default_console_rights(&table, 0, RootGrants::Withheld), 0);
        assert_eq!(
            default_console_rights(&table, 0, RootGrants::Granted),
            RIGHT_READ | RIGHT_WRITE
        );
        assert_eq!(default_console_rights(&table, 42, RootGrants::Withheld), 0);
    }

    #[test]
    fn only_init_is_eligible_for_root_grants() {
        assert!(eligible(0, RootGrants::Granted));
        assert!(!eligible(0, RootGrants::Withheld), "the construction probe");
        assert!(!eligible(1, RootGrants::Granted), "a child of init");
        assert!(!eligible(7, RootGrants::Withheld));
    }

    #[test]
    fn every_grant_lands_in_its_own_slot_and_reads_back() {
        let context = durable_with_target();
        assert_eq!(context.argument(CONSOLE), 0);
        assert_eq!(context.argument(HANDLE), 3);
        assert_eq!(context.argument(ARGUMENT), 0);
        assert_eq!(context.argument(NIC), 0);
        assert_eq!(context.argument(MACHINE), 5);
        assert_eq!(context.argument(MAINTENANCE), 4);
    }

    #[test]
    fn the_slots_are_distinct_and_inside_the_table() {
        let slots = [CONSOLE, HANDLE, ARGUMENT, NIC, MACHINE, MAINTENANCE];
        for (index, slot) in slots.iter().enumerate() {
            assert!(*slot < ENTRY_ARGUMENTS);
            assert!(!slots[..index].contains(slot));
        }
        let mut context = EMPTY_CONTEXT;
        for (marker, slot) in slots.iter().enumerate() {
            context.set_argument(*slot, 0x100 + marker as u64);
        }
        for (marker, slot) in slots.iter().enumerate() {
            assert_eq!(context.argument(*slot), 0x100 + marker as u64);
        }
    }

    /// The SysV order the user entry (`__absd_main`) reads: RDI, RSI, RDX,
    /// RCX, R8, R9; `boot.S` saves r15 first, so R9 is frame word 8 and R8
    /// word 9. The maintenance target must reach R9, not fall off the table.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_64_places_the_maintenance_target_in_r9() {
        use crate::syscall::{FRAME_RDI, FRAME_RDX, FRAME_RSI};
        const FRAME_RCX: usize = 13;
        const FRAME_R8: usize = 9;
        const FRAME_R9: usize = 8;
        let context = durable_with_target();
        assert_eq!(context[FRAME_RDI], 0);
        assert_eq!(context[FRAME_RSI], 3);
        assert_eq!(context[FRAME_RDX], 0);
        assert_eq!(context[FRAME_RCX], 0);
        assert_eq!(context[FRAME_R8], 5);
        assert_eq!(context[FRAME_R9], 4);
        for (word, value) in context.iter().enumerate() {
            let granted = [FRAME_RSI, FRAME_R8, FRAME_R9].contains(&word);
            assert_eq!(*value != 0, granted, "frame word {word}");
        }
    }
}
