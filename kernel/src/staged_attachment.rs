//! Finite transfer attachment for a reserved, unpublished child.
use crate::handle::{HandleTable, Object, RIGHT_READ, RIGHT_WRITE, SpawnAttachError, Transfer};
use crate::syscall::MAX_SPAWN_HANDLES;

#[derive(Debug, Eq, PartialEq)]
pub enum AttachError {
    Invalid,
    Handles,
    Write,
}

/// Public construction classes never grant FSD or boot control authority.
pub fn construction_pipe_class(wire: u64) -> Option<crate::object::PipeClass> {
    use crate::object::PipeClass;
    Some(match wire {
        0 => PipeClass::Ordinary,
        1 => PipeClass::Startup,
        2 => PipeClass::Foreground,
        3 => PipeClass::Session,
        4 => PipeClass::Network,
        _ => return None,
    })
}

/// Ordinary copies cannot lend another account's resources or any FSD
/// channel. The escrow redemption path alone installs the two FSD ends.
pub fn ordinary_transfers_allowed(
    pipes: &crate::object::PipeTable,
    account: crate::fsd_escrow::AccountRef,
    transfers: &[Transfer],
) -> bool {
    use crate::object::PipeClass;
    transfers.iter().all(|transfer| {
        let Object::Pipe(pipe) = transfer.object else {
            return true;
        };
        match pipes.charge_of(pipe) {
            Ok(Some(charge)) => match charge.class {
                PipeClass::Fsd | PipeClass::FsdControl => false,
                PipeClass::Baseline => charge.account.is_none(),
                _ => charge.account == Some(account),
            },
            _ => false,
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub fn record_staged_delegation(
    parent: u64,
    child_parent: u64,
    child: u64,
    incarnations: crate::authority_trace::Incarnations,
    transfer: &Transfer,
    effective_handle: u64,
    boot: [u8; 16],
    ticks: u64,
) -> bool {
    if transfer.source_handle == 0 {
        return false;
    }
    let (object_kind, generation) = crate::authority_trace::object_identity(transfer.object);
    crate::authority_trace::delegation(
        crate::authority_trace::make_delegation(
            parent,
            child_parent,
            child,
            transfer.source_handle,
            effective_handle,
            object_kind,
            generation,
            transfer.rights,
            transfer.rights,
        ),
        incarnations,
        boot,
        ticks,
    )
}

/// The table already reserves its exact two receiver entries. Nothing can
/// execute until escrow redemption fills both zero positions at publication.
pub fn attach(
    table: &mut HandleTable,
    default_console: u64,
    transfers: &[Transfer],
    write: impl FnOnce(&[u64]) -> Result<(), ()>,
    retain: impl FnMut(Object, u32),
) -> Result<u64, AttachError> {
    attach_with_receivers(table, default_console, transfers, 2, write, retain)
}

/// Explicit NoFs construction has no reserved receiver entries or holes.
pub fn attach_without_fsd(
    table: &mut HandleTable,
    default_console: u64,
    transfers: &[Transfer],
    write: impl FnOnce(&[u64]) -> Result<(), ()>,
    retain: impl FnMut(Object, u32),
) -> Result<u64, AttachError> {
    attach_with_receivers(table, default_console, transfers, 0, write, retain)
}

fn attach_with_receivers(
    table: &mut HandleTable,
    default_console: u64,
    transfers: &[Transfer],
    receivers: usize,
    write: impl FnOnce(&[u64]) -> Result<(), ()>,
    mut retain: impl FnMut(Object, u32),
) -> Result<u64, AttachError> {
    let n = transfers.len();
    if n == 0 || n > MAX_SPAWN_HANDLES - receivers || table.reserved_count() != receivers {
        return Err(AttachError::Invalid);
    }
    let console = transfers[n - 1];
    if !console.as_console
        || transfers[..n - 1].iter().any(|copy| copy.as_console)
        || !matches!(console.object, Object::Console | Object::Pipe(_))
        || console.rights & RIGHT_WRITE == 0
        || (matches!(console.object, Object::Pipe(_)) && console.rights & RIGHT_READ != 0)
    {
        return Err(AttachError::Invalid);
    }
    let mut requested = [(Object::None, 0); MAX_SPAWN_HANDLES];
    for (out, transfer) in requested.iter_mut().zip(transfers) {
        *out = (transfer.object, transfer.rights);
    }
    let mut issued = [0; MAX_SPAWN_HANDLES];
    table
        .attach_spawn_transfers(
            default_console,
            &requested[..n],
            &mut issued[..n],
            |issued| {
                let mut vector = [0; MAX_SPAWN_HANDLES];
                vector[..n - 1].copy_from_slice(&issued[..n - 1]);
                vector[n + receivers - 1] = issued[n - 1];
                write(&vector[..n + receivers])
            },
        )
        .map_err(|error| match error {
            SpawnAttachError::Write => AttachError::Write,
            SpawnAttachError::Handles => AttachError::Handles,
        })?;
    for transfer in transfers {
        retain(transfer.object, transfer.rights);
    }
    Ok(issued[n - 1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{HandleTable, MAX_HANDLES, Object, RIGHT_WRITE, Transfer};
    fn copies(n: usize) -> std::vec::Vec<Transfer> {
        (0..n)
            .map(|i| Transfer {
                object: Object::Console,
                rights: RIGHT_WRITE,
                as_console: i + 1 == n,
                source_handle: 0,
            })
            .collect()
    }
    #[test]
    fn pipe_only_parent_attaches_without_default_console_and_failures_keep_references() {
        use crate::object::{PipeCharge, PipeClass, PipeTable};
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 1,
            root: 9,
        };
        let mut pipes = PipeTable::boxed_for_test();
        let pipe = pipes
            .create_charged(
                RIGHT_WRITE,
                PipeCharge {
                    reservation: None,
                    class: PipeClass::Ordinary,
                    account: Some(account),
                },
            )
            .unwrap();
        let mut parent = HandleTable::new(9);
        let output = parent.insert(Object::Pipe(pipe), RIGHT_WRITE).unwrap();
        assert_eq!(parent.console_rights(), 0);
        let raw: std::vec::Vec<u8> = (0..62)
            .flat_map(|i| {
                [
                    output,
                    RIGHT_WRITE as u64,
                    if i == 61 {
                        crate::syscall::SPAWN_HANDLE_COPY_CONSOLE
                    } else {
                        0
                    },
                ]
                .into_iter()
                .flat_map(u64::to_le_bytes)
            })
            .collect();
        let mut transfers = [Transfer::EMPTY; 62];
        parent.spawn_copy_transfers(&raw, &mut transfers).unwrap();
        let mut child = HandleTable::new(10);
        child.reserve_fsd_pair().unwrap();
        let before = pipes.status(pipe).unwrap();
        assert_eq!(
            attach(
                &mut child,
                0,
                &transfers,
                |_| Err(()),
                |_, _| panic!("retain before vector succeeds")
            ),
            Err(AttachError::Write)
        );
        assert_eq!(child.live_count(), 0);
        assert_eq!(child.reserved_count(), 2);
        assert_eq!(pipes.status(pipe).unwrap(), before);
        let mut vector = std::vec::Vec::new();
        let console = attach(
            &mut child,
            0,
            &transfers,
            |v| {
                vector.extend_from_slice(v);
                Ok(())
            },
            |object, rights| {
                let Object::Pipe(id) = object else {
                    panic!("minted Console")
                };
                pipes
                    .retain(id, rights & RIGHT_READ != 0, rights & RIGHT_WRITE != 0)
                    .unwrap();
            },
        )
        .unwrap();
        assert_eq!(vector.len(), 64);
        assert_eq!(&vector[61..63], &[0, 0]);
        assert_eq!(vector[63], console);
        assert_eq!(child.console_rights(), 0);
        assert_eq!(child.live_count(), 62);
        assert_eq!(pipes.status(pipe).unwrap().writers, before.writers + 62);
        let state = child;
        assert_eq!(
            attach(
                &mut child,
                0,
                &copies(63),
                |_| panic!("oversized vector"),
                |_, _| panic!("oversized retain")
            ),
            Err(AttachError::Invalid)
        );
        assert_eq!(child, state);
        let mut full = HandleTable::new(11);
        full.reserve_fsd_pair().unwrap();
        while full.has_free_slot() {
            full.insert(Object::Pipe(pipe), 0).unwrap();
        }
        let before = full;
        assert_eq!(
            attach(
                &mut full,
                0,
                &transfers,
                |_| panic!("capacity vector"),
                |_, _| panic!("capacity retain")
            ),
            Err(AttachError::Handles)
        );
        assert_eq!(full, before);
    }
    #[test]
    fn nofs_attachment_uses_all_64_ordinary_positions_without_receiver_holes() {
        let mut table = HandleTable::new(1);
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        let mut vector = std::vec::Vec::new();
        let mut retained = 0;
        let issued = attach_without_fsd(
            &mut table,
            console,
            &copies(64),
            |v| {
                vector.extend_from_slice(v);
                Ok(())
            },
            |_, _| retained += 1,
        )
        .unwrap();
        assert_eq!(table.reserved_count(), 0);
        assert_eq!(vector.len(), 64);
        assert_eq!(vector[63], issued);
        assert!(vector.iter().all(|h| table.lookup(*h).is_ok()));
        assert_eq!(retained, 64);
        let before = table;
        assert_eq!(
            attach_without_fsd(
                &mut table,
                issued,
                &copies(65),
                |_| panic!("oversize write"),
                |_, _| panic!("oversize retain")
            ),
            Err(AttachError::Invalid)
        );
        assert_eq!(table, before);
        assert_eq!(
            attach_without_fsd(
                &mut table,
                issued,
                &copies(1),
                |_| Err(()),
                |_, _| panic!("retain before successful write")
            ),
            Err(AttachError::Write)
        );
        // Failed writes burn newly issued tags; they never rewind authority.
        assert_eq!(table.live_count(), before.live_count());
        for &handle in &vector {
            assert_eq!(table.lookup(handle), before.lookup(handle));
        }
        assert_eq!(table.reserved_count(), 0);
        table.reserve_fsd_pair().unwrap();
        assert_eq!(
            attach_without_fsd(
                &mut table,
                issued,
                &copies(1),
                |_| panic!("unexpected reserved pair"),
                |_, _| panic!("unexpected retain")
            ),
            Err(AttachError::Invalid)
        );
    }
    #[test]
    fn construction_pipe_classes_exclude_service_authorities() {
        use crate::object::PipeClass;
        for (wire, class) in [
            (0, PipeClass::Ordinary),
            (1, PipeClass::Startup),
            (2, PipeClass::Foreground),
            (3, PipeClass::Session),
            (4, PipeClass::Network),
        ] {
            assert_eq!(construction_pipe_class(wire), Some(class));
        }
        for wire in [5, 6, 7, 8, u64::MAX] {
            assert_eq!(construction_pipe_class(wire), None);
        }
    }
    #[test]
    fn ordinary_account_transfers_refuse_fsd_control_foreign_and_unclassified_pipes() {
        use crate::fsd_escrow::AccountRef;
        use crate::object::{PipeCharge, PipeClass, PipeTable};
        let account = AccountRef {
            slot: 0,
            issue: 1,
            root: 10,
        };
        let foreign = AccountRef {
            slot: 0,
            issue: 2,
            root: 10,
        };
        let mut pipes = PipeTable::boxed_for_test();
        let copy = |id| Transfer {
            object: Object::Pipe(id),
            rights: 0,
            as_console: false,
            source_handle: 0,
        };
        let raw = pipes.create(0).unwrap();
        assert!(!ordinary_transfers_allowed(&pipes, account, &[copy(raw)]));
        for (class, owner, allowed) in [
            (PipeClass::Baseline, None, true),
            (PipeClass::FsdControl, None, false),
            (PipeClass::Fsd, Some(account), false),
            (PipeClass::Ordinary, Some(account), true),
            (PipeClass::Foreground, Some(account), true),
            (PipeClass::Session, Some(account), true),
            (PipeClass::Network, Some(account), true),
            (PipeClass::Startup, Some(account), true),
            (PipeClass::Ordinary, Some(foreign), false),
        ] {
            let id = pipes
                .create_charged(
                    0,
                    PipeCharge {
                        reservation: if class == PipeClass::Fsd {
                            Some(crate::fsd_escrow::ReservationRef { slot: 0, issue: 1 })
                        } else {
                            None
                        },
                        class,
                        account: owner,
                    },
                )
                .unwrap();
            assert_eq!(
                ordinary_transfers_allowed(&pipes, account, &[copy(id)]),
                allowed
            );
            // A zero-right reference still identifies and retains the class.
            pipes.release(id, false, false).unwrap();
            assert!(!ordinary_transfers_allowed(&pipes, account, &[copy(id)]));
        }
        assert!(ordinary_transfers_allowed(
            &pipes,
            account,
            &[Transfer {
                object: Object::Console,
                rights: RIGHT_WRITE,
                as_console: true,
                source_handle: 0,
            },]
        ));
    }
    #[test]
    fn boundary_and_final_console_layout_are_actual_handle_installation() {
        let mut table = HandleTable::new(1);
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        table.reserve_fsd_pair().unwrap();
        let mut vector = std::vec::Vec::new();
        let mut retained = 0;
        let issued = attach(
            &mut table,
            console,
            &copies(62),
            |v| {
                vector.extend_from_slice(v);
                Ok(())
            },
            |_, _| retained += 1,
        )
        .unwrap();
        assert_eq!(vector.len(), 64);
        assert_eq!(&vector[61..63], &[0, 0]);
        assert_eq!(vector[63], issued);
        assert_eq!(retained, 62);
        for &h in &vector[..61] {
            assert!(table.lookup(h).is_ok());
        }
        let before = table;
        assert_eq!(
            attach(
                &mut table,
                issued,
                &copies(63),
                |_| panic!("invalid vector write"),
                |_, _| panic!("invalid retain")
            ),
            Err(AttachError::Invalid)
        );
        assert_eq!(table, before);
    }
    #[test]
    fn write_failure_and_capacity_failure_restore_table_and_references() {
        let mut table = HandleTable::new(1);
        let console = table.insert(Object::Console, RIGHT_WRITE).unwrap();
        table.reserve_fsd_pair().unwrap();
        let before = table;
        assert_eq!(
            attach(
                &mut table,
                console,
                &copies(4),
                |_| Err(()),
                |_, _| panic!("retain before write")
            ),
            Err(AttachError::Write)
        );
        assert_eq!(table.live_count(), before.live_count());
        assert_eq!(table.lookup(console), before.lookup(console));
        assert_eq!(table.reserved_count(), 2);
        while table.has_free_slot() {
            table.insert(Object::Console, RIGHT_WRITE).unwrap();
        }
        assert_eq!(table.live_count(), MAX_HANDLES - 2);
        let before = table;
        assert_eq!(
            attach(
                &mut table,
                console,
                &copies(4),
                |_| panic!("no capacity write"),
                |_, _| panic!("no capacity retain")
            ),
            Err(AttachError::Handles)
        );
        assert_eq!(table.live_count(), before.live_count());
        assert_eq!(table.lookup(console), before.lookup(console));
        assert_eq!(table.reserved_count(), 2);
    }
}
