//! Kernel-owned FSD role and construction associations. Identifiers alone
//! grant no authority; adapters use real process/handle state under the BKL.
use crate::{
    handle::{HandleError, RIGHT_KILL, RIGHT_WRITE},
    process::{ProcessState, ProcessTable, StopState},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Caller,
    Handle(HandleError),
    Target,
}

/// Bootstrap creates classified objects; it cannot retag an existing pipe.
pub fn bootstrap_charge(
    table: &ProcessTable,
    current: usize,
    console: u64,
    class: u64,
) -> Result<crate::object::PipeCharge, Error> {
    let caller = table.entries.get(current).ok_or(Error::Caller)?;
    if !crate::kernel_log::root_init_role(caller.pid, caller.parent, caller.program)
        || !enrollable_state(caller.state)
        || caller.stop != StopState::Active
        || caller.escrow_account.is_some()
    {
        return Err(Error::Caller);
    }
    caller
        .handles
        .console(console, RIGHT_WRITE)
        .map_err(Error::Handle)?;
    let class = match class {
        0 => crate::object::PipeClass::Baseline,
        1 => crate::object::PipeClass::FsdControl,
        _ => return Err(Error::Target),
    };
    Ok(crate::object::PipeCharge {
        class,
        account: None,
        reservation: None,
    })
}

/// Read-only admission; the caller must keep its serialized kernel turn
/// through issuer installation and physical-profile activation.
pub fn bootstrap_profile_ready(
    table: &ProcessTable,
    pipes: &crate::object::PipeTable,
    current: usize,
    console: u64,
    child: u64,
) -> Result<(), Error> {
    issuer_child(table, current, console, child)?;
    let control = crate::object::PipeCharge {
        class: crate::object::PipeClass::FsdControl,
        account: None,
        reservation: None,
    };
    if pipes.profile_active()
        || !pipes.can_enable_profile()
        || pipes.charged(control) != 2
        || table
            .entries
            .iter()
            .filter(|p| p.state != ProcessState::Empty)
            .count()
            > 16
        || table
            .entries
            .iter()
            .any(|p| p.state != ProcessState::Empty && p.escrow_account.is_some())
    {
        return Err(Error::Target);
    }
    Ok(())
}

fn enrollable_state(state: ProcessState) -> bool {
    matches!(
        state,
        ProcessState::Created
            | ProcessState::Runnable
            | ProcessState::Running
            | ProcessState::Waiting
    )
}

pub fn issuer_child(
    table: &ProcessTable,
    current: usize,
    console: u64,
    child: u64,
) -> Result<usize, Error> {
    owned_service_child(
        table,
        current,
        console,
        child,
        crate::program::FILE_SERVER,
        false,
    )
}
fn owned_service_child(
    table: &ProcessTable,
    current: usize,
    console: u64,
    child: u64,
    program: u64,
    may_spawn: bool,
) -> Result<usize, Error> {
    let caller = table.entries.get(current).ok_or(Error::Caller)?;
    if !crate::kernel_log::root_init_role(caller.pid, caller.parent, caller.program)
        || !enrollable_state(caller.state)
        || caller.stop != StopState::Active
    {
        return Err(Error::Caller);
    }
    caller
        .handles
        .console(console, RIGHT_WRITE)
        .map_err(Error::Handle)?;
    let pid = caller
        .handles
        .process(child, RIGHT_KILL)
        .map_err(Error::Handle)?;
    let index = table.slot_of(pid).ok_or(Error::Target)?;
    let target = &table.entries[index];
    if target.parent != caller.pid
        || target.program != program as usize
        || !enrollable_state(target.state)
        || target.stop != StopState::Active
        || target.may_spawn != may_spawn
    {
        return Err(Error::Target);
    }
    Ok(index)
}

/// Resolve a real current-process capability; numeric issuer arguments do not
/// establish authority, and a stopping process cannot resume publication.
pub fn issuer_authority(
    table: &ProcessTable,
    current: usize,
    handle: u64,
) -> Result<crate::fsd_escrow::IssuerIdentity, Error> {
    let process = table.entries.get(current).ok_or(Error::Caller)?;
    if !enrollable_state(process.state) || process.stop != StopState::Active {
        return Err(Error::Caller);
    }
    let found = process.handles.lookup(handle).map_err(Error::Handle)?;
    found.require(RIGHT_WRITE).map_err(Error::Handle)?;
    match found.object {
        crate::handle::Object::FsdEscrowIssuer(identity) if identity.process == process.pid => {
            Ok(identity)
        }
        _ => Err(Error::Caller),
    }
}

/// The caller holds the BKL from resolution through publication. Capability
/// insertion failure leaves the old issuer state unchanged and consumes only
/// a generation, never a process or endpoint reference.
pub fn grant_issuer<R: crate::fsd_escrow::Endpoint>(
    table: &mut ProcessTable,
    escrow: &mut crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    console: u64,
    child: u64,
) -> Result<u64, GrantError> {
    let target = issuer_child(table, current, console, child).map_err(GrantError::Authority)?;
    let pid = table.entries[target].pid;
    let mut installed = 0;
    escrow
        .enroll_issuer_with_install(pid, |identity| {
            installed = table.entries[target]
                .handles
                .insert(
                    crate::handle::Object::FsdEscrowIssuer(identity),
                    RIGHT_WRITE,
                )
                .map_err(|_| crate::fsd_escrow::Error::Allocation)?;
            Ok(())
        })
        .map_err(GrantError::Escrow)?;
    Ok(installed)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConstructionAccount {
    None,
    Root(crate::fsd_escrow::Origin),
    Inherited(crate::fsd_escrow::AccountRef),
}

pub fn construction_binding(
    flags: u64,
) -> Result<
    (
        crate::process::SpawnBinding,
        Option<crate::fsd_escrow::Origin>,
    ),
    i64,
> {
    use crate::{fsd_escrow::Origin, process::SpawnBinding, syscall::*};
    let origin_mask = SPAWN_FSD_ROOT_LOCAL | SPAWN_FSD_ROOT_REMOTE;
    let origin = match flags & origin_mask {
        0 => None,
        SPAWN_FSD_ROOT_LOCAL => Some(Origin::Local),
        SPAWN_FSD_ROOT_REMOTE => Some(Origin::Remote),
        _ => return Err(ERROR_INVALID),
    };
    let binding = SpawnBinding::from_flags(flags & !(origin_mask | SPAWN_NO_FSD))?;
    if flags & SPAWN_CONSOLE != 0 || (origin.is_some() && binding != SpawnBinding::ParentBoundV1) {
        return Err(ERROR_INVALID);
    }
    Ok((binding, origin))
}

/// Legacy copying cannot substitute for accounted construction. Enrollment
/// alone remains compatible with the historical, inactive physical profile.
pub fn legacy_spawn_allowed<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    profile_active: bool,
) -> bool {
    table.entries.get(current).is_some_and(|caller| {
        caller.escrow_account.is_none()
            && !(profile_active && escrow.is_registered_constructor(caller.pid))
    })
}

/// Read-only policy check, not a reserved process/account or a credit.
/// Recheck after actual Created construction before stamping the target.
pub fn construction_account<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    flags: u64,
    profile_active: bool,
) -> Result<ConstructionAccount, GrantError> {
    let (binding, origin) =
        construction_binding(flags).map_err(|_| GrantError::Authority(Error::Target))?;
    let caller = table
        .entries
        .get(current)
        .ok_or(GrantError::Authority(Error::Caller))?;
    if !caller.may_spawn
        || !enrollable_state(caller.state)
        || caller.stop != StopState::Active
        || caller.pending_end.is_some()
    {
        return Err(GrantError::Authority(Error::Caller));
    }
    if let Some(account) = caller.escrow_account {
        if binding != crate::process::SpawnBinding::Inherit || origin.is_some() {
            return Err(GrantError::Authority(Error::Target));
        }
        escrow
            .validate_live_account(account)
            .map_err(GrantError::Escrow)?;
        return Ok(ConstructionAccount::Inherited(account));
    }
    if let Some(origin) = origin {
        let constructor = escrow.current_constructor().map_err(GrantError::Escrow)?;
        if constructor.process != caller.pid {
            return Err(GrantError::Authority(Error::Caller));
        }
        escrow
            .check_account_capacity(constructor, origin)
            .map_err(GrantError::Escrow)?;
        return Ok(ConstructionAccount::Root(origin));
    }
    if profile_active || escrow.is_registered_constructor(caller.pid) {
        return Err(GrantError::Authority(Error::Target));
    }
    Ok(ConstructionAccount::None)
}

/// Current-process status only. A closing or invalid association is an
/// error, never permission to downgrade to the unassociated cleanup path.
pub fn current_account_mode<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
) -> Result<bool, GrantError> {
    let caller = table
        .entries
        .get(current)
        .ok_or(GrantError::Authority(Error::Caller))?;
    if !enrollable_state(caller.state)
        || caller.stop != StopState::Active
        || caller.pending_end.is_some()
    {
        return Err(GrantError::Authority(Error::Caller));
    }
    let Some(account) = caller.escrow_account else {
        return Ok(false);
    };
    if caller.bound_account != account.root {
        return Err(GrantError::Authority(Error::Target));
    }
    escrow
        .validate_live_account(account)
        .map_err(GrantError::Escrow)?;
    Ok(true)
}

/// Revalidate a retained stage identity against the current real records.
/// Token ownership and complete LOAD are checked by the scheduler Slot first.
pub fn validate_constructed_target(
    table: &ProcessTable,
    current: usize,
    target: crate::fsd_escrow::TargetIdentity,
) -> Result<(), GrantError> {
    let caller = table
        .entries
        .get(current)
        .ok_or(GrantError::Authority(Error::Caller))?;
    if caller.pid != target.constructor
        || !caller.may_spawn
        || !enrollable_state(caller.state)
        || caller.stop != StopState::Active
        || caller.pending_end.is_some()
        || target.token == 0
    {
        return Err(GrantError::Authority(Error::Caller));
    }
    let child = table
        .slot_of(target.process)
        .ok_or(GrantError::Authority(Error::Target))?;
    let child = &table.entries[child];
    if child.parent != caller.pid
        || child.escrow_account != Some(target.account)
        || child.construction_token != target.token
        || !table.can_publish(child.pid)
    {
        return Err(GrantError::Authority(Error::Target));
    }
    Ok(())
}

/// Bind the real unpublished child before ordinary resources are allocated.
/// The returned reservation belongs in that child's actual staging record;
/// reconstructing it later would lose the first accepted reservation identity.
#[allow(clippy::too_many_arguments)]
pub fn finish_created_construction<R: crate::fsd_escrow::Endpoint>(
    table: &mut ProcessTable,
    escrow: &mut crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    target: usize,
    flags: u64,
    token: u64,
    profile_active: bool,
) -> Result<Option<crate::fsd_escrow::ConstructionReservation>, GrantError> {
    if token == 0 || token > i64::MAX as u64 {
        return Err(GrantError::Authority(Error::Target));
    }
    let context = construction_account(table, escrow, current, flags, profile_active)?;
    let caller = table.entries[current].pid;
    let child = table
        .entries
        .get(target)
        .ok_or(GrantError::Authority(Error::Target))?;
    if child.parent != caller
        || child.state != ProcessState::Created
        || child.stop != StopState::Active
        || child.pending_end.is_some()
        || child.construction_token != 0
    {
        return Err(GrantError::Authority(Error::Target));
    }
    let account = match context {
        ConstructionAccount::None => {
            if child.escrow_account.is_some() {
                return Err(GrantError::Authority(Error::Target));
            }
            table.entries[target].construction_token = token;
            return Ok(None);
        }
        ConstructionAccount::Root(origin) => {
            associate_created_account(table, escrow, current, target, origin)?
        }
        ConstructionAccount::Inherited(account) => {
            if child.escrow_account != Some(account) {
                return Err(GrantError::Authority(Error::Target));
            }
            account
        }
    };
    table.entries[target].construction_token = token;
    Ok(Some(crate::fsd_escrow::ConstructionReservation::new(
        crate::fsd_escrow::TargetIdentity {
            constructor: caller,
            process: table.entries[target].pid,
            token,
            account,
        },
    )))
}

/// Init declares only its exact live workload child as the root constructor.
/// Both local and remote session roots belong to this same registered sshd.
pub fn grant_constructor<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &mut crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    console: u64,
    child: u64,
) -> Result<crate::fsd_escrow::RootConstructorRef, GrantError> {
    let target = owned_service_child(
        table,
        current,
        console,
        child,
        crate::program::EXTERNAL_WORKLOAD,
        true,
    )
    .map_err(GrantError::Authority)?;
    let issuer = escrow.current_issuer().map_err(GrantError::Escrow)?;
    escrow
        .enroll_constructor(issuer, table.entries[target].pid)
        .map_err(GrantError::Escrow)
}

/// `target` must come from the caller's checked staging Slot, not user PID or
/// slot bytes. Association and process stamp publish together under the BKL.
pub fn associate_created_account<R: crate::fsd_escrow::Endpoint>(
    table: &mut ProcessTable,
    escrow: &mut crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    target: usize,
    origin: crate::fsd_escrow::Origin,
) -> Result<crate::fsd_escrow::AccountRef, GrantError> {
    let constructor = escrow.current_constructor().map_err(GrantError::Escrow)?;
    let source = table
        .entries
        .get(current)
        .ok_or(GrantError::Authority(Error::Caller))?;
    if source.pid != constructor.process
        || !source.may_spawn
        || !enrollable_state(source.state)
        || source.stop != StopState::Active
    {
        return Err(GrantError::Authority(Error::Caller));
    }
    let child = table
        .entries
        .get(target)
        .ok_or(GrantError::Authority(Error::Target))?;
    if child.parent != source.pid
        || child.state != ProcessState::Created
        || child.stop != StopState::Active
        || child.pending_end.is_some()
        || child.bound_account != child.pid
        || child.bound_limit == 0
    {
        return Err(GrantError::Authority(Error::Target));
    }
    let pid = child.pid;
    if let Some(account) = child.escrow_account {
        escrow
            .validate_account(constructor, origin, account)
            .map_err(GrantError::Escrow)?;
        return Ok(account);
    }
    escrow
        .associate_account_with_stamp(constructor, origin, pid, |account| {
            if table.stamp_escrow_account(target, account) {
                Ok(())
            } else {
                Err(crate::fsd_escrow::Error::Scope)
            }
        })
        .map_err(GrantError::Escrow)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantError {
    Authority(Error),
    Escrow(crate::fsd_escrow::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handle::{Object, RIGHT_WAIT},
        process::{KERNEL_PARENT, ProcessState},
    };
    fn fixture() -> (std::boxed::Box<ProcessTable>, usize, usize, u64, u64) {
        let mut table = ProcessTable::boxed_for_test();
        let root = table
            .claim(KERNEL_PARENT, crate::program::INIT as usize)
            .unwrap();
        assert_eq!(table.entries[root].pid, 1);
        let target = table
            .claim(1, crate::program::FILE_SERVER as usize)
            .unwrap();
        let console = table.entries[root]
            .handles
            .insert(Object::Console, RIGHT_WRITE)
            .unwrap();
        let pid = table.entries[target].pid;
        let child = table.entries[root]
            .handles
            .insert(Object::Process(pid), RIGHT_KILL | RIGHT_WAIT)
            .unwrap();
        (table, root, target, console, child)
    }
    #[test]
    fn nofs_construction_flag_preserves_account_binding_and_legacy_decoder_refuses_it() {
        use crate::syscall::{SPAWN_FSD_ROOT_LOCAL, SPAWN_NO_FSD, SPAWN_PARENT_BOUND_V1};
        assert_eq!(
            construction_binding(SPAWN_PARENT_BOUND_V1 | SPAWN_NO_FSD),
            Ok((crate::process::SpawnBinding::ParentBoundV1, None))
        );
        assert_eq!(
            construction_binding(SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL | SPAWN_NO_FSD),
            Ok((
                crate::process::SpawnBinding::ParentBoundV1,
                Some(crate::fsd_escrow::Origin::Local)
            ))
        );
        assert!(
            crate::process::SpawnBinding::from_flags(SPAWN_PARENT_BOUND_V1 | SPAWN_NO_FSD).is_err()
        );
    }

    #[test]
    fn bootstrap_profile_requires_real_init_console_complete_classification_and_baseline_budget() {
        use crate::object::{PipeClass, PipeTable};
        let (mut table, init, other, console, child) = fixture();
        let baseline = bootstrap_charge(&table, init, console, 0).unwrap();
        assert_eq!(baseline.class, PipeClass::Baseline);
        assert_eq!(baseline.account, None);
        assert_eq!(baseline.reservation, None);
        let control = bootstrap_charge(&table, init, console, 1).unwrap();
        assert_eq!(control.class, PipeClass::FsdControl);
        assert!(bootstrap_charge(&table, other, console, 0).is_err());
        assert!(bootstrap_charge(&table, init, 0, 0).is_err());
        assert!(bootstrap_charge(&table, init, console, 2).is_err());
        let mut pipes = PipeTable::boxed_for_test();
        assert!(bootstrap_profile_ready(&table, &pipes, init, console, child).is_err());
        pipes.create_charged(RIGHT_WRITE, control).unwrap();
        assert!(bootstrap_profile_ready(&table, &pipes, init, console, child).is_err());
        pipes.create_charged(RIGHT_WRITE, control).unwrap();
        pipes.create_charged(RIGHT_WRITE, baseline).unwrap();
        assert_eq!(
            bootstrap_profile_ready(&table, &pipes, init, console, child),
            Ok(())
        );
        let unknown = pipes.create(RIGHT_WRITE).unwrap();
        assert!(bootstrap_profile_ready(&table, &pipes, init, console, child).is_err());
        pipes.release(unknown, false, true).unwrap();
        while table
            .entries
            .iter()
            .filter(|p| p.state != ProcessState::Empty)
            .count()
            <= 16
        {
            table.claim(1, crate::program::IMAGE as usize).unwrap();
        }
        assert!(bootstrap_profile_ready(&table, &pipes, init, console, child).is_err());
    }
    #[test]
    fn actual_waiting_child_is_live_but_stop_or_terminal_refuses() {
        let (mut t, root, target, console, child) = fixture();
        for state in [
            ProcessState::Created,
            ProcessState::Runnable,
            ProcessState::Running,
            ProcessState::Waiting,
        ] {
            t.entries[target].state = state;
            assert_eq!(issuer_child(&t, root, console, child), Ok(target));
        }
        for stop in [
            StopState::Requested,
            StopState::Observed,
            StopState::Departed,
        ] {
            t.entries[target].stop = stop;
            assert_eq!(issuer_child(&t, root, console, child), Err(Error::Target));
        }
        t.entries[target].stop = StopState::Active;
        for state in [
            ProcessState::Empty,
            ProcessState::Terminating,
            ProcessState::Exited,
            ProcessState::Faulted,
            ProcessState::Killed,
        ] {
            t.entries[target].state = state;
            assert_eq!(issuer_child(&t, root, console, child), Err(Error::Target));
        }
    }
    #[test]
    fn caller_identity_console_and_owned_kill_handle_are_required() {
        let (mut t, root, target, console, child) = fixture();
        assert_eq!(
            issuer_child(&t, usize::MAX, console, child),
            Err(Error::Caller)
        );
        assert_eq!(issuer_child(&t, target, console, child), Err(Error::Caller));
        assert!(matches!(
            issuer_child(&t, root, child, child),
            Err(Error::Handle(_))
        ));
        let wait = t.entries[root]
            .handles
            .duplicate(child, RIGHT_WAIT)
            .unwrap()
            .0;
        assert_eq!(
            issuer_child(&t, root, console, wait),
            Err(Error::Handle(HandleError::Rights))
        );
        t.entries[root].program = crate::program::FILE_SERVER as usize;
        assert_eq!(issuer_child(&t, root, console, child), Err(Error::Caller));
    }
    #[test]
    fn program_parent_and_no_spawn_are_independent_requirements() {
        let (mut t, root, target, console, child) = fixture();
        t.entries[target].may_spawn = true;
        assert_eq!(issuer_child(&t, root, console, child), Err(Error::Target));
        t.entries[target].may_spawn = false;
        t.entries[target].parent = 7;
        assert_eq!(issuer_child(&t, root, console, child), Err(Error::Target));
        t.entries[target].parent = 1;
        t.entries[target].program = crate::program::INIT as usize;
        assert_eq!(issuer_child(&t, root, console, child), Err(Error::Target));
    }
    struct NoEnd;
    impl crate::fsd_escrow::Endpoint for NoEnd {
        fn pipe_id(&self) -> crate::object::PipeId {
            panic!("no endpoint allocated by enrollment")
        }
    }
    #[test]
    fn actual_grant_installs_only_in_child_and_full_table_does_not_publish() {
        let (mut table, root, target, console, child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        let mut filler = std::vec::Vec::new();
        while let Ok(h) = table.entries[target]
            .handles
            .insert(Object::Console, RIGHT_WRITE)
        {
            filler.push(h);
        }
        assert_eq!(
            grant_issuer(&mut table, &mut escrow, root, console, child),
            Err(GrantError::Escrow(crate::fsd_escrow::Error::Allocation))
        );
        for h in filler {
            table.entries[target].handles.close(h).unwrap();
        }
        let parent_count = table.entries[root].handles.live_count();
        let h = grant_issuer(&mut table, &mut escrow, root, console, child).unwrap();
        let Object::FsdEscrowIssuer(identity) =
            table.entries[target].handles.lookup(h).unwrap().object
        else {
            panic!("wrong object")
        };
        assert_eq!(identity.process, table.entries[target].pid);
        assert_eq!(identity.issue, 2);
        assert_eq!(escrow.validate_issuer(identity), Ok(()));
        assert_eq!(table.entries[root].handles.live_count(), parent_count);
        assert_eq!(table.entries[target].handles.live_count(), 1);
        assert_eq!(
            grant_issuer(&mut table, &mut escrow, root, console, child),
            Err(GrantError::Escrow(crate::fsd_escrow::Error::Conflict))
        );
        assert_eq!(table.entries[target].handles.live_count(), 1);
    }
    #[test]
    fn issuer_authority_checks_owner_rights_and_stopping_process() {
        let (mut table, root, target, console, child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        let h = grant_issuer(&mut table, &mut escrow, root, console, child).unwrap();
        let identity = issuer_authority(&table, target, h).unwrap();
        let foreign = table.entries[root]
            .handles
            .insert(Object::FsdEscrowIssuer(identity), RIGHT_WRITE)
            .unwrap();
        assert_eq!(issuer_authority(&table, root, foreign), Err(Error::Caller));
        let zero = table.entries[target]
            .handles
            .insert(Object::FsdEscrowIssuer(identity), 0)
            .unwrap();
        assert_eq!(
            issuer_authority(&table, target, zero),
            Err(Error::Handle(HandleError::Rights))
        );
        table.entries[target].state = ProcessState::Waiting;
        assert_eq!(issuer_authority(&table, target, h), Ok(identity));
        table.entries[target].stop = StopState::Requested;
        assert_eq!(issuer_authority(&table, target, h), Err(Error::Caller));
        table.entries[target].stop = StopState::Active;
        table.entries[target].state = ProcessState::Terminating;
        assert_eq!(issuer_authority(&table, target, h), Err(Error::Caller));
        escrow.close_issuer(identity).unwrap();
        assert_eq!(
            escrow.validate_issuer(identity),
            Err(crate::fsd_escrow::Error::IssuerClosing)
        );
    }
    #[test]
    fn actual_constructor_and_created_account_use_the_registered_parent() {
        let (mut table, init, fsd, console, fsd_child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        grant_issuer(&mut table, &mut escrow, init, console, fsd_child).unwrap();
        table.entries[fsd].may_spawn = true;
        assert!(grant_constructor(&table, &mut escrow, init, console, fsd_child).is_err());
        table.entries[fsd].may_spawn = false;
        let sshd = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        let sshd_pid = table.entries[sshd].pid;
        let handle = table.entries[init]
            .handles
            .insert(Object::Process(sshd_pid), RIGHT_KILL)
            .unwrap();
        assert!(grant_constructor(&table, &mut escrow, init, console, handle).is_err());
        table.entries[sshd].may_spawn = true;
        let constructor = grant_constructor(&table, &mut escrow, init, console, handle).unwrap();
        assert_eq!(
            grant_constructor(&table, &mut escrow, init, console, handle),
            Ok(constructor)
        );
        let target = table
            .claim_with_binding(
                sshd_pid,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::ParentBoundV1,
            )
            .unwrap();
        let account = associate_created_account(
            &mut table,
            &mut escrow,
            sshd,
            target,
            crate::fsd_escrow::Origin::Local,
        )
        .unwrap();
        assert_eq!(table.entries[target].escrow_account, Some(account));
        assert_eq!(
            associate_created_account(
                &mut table,
                &mut escrow,
                sshd,
                target,
                crate::fsd_escrow::Origin::Local
            ),
            Ok(account)
        );
        assert!(
            associate_created_account(
                &mut table,
                &mut escrow,
                sshd,
                target,
                crate::fsd_escrow::Origin::Remote
            )
            .is_err()
        );
        assert!(
            associate_created_account(
                &mut table,
                &mut escrow,
                init,
                target,
                crate::fsd_escrow::Origin::Local
            )
            .is_err()
        );
        table.entries[target].state = ProcessState::Runnable;
        assert!(
            associate_created_account(
                &mut table,
                &mut escrow,
                sshd,
                target,
                crate::fsd_escrow::Origin::Local
            )
            .is_err()
        );
    }
    #[test]
    fn construction_origin_flags_are_narrow_and_cannot_reset_an_inherited_account() {
        use crate::fsd_escrow::Origin;
        use crate::syscall::{
            SPAWN_FSD_ROOT_LOCAL, SPAWN_FSD_ROOT_REMOTE, SPAWN_NO_SPAWN, SPAWN_PARENT_BOUND_V1,
        };
        assert_eq!(
            construction_binding(0),
            Ok((crate::process::SpawnBinding::Inherit, None))
        );
        assert_eq!(
            construction_binding(SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL | SPAWN_NO_SPAWN),
            Ok((
                crate::process::SpawnBinding::ParentBoundV1,
                Some(Origin::Local)
            ))
        );
        assert_eq!(
            construction_binding(SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE),
            Ok((
                crate::process::SpawnBinding::ParentBoundV1,
                Some(Origin::Remote)
            ))
        );
        for flags in [
            SPAWN_FSD_ROOT_LOCAL,
            SPAWN_FSD_ROOT_REMOTE,
            SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL | SPAWN_FSD_ROOT_REMOTE,
            1u64 << 63,
        ] {
            assert!(construction_binding(flags).is_err());
        }
        assert!(
            crate::process::SpawnBinding::from_flags(SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL)
                .is_err()
        );
        let (mut table, init, _, console, fsd_child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        table.entries[init].may_spawn = true;
        grant_issuer(&mut table, &mut escrow, init, console, fsd_child).unwrap();
        let sshd = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        let pid = table.entries[sshd].pid;
        table.entries[sshd].may_spawn = true;
        // A constructor runs, so it has published (record contract 3).
        table.entries[sshd].state = ProcessState::Runnable;
        let child = table.entries[init]
            .handles
            .insert(Object::Process(pid), RIGHT_KILL)
            .unwrap();
        grant_constructor(&table, &mut escrow, init, console, child).unwrap();
        assert!(legacy_spawn_allowed(&table, &escrow, init, true));
        assert!(
            legacy_spawn_allowed(&table, &escrow, sshd, false),
            "historical profile remains unchanged"
        );
        assert!(
            !legacy_spawn_allowed(&table, &escrow, sshd, true),
            "active accounted constructor cannot bypass Construct"
        );
        assert_eq!(
            construction_account(
                &table,
                &escrow,
                sshd,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
                false
            ),
            Ok(ConstructionAccount::Root(Origin::Local))
        );
        assert!(construction_account(&table, &escrow, sshd, SPAWN_PARENT_BOUND_V1, false).is_err());
        assert!(
            construction_account(
                &table,
                &escrow,
                init,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE,
                false
            )
            .is_err()
        );
        assert_eq!(
            construction_account(&table, &escrow, init, 0, false),
            Ok(ConstructionAccount::None)
        );
        assert!(construction_account(&table, &escrow, init, 0, true).is_err());
        let target = table
            .claim_with_binding(
                pid,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::ParentBoundV1,
            )
            .unwrap();
        let reservation = finish_created_construction(
            &mut table,
            &mut escrow,
            sshd,
            target,
            SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
            19,
            false,
        )
        .unwrap()
        .unwrap();
        let account = table.entries[target].escrow_account.unwrap();
        assert!(!legacy_spawn_allowed(&table, &escrow, target, false));
        assert!(!legacy_spawn_allowed(&table, &escrow, target, true));
        assert_eq!(
            reservation.target(),
            crate::fsd_escrow::TargetIdentity {
                constructor: pid,
                process: table.entries[target].pid,
                token: 19,
                account,
            }
        );
        assert_eq!(reservation.reference(), None);
        assert_eq!(table.entries[target].construction_token, 19);
        assert!(
            finish_created_construction(
                &mut table,
                &mut escrow,
                sshd,
                target,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
                19,
                false
            )
            .is_err(),
            "target construction token is assigned once"
        );
        assert_eq!(table.entries[target].construction_token, 19);
        assert_eq!(current_account_mode(&table, &escrow, init), Ok(false));
        assert_eq!(current_account_mode(&table, &escrow, target), Ok(true));
        table.entries[target].bound_account = 0;
        assert!(current_account_mode(&table, &escrow, target).is_err());
        table.entries[target].bound_account = account.root;
        assert!(validate_constructed_target(&table, sshd, reservation.target()).is_ok());
        let mut wrong_token = reservation.target();
        wrong_token.token += 1;
        assert!(
            validate_constructed_target(&table, sshd, wrong_token).is_err(),
            "different construction token must not select the same PID/account"
        );
        assert!(validate_constructed_target(&table, init, reservation.target()).is_err());
        let mut wrong = reservation.target();
        wrong.account.issue += 1;
        assert!(validate_constructed_target(&table, sshd, wrong).is_err());
        table.entries[target].state = ProcessState::Runnable;
        assert!(validate_constructed_target(&table, sshd, reservation.target()).is_err());
        table.entries[target].state = ProcessState::Created;
        assert!(
            finish_created_construction(
                &mut table,
                &mut escrow,
                sshd,
                target,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
                0,
                false,
            )
            .is_err()
        );
        table.entries[target].may_spawn = true;
        let descendant = table
            .claim_with_binding(
                table.entries[target].pid,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            )
            .unwrap();
        let inherited = finish_created_construction(
            &mut table,
            &mut escrow,
            target,
            descendant,
            crate::syscall::SPAWN_NO_FSD,
            20,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(inherited.target().account, account);
        assert_eq!(inherited.target().constructor, table.entries[target].pid);
        assert!(
            finish_created_construction(
                &mut table,
                &mut escrow,
                sshd,
                descendant,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE,
                21,
                false,
            )
            .is_err()
        );
        assert_eq!(
            construction_account(&table, &escrow, target, 0, true),
            Ok(ConstructionAccount::Inherited(account))
        );
        assert!(
            construction_account(
                &table,
                &escrow,
                target,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE,
                true
            )
            .is_err()
        );
        let second = table
            .claim_with_binding(
                pid,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::ParentBoundV1,
            )
            .unwrap();
        associate_created_account(&mut table, &mut escrow, sshd, second, Origin::Local).unwrap();
        assert!(
            construction_account(
                &table,
                &escrow,
                sshd,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
                false
            )
            .is_err()
        );
        assert_eq!(
            construction_account(
                &table,
                &escrow,
                sshd,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE,
                false
            ),
            Ok(ConstructionAccount::Root(Origin::Remote))
        );
        escrow.close_account(account).unwrap();
        assert!(current_account_mode(&table, &escrow, target).is_err());
        assert!(construction_account(&table, &escrow, target, 0, true).is_err());
        escrow.cancel_constructor(pid).unwrap();
        assert!(construction_account(&table, &escrow, sshd, 0, false).is_err());
    }
}
