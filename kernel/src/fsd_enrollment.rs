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
        || pipes.charged(control) != crate::object::FSD_CONTROL_PIPE_COUNT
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
/// A process its parent spawned `SPAWN_ACCOUNTED_ONLY` never has it, enrolled
/// or not, in either profile.
pub fn legacy_spawn_allowed<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    profile_active: bool,
) -> bool {
    table.entries.get(current).is_some_and(|caller| {
        caller.escrow_account.is_none()
            && !caller.accounted_spawn_only
            && !(profile_active && escrow.is_registered_constructor(caller.pid))
    })
}

/// The only way a user caller's legacy spawn gets its [`CreationRight`]:
/// `Some` exactly when [`legacy_spawn_allowed`]. Every legacy creation body
/// (spawn, spawn_many_copy, spawn_image, spawn_reserved_copy, staged begin
/// without construction, the private experiment spawns) needs it to claim.
pub fn legacy_creation<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    profile_active: bool,
) -> Option<crate::process::CreationRight> {
    legacy_spawn_allowed(table, escrow, current, profile_active).then(|| {
        crate::process::CreationRight::for_caller(
            table,
            current,
            crate::process::CreationKind::Legacy,
        )
    })
}

/// Construction's [`CreationRight`], issued only with the account decision
/// [`construction_account`] makes for these flags (which refuses a process
/// spawned `SPAWN_ACCOUNTED_ONLY` everything but root construction as the
/// live registered constructor).
pub fn accounted_creation<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    flags: u64,
    profile_active: bool,
) -> Result<(ConstructionAccount, crate::process::CreationRight), GrantError> {
    let account = construction_account(table, escrow, current, flags, profile_active)?;
    Ok((
        account,
        crate::process::CreationRight::for_caller(
            table,
            current,
            crate::process::CreationKind::Accounted,
        ),
    ))
}

/// How the syscall entry gate treats one process-creating syscall number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnEntry {
    /// Creates a process without an account: the gate itself refuses it
    /// unless [`legacy_spawn_allowed`]; the call's own body does not recheck.
    Legacy,
    /// Legacy or accounted depending on the call's own arguments (staged
    /// begin/commit, construct, attach, commit_r): the body applies
    /// [`legacy_spawn_allowed`] (no construction) or [`construction_account`].
    /// The declared BEGIN and COMMIT are always legacy copies, but their body
    /// decides too: BEGIN takes [`legacy_creation`] before any claim (after
    /// answering the image and stack capability probes), and COMMIT applies
    /// the legacy rule again before publication.
    Deferred,
    /// Acts only on the caller's existing stage (load, abort) and creates
    /// nothing; abort stays available after authority is withdrawn.
    StageControl,
}

/// Every syscall number that creates, or stages the creation of, a process.
/// The kernel's dispatcher passes each call through [`spawn_gate`] before it
/// routes it, so an entry listed here cannot skip the legacy check. A
/// private experiment number is listed whether or not its feature is built
/// (a barred caller then gets `ERROR_RIGHTS` instead of
/// `ERROR_NOT_IMPLEMENTED`).
pub const SPAWN_ENTRIES: [(u64, SpawnEntry); 18] = {
    use crate::syscall::*;
    use SpawnEntry::*;
    [
        (SYS_SPAWN, Legacy),
        (SYS_SPAWN_MANY_COPY, Legacy),
        (SYS_SPAWN_IMAGE, Legacy),
        (SYS_SPAWN_RESERVED_COPY, Legacy),
        (0x7ff1, Legacy), // experimental_spawn (frame-reservation-experiment)
        (0x7ff3, Legacy), // reserved spawn_image (frame-reservation-experiment)
        (0x7ff4, Legacy), // abort-qualified spawn_image (frame-admission-qualification)
        (SYS_SPAWN_BEGIN, Deferred),
        (SYS_SPAWN_COMMIT, Deferred),
        (SYS_SPAWN_CONSTRUCT, Deferred),
        (SYS_SPAWN_ATTACH, Deferred),
        (SYS_SPAWN_COMMIT_R, Deferred),
        (SYS_SPAWN_DECLARED_BEGIN, Deferred),
        (SYS_SPAWN_DECLARED_COMMIT, Deferred),
        (SYS_SPAWN_LOAD, StageControl),
        (SYS_SPAWN_ABORT, StageControl),
        (SYS_SPAWN_DECLARED_LOAD, StageControl),
        (SYS_SPAWN_DECLARED_ABORT, StageControl),
    ]
};

pub fn spawn_entry(number: u64) -> Option<SpawnEntry> {
    SPAWN_ENTRIES
        .iter()
        .find(|(listed, _)| *listed == number)
        .map(|(_, entry)| *entry)
}

/// The one enforcement point for legacy process creation, run on every
/// syscall before dispatch: `Err(ERROR_RIGHTS)` for a [`SpawnEntry::Legacy`]
/// number when [`legacy_spawn_allowed`] is false (an account member, the
/// registered constructor in the active profile, or a process spawned
/// `SPAWN_ACCOUNTED_ONLY`). Other numbers pass; see [`SpawnEntry`].
pub fn spawn_gate<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
    profile_active: bool,
    number: u64,
) -> Result<(), i64> {
    match spawn_entry(number) {
        Some(SpawnEntry::Legacy)
            if !legacy_spawn_allowed(table, escrow, current, profile_active) =>
        {
            Err(crate::syscall::ERROR_RIGHTS)
        }
        _ => Ok(()),
    }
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
    if profile_active || caller.accounted_spawn_only || escrow.is_registered_constructor(caller.pid)
    {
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

/// One account's occupancy against its fixed ceilings, for the caller's
/// own account only (`fsd_account_mode(address, FSD_ACCOUNT_USAGE_V1, 0)`).
/// Counts are instantaneous; nothing is reserved or granted by reading them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountUsage {
    /// Live process records bound to the account, the root included.
    pub records: usize,
    pub record_limit: usize,
    /// Unretired FSD lease rows of the account.
    pub leases: usize,
    pub lease_limit: usize,
    pub ordinary_pipes: usize,
    pub fsd_pipes: usize,
    pub startup_pipes: usize,
}

impl AccountUsage {
    /// The caller is already validated as a live member of `account`.
    pub fn of(
        table: &ProcessTable,
        pipes: &crate::object::PipeTable,
        leases: usize,
        account: crate::fsd_escrow::AccountRef,
    ) -> Self {
        use crate::object::{PipeCharge, PipeClass};
        let charged = |class| {
            pipes.charged(PipeCharge {
                class,
                account: Some(account),
                reservation: None,
            })
        };
        let record_limit = table
            .slot_of(account.root)
            .map_or(0, |slot| usize::from(table.entries[slot].bound_limit));
        Self {
            records: table.account_usage(account.root),
            record_limit,
            leases,
            lease_limit: crate::fsd_escrow::LEASES_PER_ACCOUNT,
            ordinary_pipes: charged(PipeClass::Ordinary),
            fsd_pipes: charged(PipeClass::Fsd),
            startup_pipes: charged(PipeClass::Startup),
        }
    }

    /// `FSD_ACCOUNT_USAGE_BYTES` little-endian words: records, record limit,
    /// leases, lease limit, then used and quota of the Ordinary, Fsd and
    /// Startup pipe classes.
    pub fn to_bytes(self) -> [u8; crate::syscall::FSD_ACCOUNT_USAGE_BYTES] {
        use crate::object::PipeClass;
        let words = [
            self.records,
            self.record_limit,
            self.leases,
            self.lease_limit,
            self.ordinary_pipes,
            PipeClass::Ordinary.account_quota(),
            self.fsd_pipes,
            PipeClass::Fsd.account_quota(),
            self.startup_pipes,
            PipeClass::Startup.account_quota(),
        ];
        let mut bytes = [0u8; crate::syscall::FSD_ACCOUNT_USAGE_BYTES];
        for (index, word) in words.iter().enumerate() {
            bytes[index * 8..index * 8 + 8].copy_from_slice(&(*word as u64).to_le_bytes());
        }
        bytes
    }
}

/// The caller's own live account, or `None` without an association; the same
/// refusals as [`current_account_mode`].
pub fn current_account<R: crate::fsd_escrow::Endpoint>(
    table: &ProcessTable,
    escrow: &crate::fsd_escrow::EscrowTable<R>,
    current: usize,
) -> Result<Option<crate::fsd_escrow::AccountRef>, GrantError> {
    if !current_account_mode(table, escrow, current)? {
        return Ok(None);
    }
    Ok(table.entries[current].escrow_account)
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
    fn account_usage_counts_only_the_named_account_and_reports_fixed_ceilings() {
        use crate::object::{PipeCharge, PipeClass, PipeTable};
        let (mut table, _init, root, _console, _child) = fixture();
        let root_pid = table.entries[root].pid;
        table.entries[root].bound_account = root_pid;
        table.entries[root].bound_limit = 8;
        let member = table
            .claim(root_pid, crate::program::IMAGE as usize)
            .unwrap();
        table.entries[member].bound_account = root_pid;
        // An unrelated record and another account's pipes are not counted.
        table.claim(1, crate::program::IMAGE as usize).unwrap();
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 1,
            root: root_pid,
        };
        let other = crate::fsd_escrow::AccountRef {
            slot: 1,
            issue: 2,
            root: 99,
        };
        let mut pipes = PipeTable::boxed_for_test();
        let charge = |class, account| PipeCharge {
            class,
            account: Some(account),
            reservation: None,
        };
        for _ in 0..3 {
            pipes
                .create_charged(RIGHT_WRITE, charge(PipeClass::Ordinary, account))
                .unwrap();
        }
        pipes
            .create_charged(RIGHT_WRITE, charge(PipeClass::Startup, account))
            .unwrap();
        pipes
            .create_charged(RIGHT_WRITE, charge(PipeClass::Ordinary, other))
            .unwrap();
        let usage = AccountUsage::of(&table, &pipes, 2, account);
        assert_eq!(
            usage,
            AccountUsage {
                records: 2,
                record_limit: 8,
                leases: 2,
                lease_limit: crate::fsd_escrow::LEASES_PER_ACCOUNT,
                ordinary_pipes: 3,
                fsd_pipes: 0,
                startup_pipes: 1,
            }
        );
        let bytes = usage.to_bytes();
        let word = |i: usize| u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        assert_eq!(
            (0..10).map(word).collect::<std::vec::Vec<_>>(),
            [2, 8, 2, 8, 3, 24, 0, 16, 1, 1]
        );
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

    /// B2-F3: a worker spawned `SPAWN_ACCOUNTED_ONLY` has no spawn path
    /// before or without enrollment, and never a legacy one.
    #[test]
    fn accounted_only_worker_spawns_only_as_the_enrolled_constructor() {
        use crate::{fsd_escrow::Origin, syscall::*};
        let (mut table, init, fsd, console, fsd_child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        table.entries[init].may_spawn = true;
        let issuer = grant_issuer(&mut table, &mut escrow, init, console, fsd_child).unwrap();
        let identity = issuer_authority(&table, fsd, issuer).unwrap();
        let worker = |table: &mut ProcessTable, barred: bool| {
            let slot = table
                .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
                .unwrap();
            table.entries[slot].may_spawn = true;
            if barred {
                assert!(table.entries[slot].restrict_to_accounted_spawn());
            }
            table.entries[slot].state = ProcessState::Runnable;
            slot
        };
        let sshd = worker(&mut table, true);
        let twin = worker(&mut table, false);
        let root = SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL;
        // Before enrollment (every accounted boot's window): nothing.
        for profile in [false, true] {
            assert!(!legacy_spawn_allowed(&table, &escrow, sshd, profile));
            assert!(construction_account(&table, &escrow, sshd, 0, profile).is_err());
            assert!(construction_account(&table, &escrow, sshd, root, profile).is_err());
        }
        // The control: the same worker without the bar keeps legacy spawn
        // and, outside the active profile, unaccounted construction.
        assert!(legacy_spawn_allowed(&table, &escrow, twin, false));
        assert!(legacy_spawn_allowed(&table, &escrow, twin, true));
        assert_eq!(
            construction_account(&table, &escrow, twin, 0, false),
            Ok(ConstructionAccount::None)
        );
        // Enrollment is not blocked by the bar and grants only accounted roots.
        let pid = table.entries[sshd].pid;
        let child = table.entries[init]
            .handles
            .insert(Object::Process(pid), crate::handle::RIGHT_KILL)
            .unwrap();
        grant_constructor(&table, &mut escrow, init, console, child).unwrap();
        assert_eq!(
            construction_account(&table, &escrow, sshd, root, true),
            Ok(ConstructionAccount::Root(Origin::Local))
        );
        for profile in [false, true] {
            assert!(!legacy_spawn_allowed(&table, &escrow, sshd, profile));
            assert!(construction_account(&table, &escrow, sshd, 0, profile).is_err());
        }
        // The issuer closes (the file server ended): still no legacy path,
        // and the bar is still set; nothing re-grants it.
        escrow.close_issuer(identity).unwrap();
        assert!(construction_account(&table, &escrow, sshd, root, true).is_err());
        for profile in [false, true] {
            assert!(!legacy_spawn_allowed(&table, &escrow, sshd, profile));
            assert!(construction_account(&table, &escrow, sshd, 0, profile).is_err());
        }
        assert!(table.entries[sshd].accounted_spawn_only);
    }

    /// The B2 withheld path: enrollment refused as stale, worker unenrolled.
    #[test]
    fn withheld_accounted_only_worker_has_no_spawn_path() {
        use crate::syscall::*;
        let (mut table, init, fsd, console, fsd_child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        let issuer = grant_issuer(&mut table, &mut escrow, init, console, fsd_child).unwrap();
        let identity = issuer_authority(&table, fsd, issuer).unwrap();
        let sshd = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        table.entries[sshd].may_spawn = true;
        assert!(table.entries[sshd].restrict_to_accounted_spawn());
        table.entries[sshd].state = ProcessState::Runnable;
        escrow.close_issuer(identity).unwrap();
        let pid = table.entries[sshd].pid;
        let child = table.entries[init]
            .handles
            .insert(Object::Process(pid), crate::handle::RIGHT_KILL)
            .unwrap();
        assert!(matches!(
            grant_constructor(&table, &mut escrow, init, console, child),
            Err(GrantError::Escrow(_))
        ));
        for profile in [false, true] {
            assert!(!legacy_spawn_allowed(&table, &escrow, sshd, profile));
            for flags in [
                0,
                SPAWN_PARENT_BOUND_V1,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL,
                SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_REMOTE,
            ] {
                assert!(construction_account(&table, &escrow, sshd, flags, profile).is_err());
            }
        }
    }

    /// Only the parent's own spawn, before publication, can narrow; there
    /// is no inverse, and only a fresh claim of the slot starts unbarred.
    #[test]
    fn accounted_only_is_set_only_while_created_and_never_cleared() {
        let (mut table, _, _, _, _) = fixture();
        let slot = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        for state in [
            ProcessState::Runnable,
            ProcessState::Running,
            ProcessState::Waiting,
            ProcessState::Terminating,
            ProcessState::Exited,
        ] {
            table.entries[slot].state = state;
            assert!(!table.entries[slot].restrict_to_accounted_spawn());
            assert!(!table.entries[slot].accounted_spawn_only);
        }
        table.entries[slot].state = ProcessState::Created;
        assert!(table.entries[slot].restrict_to_accounted_spawn());
        assert!(table.entries[slot].accounted_spawn_only);
        table.entries[slot].state = ProcessState::Runnable;
        assert!(!table.entries[slot].restrict_to_accounted_spawn());
        assert!(table.entries[slot].accounted_spawn_only);
        // Slot reuse: after the real exit and release, the slot's next
        // process starts without it.
        assert!(table.latch_exit(slot, 0));
        table.release(slot);
        let again = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        assert_eq!(again, slot);
        assert!(!table.entries[again].accounted_spawn_only);
    }

    /// The creation boundary: a process is claimed only with a
    /// `CreationRight`, and a user caller's right comes only from
    /// `legacy_creation` (the legacy-spawn decision, whatever syscall number
    /// routed to the body) or `accounted_creation` (the construction
    /// decision). A barred worker gets no legacy right in either profile,
    /// and a construction right only for root construction once enrolled.
    #[test]
    fn creation_right_is_issued_only_by_the_spawn_decision() {
        use crate::{fsd_escrow::Origin, syscall::*};
        let (mut table, init, _, console, fsd_child) = fixture();
        let mut escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        table.entries[init].may_spawn = true;
        grant_issuer(&mut table, &mut escrow, init, console, fsd_child).unwrap();
        let mut worker = |barred: bool| {
            let slot = table
                .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
                .unwrap();
            table.entries[slot].may_spawn = true;
            if barred {
                assert!(table.entries[slot].restrict_to_accounted_spawn());
            }
            table.entries[slot].state = ProcessState::Runnable;
            slot
        };
        let (sshd, twin) = (worker(true), worker(false));
        let (sshd_pid, twin_pid) = (table.entries[sshd].pid, table.entries[twin].pid);
        let root = SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL;
        for profile in [false, true] {
            assert_eq!(legacy_creation(&table, &escrow, sshd, profile), None);
            assert!(accounted_creation(&table, &escrow, sshd, 0, profile).is_err());
            assert!(accounted_creation(&table, &escrow, sshd, root, profile).is_err());
            let right = legacy_creation(&table, &escrow, twin, profile).unwrap();
            assert_eq!(right.parent(), twin_pid);
        }
        // The twin's right claims a child of the twin, through the one claim.
        let right = legacy_creation(&table, &escrow, twin, false).unwrap();
        let child = table
            .claim_created(
                right,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            )
            .unwrap();
        assert_eq!(table.entries[child].parent, twin_pid);
        assert_eq!(table.entries[child].state, ProcessState::Created);
        // Enrolled, the barred worker gets a construction right for root
        // construction only, and still no legacy right.
        let handle = table.entries[init]
            .handles
            .insert(Object::Process(sshd_pid), crate::handle::RIGHT_KILL)
            .unwrap();
        grant_constructor(&table, &mut escrow, init, console, handle).unwrap();
        let (account, right) = accounted_creation(&table, &escrow, sshd, root, true).unwrap();
        assert_eq!(account, ConstructionAccount::Root(Origin::Local));
        assert_eq!(right.parent(), sshd_pid);
        assert_eq!(legacy_creation(&table, &escrow, sshd, true), None);
        assert!(accounted_creation(&table, &escrow, sshd, 0, true).is_err());
        // A right is spent only for the parent incarnation it was issued to:
        // once the twin has exited and its slot is released and reused, its
        // earlier right claims nothing.
        let stale = legacy_creation(&table, &escrow, twin, false).unwrap();
        assert_eq!(stale.incarnation(), table.entries[twin].incarnation);
        let exiting = legacy_creation(&table, &escrow, twin, false).unwrap();
        assert!(table.latch_exit(twin, 0));
        assert_eq!(
            table.claim_created(
                exiting,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            ),
            Err(crate::process::ClaimError::ParentClosing)
        );
        table.release(twin);
        let reused = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        assert_eq!(reused, twin);
        table.entries[reused].state = ProcessState::Runnable;
        assert_eq!(
            table.claim_created(
                stale,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            ),
            Err(crate::process::ClaimError::ParentClosing)
        );
        // A rewound PID names a new incarnation: a right issued to the
        // earlier process under that PID claims nothing.
        let earlier = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        let rewound_pid = table.entries[earlier].pid;
        let earlier_right = legacy_creation(&table, &escrow, earlier, false).unwrap();
        table.unclaim(earlier);
        let later = table
            .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
            .unwrap();
        assert_eq!(table.entries[later].pid, rewound_pid);
        assert_ne!(
            table.entries[later].incarnation,
            earlier_right.incarnation()
        );
        table.entries[later].state = ProcessState::Runnable;
        assert_eq!(
            table.claim_created(
                earlier_right,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            ),
            Err(crate::process::ClaimError::ParentClosing)
        );
        let kernel = crate::process::KernelCreator::for_test().child_right();
        assert_eq!(
            (kernel.parent(), kernel.kind()),
            (KERNEL_PARENT, crate::process::CreationKind::Kernel)
        );
        let root = table
            .claim_created(
                kernel,
                crate::program::IMAGE as usize,
                u64::MAX - 1,
                crate::process::SpawnBinding::Inherit,
            )
            .unwrap();
        assert_eq!(table.entries[root].parent, KERNEL_PARENT);
    }

    /// The entry gate: every process-creating syscall number is classified,
    /// and each legacy one is refused to a barred caller with ERROR_RIGHTS
    /// and allowed to its unbarred twin. scripts/test-spawn-accounted-only.py
    /// checks that the ABI's and the dispatcher's spawn numbers are all here.
    #[test]
    fn spawn_gate_refuses_every_legacy_entry_to_a_barred_caller() {
        use crate::syscall::*;
        let (mut table, _, _, _, _) = fixture();
        let escrow = crate::fsd_escrow::EscrowTable::<NoEnd>::new();
        let mut worker = |barred: bool| {
            let slot = table
                .claim(1, crate::program::EXTERNAL_WORKLOAD as usize)
                .unwrap();
            table.entries[slot].may_spawn = true;
            if barred {
                assert!(table.entries[slot].restrict_to_accounted_spawn());
            }
            table.entries[slot].state = ProcessState::Runnable;
            slot
        };
        let (sshd, twin) = (worker(true), worker(false));
        let legacy = [
            SYS_SPAWN,
            SYS_SPAWN_MANY_COPY,
            SYS_SPAWN_IMAGE,
            SYS_SPAWN_RESERVED_COPY,
            0x7ff1,
            0x7ff3,
            0x7ff4,
        ];
        let deferred = [
            SYS_SPAWN_BEGIN,
            SYS_SPAWN_COMMIT,
            SYS_SPAWN_CONSTRUCT,
            SYS_SPAWN_ATTACH,
            SYS_SPAWN_COMMIT_R,
            SYS_SPAWN_DECLARED_BEGIN,
            SYS_SPAWN_DECLARED_COMMIT,
        ];
        let control = [
            SYS_SPAWN_LOAD,
            SYS_SPAWN_ABORT,
            SYS_SPAWN_DECLARED_LOAD,
            SYS_SPAWN_DECLARED_ABORT,
        ];
        assert_eq!(
            SPAWN_ENTRIES.len(),
            legacy.len() + deferred.len() + control.len()
        );
        for (numbers, kind) in [
            (&legacy[..], SpawnEntry::Legacy),
            (&deferred[..], SpawnEntry::Deferred),
            (&control[..], SpawnEntry::StageControl),
        ] {
            for &number in numbers {
                assert_eq!(spawn_entry(number), Some(kind), "{number:#x}");
            }
        }
        for profile in [false, true] {
            for number in legacy {
                assert_eq!(
                    spawn_gate(&table, &escrow, sshd, profile, number),
                    Err(ERROR_RIGHTS),
                    "{number:#x}"
                );
                assert_eq!(spawn_gate(&table, &escrow, twin, profile, number), Ok(()));
            }
            // Deferred and stage-control calls decide in their own bodies;
            // non-spawn calls are never gated.
            for number in deferred
                .into_iter()
                .chain(control)
                .chain([SYS_WRITE, SYS_EXIT, 0x7ff0])
            {
                assert_eq!(spawn_gate(&table, &escrow, sshd, profile, number), Ok(()));
            }
        }
        assert_eq!(spawn_entry(SYS_FSD_CONSTRUCTOR_ENROLL), None);
    }

    /// Only spawn_many_copy and spawn_reserved_copy take the bit; every
    /// other decoder refuses it rather than ignoring it.
    #[test]
    fn accounted_only_flag_is_refused_by_every_other_spawn_decoder() {
        use crate::syscall::*;
        assert!(crate::process::SpawnBinding::from_flags(SPAWN_ACCOUNTED_ONLY).is_err());
        assert!(
            crate::process::SpawnBinding::from_flags(SPAWN_ACCOUNTED_ONLY | SPAWN_NO_SPAWN)
                .is_err()
        );
        let (rest, _) = CrashRequest::split(SPAWN_ACCOUNTED_ONLY | SPAWN_CRASH_RECORD).unwrap();
        assert!(crate::process::SpawnBinding::from_flags(rest).is_err());
        assert!(construction_binding(SPAWN_ACCOUNTED_ONLY).is_err());
        assert!(
            construction_binding(
                SPAWN_ACCOUNTED_ONLY | SPAWN_PARENT_BOUND_V1 | SPAWN_FSD_ROOT_LOCAL
            )
            .is_err()
        );
        assert!(
            crate::process::SpawnBinding::from_flags(SPAWN_ACCOUNTED_ONLY | SPAWN_LINUX).is_err()
        );
    }
}
