//! BKL-scoped adapter for the one boot-local FSD escrow issuer.
use absd_kernel::{
    fsd_escrow::{Endpoint, Error, EscrowTable, IssuerIdentity},
    handle::Object,
    object::PipeId,
    syscall::{ERROR_INVALID, ERROR_RIGHTS, ERROR_STALE, ERROR_TOO_MANY_HANDLES, FSD_ISSUER_V1},
};

/// Pending ownership only. A successful commit must disarm these guards when
/// it installs their exact references in the child's table.
pub(super) struct End {
    pub(super) pipe: PipeId,
    pub(super) rights: u32,
}
impl Endpoint for End {
    fn pipe_id(&self) -> PipeId {
        self.pipe
    }
}
impl Drop for End {
    fn drop(&mut self) {
        unsafe { super::release_object(Object::Pipe(self.pipe), self.rights) };
    }
}
static mut ESCROW: EscrowTable<End> = EscrowTable::new();
pub(super) unsafe fn state() -> &'static mut EscrowTable<End> {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_current_owner();
    unsafe { &mut *core::ptr::addr_of_mut!(ESCROW) }
}

pub(super) unsafe fn legacy_spawn_allowed(current: usize) -> bool {
    absd_kernel::fsd_enrollment::legacy_spawn_allowed(
        unsafe { super::table() },
        unsafe { state() },
        current,
        unsafe { super::pipes() }.profile_active(),
    )
}

pub(super) unsafe fn legacy_creation(
    current: usize,
) -> Option<absd_kernel::process::CreationRight> {
    absd_kernel::fsd_enrollment::legacy_creation(
        unsafe { super::table() },
        unsafe { state() },
        current,
        unsafe { super::pipes() }.profile_active(),
    )
}

pub(super) unsafe fn spawn_gate(current: usize, number: u64) -> Result<(), i64> {
    absd_kernel::fsd_enrollment::spawn_gate(
        unsafe { super::table() },
        unsafe { state() },
        current,
        unsafe { super::pipes() }.profile_active(),
        number,
    )
}

pub(super) unsafe fn mint(current: usize, console: u64, child: u64, reserved: u64) -> i64 {
    let profile = reserved == absd_kernel::syscall::FSD_BOOTSTRAP_V1 as u64;
    if profile && console == 0 && child == 0 {
        return absd_kernel::syscall::FSD_BOOTSTRAP_V1;
    }
    if reserved != 0 && !profile {
        return ERROR_INVALID;
    }
    if profile
        && absd_kernel::fsd_enrollment::bootstrap_profile_ready(
            unsafe { super::table() },
            unsafe { super::pipes() },
            current,
            console,
            child,
        )
        .is_err()
    {
        return ERROR_INVALID;
    }
    match absd_kernel::fsd_enrollment::grant_issuer(
        unsafe { super::table() },
        unsafe { state() },
        current,
        console,
        child,
    ) {
        Ok(installed) => {
            if profile {
                assert!(
                    unsafe { super::pipes() }.enable_profile(),
                    "bootstrap classification changed inside serialized turn"
                );
            }
            installed as i64
        }
        Err(absd_kernel::fsd_enrollment::GrantError::Authority(
            absd_kernel::fsd_enrollment::Error::Handle(error),
        )) => unsafe { super::handle_error(error) },
        Err(absd_kernel::fsd_enrollment::GrantError::Authority(_)) => ERROR_RIGHTS,
        Err(absd_kernel::fsd_enrollment::GrantError::Escrow(Error::Allocation)) => {
            ERROR_TOO_MANY_HANDLES
        }
        Err(_) => ERROR_STALE,
    }
}

pub(super) unsafe fn enroll_constructor(
    current: usize,
    console: u64,
    child: u64,
    reserved: u64,
) -> i64 {
    if reserved != 0 {
        return ERROR_INVALID;
    }
    match absd_kernel::fsd_enrollment::grant_constructor(
        unsafe { super::table() },
        unsafe { state() },
        current,
        console,
        child,
    ) {
        Ok(_) => absd_kernel::syscall::FSD_CONSTRUCTOR_V1,
        Err(absd_kernel::fsd_enrollment::GrantError::Authority(
            absd_kernel::fsd_enrollment::Error::Handle(error),
        )) => unsafe { super::handle_error(error) },
        Err(absd_kernel::fsd_enrollment::GrantError::Authority(_)) => ERROR_RIGHTS,
        Err(_) => ERROR_STALE,
    }
}

pub(super) unsafe fn hello(current: usize, handle: u64, arg1: u64, arg2: u64) -> i64 {
    if arg1 != 0 || arg2 != 0 {
        return ERROR_INVALID;
    }
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        handle,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return unsafe { super::handle_error(error) };
        }
        Err(_) => return ERROR_RIGHTS,
    };
    match unsafe { state() }.validate_issuer(identity) {
        Ok(()) => FSD_ISSUER_V1,
        Err(_) => ERROR_STALE,
    }
}

pub(super) unsafe fn close(identity: IssuerIdentity) {
    // Release pending endpoint guards without a ProcessTable borrow held.
    // A stale generation cannot fence its successor.
    let _ = unsafe { state() }.close_issuer(identity);
}

pub(super) unsafe fn process_ending(current: usize) {
    let (pid, account) = {
        let process = &unsafe { super::table() }.entries[current];
        (process.pid, process.escrow_account)
    };
    if unsafe { state() }.fence_process(pid, account).is_err() {
        // Preserve unknown accounting; never turn a stale association into
        // another account's release or stop the ordinary termination path.
        crate::serial::write("FSD ESCROW END unresolved pid=");
        crate::serial::decimal(pid);
        crate::serial::write("\n");
    }
}

/// Called only outside endpoint-drop callbacks. Retirement observes actual
/// records and physical tags; it never uses PID reuse or elapsed time.
pub(super) unsafe fn retire_accounts() -> usize {
    unsafe { state() }.retire_closed_accounts(|account| {
        let records_gone = !unsafe { super::table() }.entries.iter().any(|process| {
            process.state != absd_kernel::process::ProcessState::Empty
                && process.escrow_account == Some(account)
        });
        records_gone && unsafe { super::pipes() }.account_live(account) == 0
    })
}

fn construction_error(error: absd_kernel::fsd_enrollment::GrantError) -> i64 {
    use absd_kernel::fsd_enrollment::GrantError;
    match error {
        GrantError::Escrow(Error::AccountCapacity | Error::LeaseCapacity) => {
            absd_kernel::syscall::ERROR_AGAIN
        }
        GrantError::Authority(_) => ERROR_RIGHTS,
        _ => ERROR_STALE,
    }
}

pub(super) unsafe fn construction_preflight(
    current: usize,
    flags: u64,
) -> Result<absd_kernel::process::CreationRight, i64> {
    unsafe { retire_accounts() };
    let profile = unsafe { super::pipes() }.profile_active();
    absd_kernel::fsd_enrollment::accounted_creation(
        unsafe { super::table() },
        unsafe { state() },
        current,
        flags,
        profile,
    )
    .map(|(_, right)| right)
    .map_err(construction_error)
}

pub(super) unsafe fn construction_created(
    current: usize,
    pid: u64,
    flags: u64,
    token: u64,
) -> Result<Option<absd_kernel::fsd_escrow::ConstructionReservation>, i64> {
    let target = unsafe { super::table() }
        .slot_of(pid)
        .ok_or(ERROR_INVALID)?;
    let profile = unsafe { super::pipes() }.profile_active();
    absd_kernel::fsd_enrollment::finish_created_construction(
        unsafe { super::table() },
        unsafe { state() },
        current,
        target,
        flags,
        token,
        profile,
    )
    .map_err(construction_error)
}

/// NoFs publication has no lease commit to revalidate its live account.
/// Resolve only kernel-owned stage metadata and current process records.
pub(super) unsafe fn construction_live(
    target: absd_kernel::fsd_escrow::TargetIdentity,
) -> Result<(), i64> {
    let current = unsafe { super::table() }
        .slot_of(target.constructor)
        .ok_or(ERROR_STALE)?;
    absd_kernel::fsd_enrollment::validate_constructed_target(
        unsafe { super::table() },
        current,
        target,
    )
    .map_err(construction_error)?;
    unsafe { state() }
        .validate_live_account(target.account)
        .map_err(escrow_error)?;
    if target.process == target.account.root {
        let constructor = unsafe { state() }
            .current_constructor()
            .map_err(escrow_error)?;
        if constructor.process != target.constructor {
            return Err(ERROR_STALE);
        }
    }
    Ok(())
}

pub(super) unsafe fn construction_discard(target: absd_kernel::fsd_escrow::TargetIdentity) {
    let _ = unsafe { state() }.cancel_target(target);
}

pub(super) unsafe fn target(current: usize, issuer: u64, request: u64, reserved: u64) -> i64 {
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let authenticated = unsafe { hello(current, issuer, 0, 0) };
    if authenticated != FSD_ISSUER_V1 {
        return authenticated;
    }
    let space = unsafe { super::table() }.entries[current].address_space;
    let mut raw = [0u8; absd_kernel::syscall::FSD_TARGET_REQUEST_BYTES];
    if unsafe { super::copy_from_user(&space, request, &mut raw) }.is_err() {
        return absd_kernel::syscall::ERROR_FAULT;
    }
    let word = |n: usize| u64::from_le_bytes(raw[n * 8..n * 8 + 8].try_into().unwrap());
    let target = match unsafe { crate::sched::staged::fsd_target(word(0), word(1)) } {
        Ok(target) => target,
        Err(error) => return error,
    };
    let output = target.to_bytes();
    if unsafe { super::copy_to_user(&space, word(2), &output) }.is_err() {
        return absd_kernel::syscall::ERROR_FAULT;
    }
    absd_kernel::syscall::FSD_TARGET_V1
}

pub(super) unsafe fn account_mode(current: usize, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    if arg1 == absd_kernel::syscall::FSD_ACCOUNT_USAGE_V1 && arg2 == 0 {
        return unsafe { account_usage(current, arg0) };
    }
    if arg0 != 0 || arg1 != 0 || arg2 != 0 {
        return ERROR_INVALID;
    }
    match absd_kernel::fsd_enrollment::current_account_mode(
        unsafe { super::table() },
        unsafe { state() },
        current,
    ) {
        Ok(false) => 0,
        Ok(true) => absd_kernel::syscall::FSD_ACCOUNT_V1,
        Err(error) => construction_error(error),
    }
}

/// The caller's own account occupancy only: no PID, account or class is
/// accepted, and the counts grant nothing.
unsafe fn account_usage(current: usize, address: u64) -> i64 {
    use absd_kernel::syscall::{ERROR_FAULT, FSD_ACCOUNT_USAGE_BYTES, FSD_ACCOUNT_V1};
    let account = match absd_kernel::fsd_enrollment::current_account(
        unsafe { super::table() },
        unsafe { state() },
        current,
    ) {
        Ok(Some(account)) => account,
        Ok(None) => return 0,
        Err(error) => return construction_error(error),
    };
    let usage = absd_kernel::fsd_enrollment::AccountUsage::of(
        unsafe { super::table() },
        unsafe { super::pipes() },
        unsafe { state() }.lease_count(account),
        account,
    );
    let space = unsafe { super::table() }.entries[current].address_space;
    if unsafe { super::check_user_range(&space, address, FSD_ACCOUNT_USAGE_BYTES, true) }.is_err()
        || unsafe { super::copy_to_user(&space, address, &usage.to_bytes()) }.is_err()
    {
        return ERROR_FAULT;
    }
    FSD_ACCOUNT_V1
}

/// No caller-supplied account, PID, or service class is accepted here.
pub(super) unsafe fn construction_pipe(
    current: usize,
    token: u64,
    class: u64,
    reserved: u64,
) -> i64 {
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let Some(class) = absd_kernel::staged_attachment::construction_pipe_class(class) else {
        return ERROR_INVALID;
    };
    let account = match unsafe { crate::sched::staged::allocation_account(current, token) } {
        Ok(account) => account,
        Err(error) => return error,
    };
    if let Err(error) = unsafe { state() }.validate_live_account(account) {
        return construction_error(absd_kernel::fsd_enrollment::GrantError::Escrow(error));
    }
    let charge = absd_kernel::object::PipeCharge {
        reservation: None,
        class,
        account: Some(account),
    };
    unsafe { charged_pipe(current, charge) }
}

/// Only the actual root init with its writable Console can create these
/// two service classes. Applications cannot select an account or retag.
pub(super) unsafe fn bootstrap_pipe(current: usize, console: u64, class: u64, version: u64) -> i64 {
    if version != absd_kernel::syscall::FSD_BOOTSTRAP_V1 as u64 {
        return ERROR_INVALID;
    }
    let charge = match absd_kernel::fsd_enrollment::bootstrap_charge(
        unsafe { super::table() },
        current,
        console,
        class,
    ) {
        Ok(charge) => charge,
        Err(_) => return ERROR_RIGHTS,
    };
    if charge.class == absd_kernel::object::PipeClass::FsdControl
        && unsafe { super::pipes() }.profile_active()
    {
        return ERROR_INVALID;
    }
    unsafe { charged_pipe(current, charge) }
}

/// Callers derive every charge from real stage or issuer authority first.
unsafe fn charged_pipe(current: usize, charge: absd_kernel::object::PipeCharge) -> i64 {
    if !unsafe { super::table() }.entries[current]
        .handles
        .has_free_slot()
    {
        unsafe { super::count_handle_refusal(6) };
        return ERROR_TOO_MANY_HANDLES;
    }
    let rights = super::RIGHT_READ | super::RIGHT_WRITE;
    let pipe = match unsafe { super::pipes() }.create_charged(rights, charge) {
        Ok(pipe) => pipe,
        Err(_) => {
            unsafe { super::stats() }.pipe_refusals += 1;
            return absd_kernel::syscall::ERROR_NO_MEMORY;
        }
    };
    let installed = {
        unsafe { super::table() }.entries[current]
            .handles
            .insert(Object::Pipe(pipe), rights)
    };
    match installed {
        Ok(handle) => handle as i64,
        Err(error) => {
            // The ProcessTable borrow ended before this release/wakeup.
            unsafe { super::release_object(Object::Pipe(pipe), rights) };
            unsafe { super::handle_error(error) }
        }
    }
}

fn escrow_error(error: Error) -> i64 {
    use absd_kernel::syscall::*;
    match error {
        Error::Invalid | Error::InvalidPair | Error::Conflict => ERROR_INVALID,
        Error::Allocation => ERROR_TOO_MANY_HANDLES,
        Error::AccountCapacity | Error::LeaseCapacity => ERROR_NO_MEMORY,
        Error::Expired => ERROR_TIMEOUT,
        Error::RetirementPending | Error::EffectsUnresolved | Error::ClosureUnknown => ERROR_AGAIN,
        _ => ERROR_STALE,
    }
}

/// The issuer receives only a combined local reference. Its exact R/account
/// tag exists from the first allocation, before split, move or registration.
pub(super) unsafe fn pipe(current: usize, issuer: u64, row: u64, issue: u64) -> i64 {
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        issuer,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return unsafe { super::handle_error(error) };
        }
        Err(_) => return ERROR_RIGHTS,
    };
    if row >= absd_kernel::fsd_escrow::LEASES as u64 || issue == 0 {
        return ERROR_INVALID;
    }
    let reference = absd_kernel::fsd_escrow::ReservationRef {
        slot: row as u8,
        issue,
    };
    let view = match unsafe { state() }.preparing(identity, reference, super::now()) {
        Ok(view) => view,
        Err(error) => return escrow_error(error),
    };
    let target = match unsafe {
        crate::sched::staged::fsd_reserved_target(
            view.target.constructor,
            view.target.token,
            reference,
        )
    } {
        Ok(target) => target,
        Err(error) => return error,
    };
    if target != view.target {
        return ERROR_STALE;
    }
    let charge = absd_kernel::object::PipeCharge {
        class: absd_kernel::object::PipeClass::Fsd,
        account: Some(view.target.account),
        reservation: Some(reference),
    };
    unsafe { charged_pipe(current, charge) }
}

/// Accept the first request only against its real loaded Slot. Recovery uses
/// existing kernel metadata before Slot lookup and cannot repeat effects.
pub(super) unsafe fn prepare(current: usize, issuer: u64, request: u64, reserved: u64) -> i64 {
    use absd_kernel::fsd_escrow::{ReservationRef, SourceRef};
    use absd_kernel::syscall::{
        ERROR_FAULT, FSD_PREPARE_REQUEST_BYTES, FSD_PREPARED_BYTES, FSD_PREPARED_V1,
    };
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        issuer,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return unsafe { super::handle_error(error) };
        }
        Err(_) => return ERROR_RIGHTS,
    };
    let space = unsafe { super::table() }.entries[current].address_space;
    let mut raw = [0; FSD_PREPARE_REQUEST_BYTES];
    if unsafe { super::copy_from_user(&space, request, &mut raw) }.is_err() {
        return ERROR_FAULT;
    }
    let word = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    let (constructor, token) = (word(0), word(1));
    if constructor == 0 || token == 0 {
        return ERROR_INVALID;
    }
    let parent = match (word(2), word(3), word(4)) {
        (0, 0, 0) => None,
        (1, row, issue) if row < absd_kernel::fsd_escrow::LEASES as u64 && issue != 0 => {
            Some(ReservationRef {
                slot: row as u8,
                issue,
            })
        }
        _ => return ERROR_INVALID,
    };
    let mut digest = [0; 32];
    if unsafe { super::copy_from_user(&space, word(6), &mut digest) }.is_err()
        || unsafe { super::check_user_range(&space, word(7), FSD_PREPARED_BYTES, true) }.is_err()
    {
        return ERROR_FAULT;
    }
    let mut previous = None;
    for slot in 0..absd_kernel::fsd_escrow::LEASES {
        let row = match unsafe { state() }.status_for_issuer(identity, slot) {
            Ok(row) => row,
            Err(error) => return escrow_error(error),
        };
        if let Some(view) = row
            && view.target.constructor == constructor
            && view.target.token == token
        {
            previous = Some(view);
            break;
        }
    }
    let fresh = previous.is_none();
    let view = if let Some(previous) = previous {
        let source = match (parent, previous.source) {
            (None, source @ SourceRef::Root(..)) => source,
            (Some(parent), SourceRef::Lease(_)) => SourceRef::Lease(parent),
            _ => return escrow_error(Error::Conflict),
        };
        match unsafe { state() }.recover_preparation(
            identity,
            constructor,
            token,
            source,
            word(5),
            digest,
            super::now(),
        ) {
            Ok(Some(view)) => view,
            Ok(None) => return ERROR_STALE,
            Err(error) => return escrow_error(error),
        }
    } else {
        let result = unsafe {
            crate::sched::staged::with_loaded_reservation(constructor, token, |reservation| {
                let source = match parent {
                    Some(parent) => SourceRef::Lease(parent),
                    None => state()
                        .root_preparation_source(reservation.target())
                        .map_err(escrow_error)?,
                };
                let reference = state()
                    .prepare(identity, source, reservation, word(5), digest, super::now())
                    .map_err(escrow_error)?;
                state()
                    .status(constructor, token, reference)
                    .map_err(escrow_error)
            })
        };
        match result {
            Ok(view) => view,
            Err(error) => return error,
        }
    };
    let output = view.preparation_bytes(fresh);
    if unsafe { super::copy_to_user(&space, word(7), &output) }.is_err() {
        return ERROR_FAULT;
    }
    FSD_PREPARED_V1
}

/// Atomically move exactly the charged child pair into READY. Recorded retry
/// is resolved before touching handles already moved by the first acceptance.
pub(super) unsafe fn finish(current: usize, issuer: u64, request: u64, reserved: u64) -> i64 {
    use absd_kernel::fsd_escrow::ReservationRef;
    use absd_kernel::syscall::{ERROR_FAULT, FSD_FINISH_REQUEST_BYTES, FSD_FINISHED_V1};
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        issuer,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return unsafe { super::handle_error(error) };
        }
        Err(_) => return ERROR_RIGHTS,
    };
    let space = unsafe { super::table() }.entries[current].address_space;
    let mut raw = [0; FSD_FINISH_REQUEST_BYTES];
    if unsafe { super::copy_from_user(&space, request, &mut raw) }.is_err() {
        return ERROR_FAULT;
    }
    let word = |i: usize| u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
    if word(0) >= absd_kernel::fsd_escrow::LEASES as u64 || word(1) == 0 {
        return ERROR_INVALID;
    }
    let reference = ReservationRef {
        slot: word(0) as u8,
        issue: word(1),
    };
    let view = match unsafe { state() }.status_for_issuer(identity, reference.slot as usize) {
        Ok(Some(view)) if view.reference == reference => view,
        Ok(_) => return ERROR_STALE,
        Err(error) => return escrow_error(error),
    };
    if view.target.constructor != word(2) || view.target.token != word(3) {
        return ERROR_INVALID;
    }
    let digest: [u8; 32] = raw[32..64].try_into().unwrap();
    let result = unsafe { state() }.finish(
        identity,
        reference,
        view.target,
        digest,
        super::now(),
        || {
            let target =
                unsafe { crate::sched::staged::fsd_reserved_target(word(2), word(3), reference) }
                    .map_err(|_| Error::Scope)?;
            if target != view.target {
                return Err(Error::Scope);
            }
            let ids = {
                let handles = &unsafe { super::table() }.entries[current].handles;
                [
                    handles
                        .pipe(word(5), super::RIGHT_WRITE)
                        .map_err(|_| Error::InvalidPair)?,
                    handles
                        .pipe(word(6), super::RIGHT_READ)
                        .map_err(|_| Error::InvalidPair)?,
                ]
            };
            unsafe { super::pipes() }
                .validate_fsd_pair(view.target.account, reference, ids)
                .map_err(|_| Error::InvalidPair)?;
            let moved = unsafe { super::table() }.entries[current]
                .handles
                .move_fsd_pair(word(5), word(6), word(4), word(7))
                .map_err(|_| Error::InvalidPair)?;
            // The ends leave this incarnation's table without a close: their
            // authority-trace edges close here, as at incarnation end.
            let process = &unsafe { super::table() }.entries[current];
            for (value, held) in [(word(5), moved[0]), (word(6), moved[1])] {
                absd_kernel::authority_trace::end_edge(
                    process.pid,
                    process.incarnation,
                    process.parent,
                    value,
                    held,
                    super::boot_identity().unwrap_or([0; 16]),
                    super::now(),
                );
            }
            // move_fsd_pair validated exact Pipe objects/rights before mutation.
            Ok([
                End {
                    pipe: ids[0],
                    rights: moved[0].rights,
                },
                End {
                    pipe: ids[1],
                    rights: moved[1].rights,
                },
            ])
        },
    );
    match result {
        Ok(()) => FSD_FINISHED_V1,
        Err(error) => escrow_error(error),
    }
}

/// Constructor authority comes only from its real Slot. A committed replay
/// returns existing local authority or zero; it never inserts another handle.
pub(super) unsafe fn commit_r(current: usize, token: u64, row: u64, issue: u64) -> i64 {
    use absd_kernel::fsd_escrow::{Phase, ReservationRef};
    if token == 0 || row >= absd_kernel::fsd_escrow::LEASES as u64 || issue == 0 {
        return ERROR_INVALID;
    }
    let reference = ReservationRef {
        slot: row as u8,
        issue,
    };
    let constructor = unsafe { super::table() }.entries[current].pid;
    let view = match unsafe { state() }.status(constructor, token, reference) {
        Ok(view) => view,
        Err(error) => return escrow_error(error),
    };
    if view.ever_committed {
        if !matches!(view.phase, Phase::Committed | Phase::Retired) {
            return ERROR_STALE;
        }
        return unsafe { super::table() }.entries[current]
            .handles
            .process_handle(view.target.process)
            .unwrap_or(0) as i64;
    }
    let reservation =
        match unsafe { crate::sched::staged::commit_reservation(current, token, reference) } {
            Ok(value) => value,
            Err(error) => return error,
        };
    let issuer = match unsafe { state() }.current_issuer() {
        Ok(value) => value,
        Err(error) => return escrow_error(error),
    };
    #[cfg(feature = "frame-admission-v0")]
    if unsafe { super::vm::frames() }
        .reservation(view.target.process as u32)
        .is_some()
        && !unsafe { super::frame_admission_allowed(current) }
    {
        return ERROR_RIGHTS;
    }
    let mut failure = ERROR_INVALID;
    let mut published = None;
    let result = unsafe { state() }.commit(issuer, &reservation, reference, super::now(), |pair| {
        let mut owned = Some(pair);
        let operation = (|| {
            let ends = owned.as_ref().unwrap();
            let ids = [ends[0].pipe, ends[1].pipe];
            if view.pipes != Some(ids) {
                return Err(ERROR_INVALID);
            }
            unsafe { super::pipes() }
                .validate_fsd_pair(view.target.account, reference, ids)
                .map_err(|_| ERROR_INVALID)?;
            let digest = view.finish_digest.ok_or(ERROR_INVALID)?;
            let server_request = u64::from_le_bytes(digest[..8].try_into().unwrap());
            let server_reply = u64::from_le_bytes(digest[24..].try_into().unwrap());
            {
                let table = unsafe { super::table() };
                let index = table.slot_of(issuer.process).ok_or(ERROR_STALE)?;
                let request = table.entries[index]
                    .handles
                    .lookup(server_request)
                    .map_err(|_| ERROR_STALE)?;
                let reply = table.entries[index]
                    .handles
                    .lookup(server_reply)
                    .map_err(|_| ERROR_STALE)?;
                if request.object != Object::Pipe(ids[0])
                    || request.rights != super::RIGHT_READ
                    || reply.object != Object::Pipe(ids[1])
                    || reply.rights != super::RIGHT_WRITE
                {
                    return Err(ERROR_STALE);
                }
            }
            unsafe {
                crate::sched::staged::install_reserved(current, token, reference, ids, || {
                    // Child table now owns precisely these existing references.
                    core::mem::forget(owned.take().expect("pair handoff twice"));
                })
            }
        })();
        match operation {
            Ok(publication) => {
                published = Some(publication);
                assert!(owned.is_none());
                Ok(())
            }
            Err(error) => {
                failure = error;
                Err(owned.take().expect("failure after publication handoff"))
            }
        }
    });
    match result {
        Ok(()) => {
            let (handle, consumer) = published.expect("committed lease without publication");
            unsafe { state() }.record_consumer(reference, consumer.into());
            handle as i64
        }
        Err(Error::CommitRefused) => failure,
        Err(error) => escrow_error(error),
    }
}

/// Observe one row with independent endpoint/process facts. No source token,
/// output bytes or zero-reference observation asserts effect settlement.
pub(super) unsafe fn status(current: usize, issuer: u64, row: u64, output: u64) -> i64 {
    use absd_kernel::syscall::{ERROR_FAULT, FSD_STATUS_BYTES, FSD_STATUS_V1};
    if row >= absd_kernel::fsd_escrow::LEASES as u64 {
        return ERROR_INVALID;
    }
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        issuer,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return unsafe { super::handle_error(error) };
        }
        Err(_) => return ERROR_RIGHTS,
    };
    let space = unsafe { super::table() }.entries[current].address_space;
    if unsafe { super::check_user_range(&space, output, FSD_STATUS_BYTES, true) }.is_err() {
        return ERROR_FAULT;
    }
    let view = match unsafe { state() }.observe(identity, row as usize, super::now()) {
        Ok(Some(view)) => view,
        Ok(None) => return 0,
        Err(error) => return escrow_error(error),
    };
    let physical = unsafe { super::pipes() }.lease_live(view.target.account, view.reference) as u64;
    let (settled, process_state) = {
        let table = unsafe { super::table() };
        let settled = table.construction_settled(view.target);
        let state = table.slot_of(view.target.process).map_or(0, |slot| {
            let process = &table.entries[slot];
            if process.construction_token != view.target.token
                || process.escrow_account != Some(view.target.account)
            {
                return 0;
            }
            use absd_kernel::process::ProcessState;
            match process.state {
                ProcessState::Empty => 0,
                ProcessState::Created => 1,
                ProcessState::Runnable | ProcessState::Running | ProcessState::Waiting => 2,
                ProcessState::Terminating | ProcessState::RuntimeExitPending => 3,
                ProcessState::Exited | ProcessState::Faulted | ProcessState::Killed => 4,
            }
        });
        (settled, state)
    };
    let server_present = view.finish_digest.is_some_and(|digest| {
        let request = u64::from_le_bytes(digest[..8].try_into().unwrap());
        let reply = u64::from_le_bytes(digest[24..].try_into().unwrap());
        let table = unsafe { super::table() };
        let handles = &table.entries[current].handles;
        match (handles.lookup(request), handles.lookup(reply), view.pipes) {
            (Ok(a), Ok(b), Some(ids)) => {
                a.object == Object::Pipe(ids[0])
                    && a.rights == super::RIGHT_READ
                    && b.object == Object::Pipe(ids[1])
                    && b.rights == super::RIGHT_WRITE
            }
            _ => false,
        }
    });
    let bytes = view.status_bytes(physical, settled, process_state, server_present);
    if unsafe { super::copy_to_user(&space, output, &bytes) }.is_err() {
        return ERROR_FAULT;
    }
    FSD_STATUS_V1
}

/// Resolve an exact issuer-owned generation without expiring unrelated rows.
unsafe fn mutation_scope(
    current: usize,
    handle: u64,
    row: u64,
    issue: u64,
) -> Result<(IssuerIdentity, absd_kernel::fsd_escrow::View), i64> {
    if row >= absd_kernel::fsd_escrow::LEASES as u64 || issue == 0 {
        return Err(ERROR_INVALID);
    }
    let identity = match absd_kernel::fsd_enrollment::issuer_authority(
        unsafe { super::table() },
        current,
        handle,
    ) {
        Ok(identity) => identity,
        Err(absd_kernel::fsd_enrollment::Error::Handle(error)) => {
            return Err(unsafe { super::handle_error(error) });
        }
        Err(_) => return Err(ERROR_RIGHTS),
    };
    let view = unsafe { state() }
        .status_for_issuer(identity, row as usize)
        .map_err(escrow_error)?
        .ok_or(ERROR_STALE)?;
    if view.reference.issue != issue {
        return Err(ERROR_STALE);
    }
    Ok((identity, view))
}
pub(super) unsafe fn cancel(current: usize, handle: u64, row: u64, issue: u64) -> i64 {
    let (_, view) = match unsafe { mutation_scope(current, handle, row, issue) } {
        Ok(value) => value,
        Err(error) => return error,
    };
    match unsafe { state() }.cancel(view.target.constructor, view.target.token, view.reference) {
        Ok(_) => {
            if view.ever_committed {
                0x465344580101
            } else {
                0x465344580001
            }
        }
        Err(error) => escrow_error(error),
    }
}
pub(super) unsafe fn fence(current: usize, handle: u64, row: u64, issue: u64) -> i64 {
    let (identity, view) = match unsafe { mutation_scope(current, handle, row, issue) } {
        Ok(value) => value,
        Err(error) => return error,
    };
    match unsafe { state() }.fence_source(
        identity,
        absd_kernel::fsd_escrow::SourceRef::Lease(view.reference),
    ) {
        Ok(_) => 0x465344450001,
        Err(error) => escrow_error(error),
    }
}
pub(super) unsafe fn retire(current: usize, handle: u64, request: u64, reserved: u64) -> i64 {
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let space = unsafe { super::table() }.entries[current].address_space;
    let mut bytes = [0u8; 24];
    if unsafe { super::copy_from_user(&space, request, &mut bytes) }.is_err() {
        return absd_kernel::syscall::ERROR_FAULT;
    }
    let row = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    let issue = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let settled = u64::from_le_bytes(bytes[16..].try_into().unwrap());
    if settled > 1 {
        return ERROR_INVALID;
    }
    let (identity, view) = match unsafe { mutation_scope(current, handle, row, issue) } {
        Ok(value) => value,
        Err(error) => return error,
    };
    let result = unsafe { state() }.retire(identity, view.reference, settled != 0, |view| {
        Ok(unsafe { super::pipes() }.lease_live(view.target.account, view.reference) == 0)
    });
    match result {
        Ok(()) => {
            unsafe { retire_accounts() };
            0x465344520101
        }
        Err(error) => escrow_error(error),
    }
}
