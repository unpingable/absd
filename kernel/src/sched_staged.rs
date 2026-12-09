//! Unpublished-child ownership. Access is serialized by the scheduler BKL.
use super::*;
use absd_kernel::staged_spawn::{self, PrefixImage, Slot, Stage};
use absd_kernel::user_memory::check_user_range;

struct Construction {
    ordinary_count: usize,
    pair: Option<absd_kernel::handle::ReservedPipePair>,
    attached: bool,
    redeemed: bool,
    reservation: Option<absd_kernel::fsd_escrow::ConstructionReservation>,
}

pub(crate) struct Unpublished {
    pid: u64,
    identity: staged_spawn::ConstructionIdentity,
    image: elf::Image,
    pub(crate) flags: u64,
    construction: Option<Construction>,
    /// #231: resolved again at publication, from the caller's live flag.
    crash: absd_kernel::syscall::CrashRequest,
}
impl Drop for Unpublished {
    fn drop(&mut self) {
        if self.pid != 0 {
            // A released/reused PID is no longer this resource. Retirement
            // of the old incarnation belongs to its existing continuation.
            let table = unsafe { table() };
            if !table.slot_of(self.pid).is_some_and(|index| {
                table.entries[index].identity() == self.identity.child
                    && table.entries[index].state == ProcessState::Created
            }) {
                return;
            }
            if let Some(reservation) = self
                .construction
                .as_ref()
                .and_then(|state| state.reservation.as_ref())
            {
                unsafe { crate::syscalls::fsd_construction_discard(reservation.target()) };
            }
            unsafe { discard_unpublished(self.pid) };
        }
    }
}
/// Which FSD accounting rule answers for a child's publication.
/// The common publisher takes this by value and applies the named rule.
/// COMMIT_R separately validates and hands off its reservation before activation.
pub(crate) enum SpawnAccounting {
    /// An unaccounted copy. Publication applies `fsd_legacy_spawn_allowed`:
    /// a caller in an escrow account, and the registered constructor of an
    /// active accounted profile, cannot create children this way.
    Legacy,
    /// Construction begun without an account: policy must still allow that
    /// exact kind of construction when it is published.
    UnaccountedConstruction(u64),
    /// Accounted construction. Only `Unpublished::publish` can make one; the
    /// target is revalidated at publication, including after a BKL gap.
    Constructed(Constructed),
}
/// Unforgeable outside this module: the field is private.
pub(crate) struct Constructed {
    target: absd_kernel::fsd_escrow::TargetIdentity,
}
impl SpawnAccounting {
    /// The publication gate, evaluated in the publishing kernel turn.
    pub(crate) unsafe fn admit(&self, current: usize) -> Result<(), i64> {
        match self {
            Self::Legacy if !unsafe { crate::syscalls::fsd_legacy_spawn_allowed(current) } => {
                Err(absd_kernel::syscall::ERROR_RIGHTS)
            }
            Self::UnaccountedConstruction(flags) => {
                // Preflight alone could now select an inherited account. A
                // stage without a reservation cannot acquire one at COMMIT.
                unsafe { Self::Legacy.admit(current) }?;
                // Publication claims nothing: the decision is rechecked and
                // the creation right it would carry is dropped unused.
                unsafe { crate::syscalls::fsd_construction_preflight(current, *flags) }.map(drop)
            }
            Self::Constructed(construction) => unsafe {
                crate::syscalls::fsd_construction_live(construction.target)
            },
            Self::Legacy => Ok(()),
        }
    }
}
impl Unpublished {
    /// Publication consumes ownership: publish_child handles all later rollback.
    /// The crash-record request is resolved here, in the same kernel turn as
    /// publication: `SPAWN_CRASH_RECORD_INHERIT` reads `current`'s live flag,
    /// which adoption by init clears under this same lock (#231).
    pub(crate) fn publish(mut self, current: usize) -> (u64, SpawnAccounting) {
        let table = unsafe { table() };
        assert!(
            self.identity.valid(table, current),
            "staged publication identity changed"
        );
        let caller_live = table.entries[current].crash_record;
        if let Some(index) = table.slot_of(self.pid) {
            table.entries[index].crash_record = self.crash.resolve(caller_live);
        }
        let accounting = match &self.construction {
            Some(state) if state.reservation.is_some() => {
                SpawnAccounting::Constructed(Constructed {
                    target: state.reservation.as_ref().unwrap().target(),
                })
            }
            Some(_) => SpawnAccounting::UnaccountedConstruction(self.flags),
            None => SpawnAccounting::Legacy,
        };
        let pid = self.pid;
        self.pid = 0;
        (pid, accounting)
    }
}
static mut NEXT_TOKEN: u64 = 1;
static mut STAGING: [Slot<Unpublished>; MAX_PROCESSES] = [const { Slot::new() }; MAX_PROCESSES];

unsafe fn slot(current: usize) -> &'static mut Slot<Unpublished> {
    unsafe { &mut (*core::ptr::addr_of_mut!(STAGING))[current] }
}
pub(crate) unsafe fn discard(current: usize) {
    unsafe { slot(current) }.clear();
    #[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
    unsafe { declared_slot(current) }.clear();
}
pub(crate) unsafe fn admit(current: usize) -> Result<(), i64> {
    #[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
    if !unsafe { declared_slot(current) }.is_empty() {
        return Err(ERROR_AGAIN);
    }
    unsafe { slot(current) }.admit().map_err(|_| ERROR_AGAIN)
}
pub(crate) unsafe fn validate(current: usize, token: u64) -> Result<(), i64> {
    let stage = unsafe { slot(current) }
        .get(token)
        .map_err(|_| ERROR_INVALID)?;
    if !stage.resource.identity.valid(unsafe { table() }, current) {
        return Err(ERROR_INVALID);
    }
    Ok(())
}
pub(crate) unsafe fn take(current: usize, token: u64) -> Result<Stage<Unpublished>, i64> {
    unsafe { validate(current, token) }?;
    unsafe { slot(current) }
        .take(token)
        .map_err(|_| ERROR_INVALID)
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) struct DeclaredUnpublished {
    pid: u64,
    identity: staged_spawn::ConstructionIdentity,
    declaration: absd_kernel::declared_image::Declaration,
    streamed: usize,
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
impl Drop for DeclaredUnpublished {
    fn drop(&mut self) {
        if self.pid == 0 {
            return;
        }
        let table = unsafe { table() };
        if table.slot_of(self.pid).is_some_and(|index| {
            table.entries[index].identity() == self.identity.child
                && table.entries[index].state == ProcessState::Created
        }) {
            unsafe { discard_unpublished(self.pid) };
        }
    }
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
impl DeclaredUnpublished {
    /// A declared child is always an unaccounted copy.
    pub(crate) fn publish(mut self, current: usize) -> (u64, SpawnAccounting) {
        assert!(self.identity.valid(unsafe { table() }, current));
        let pid = self.pid;
        self.pid = 0;
        (pid, SpawnAccounting::Legacy)
    }
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
static mut DECLARED_STAGING: [Slot<DeclaredUnpublished>; MAX_PROCESSES] =
    [const { Slot::new() }; MAX_PROCESSES];

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
unsafe fn declared_slot(current: usize) -> &'static mut Slot<DeclaredUnpublished> {
    unsafe { &mut (*core::ptr::addr_of_mut!(DECLARED_STAGING))[current] }
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn admit_declared(current: usize) -> Result<(), i64> {
    if !unsafe { slot(current) }.is_empty() {
        return Err(ERROR_AGAIN);
    }
    unsafe { declared_slot(current) }
        .admit()
        .map_err(|_| ERROR_AGAIN)
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn validate_declared(current: usize, token: u64) -> Result<(), i64> {
    let stage = unsafe { declared_slot(current) }
        .get(token)
        .map_err(|_| ERROR_INVALID)?;
    if !stage.resource.identity.valid(unsafe { table() }, current) {
        return Err(ERROR_INVALID);
    }
    Ok(())
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn take_declared(
    current: usize,
    token: u64,
) -> Result<Stage<DeclaredUnpublished>, i64> {
    unsafe { validate_declared(current, token) }?;
    unsafe { declared_slot(current) }
        .take(token)
        .map_err(|_| ERROR_INVALID)
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn begin_declared(
    current: usize,
    declaration: absd_kernel::declared_image::Declaration,
) -> Result<u64, i64> {
    // Before any slot or frame is claimed: an accounted caller cannot hold an
    // unaccounted staged child, whether or not it ever commits. A declared
    // child is a legacy copy, so its creation right is the legacy decision
    // (the same rule `SpawnAccounting::Legacy` applies again at publication).
    let right = unsafe { crate::syscalls::fsd_legacy_creation(current) }
        .ok_or(absd_kernel::syscall::ERROR_RIGHTS)?;
    let token = unsafe { *core::ptr::addr_of!(NEXT_TOKEN) };
    if token > i64::MAX as u64 {
        return Err(ERROR_AGAIN);
    }
    // Decided before any slot or frame is claimed, with the refusal's own code.
    let begin = declaration.begin();
    let foreign = if begin.supervision == 0 {
        absd_kernel::foreign::ForeignState::NATIVE
    } else {
        absd_kernel::foreign::declared_state(
            absd_kernel::handle::rights_from_wire(
                begin.supervision & absd_abi::declared_image::SUPERVISION_RIGHTS,
            )
            .map_err(|_| absd_kernel::syscall::ERROR_RIGHTS)?,
            begin.foreign_wire_version,
            crate::syscalls::user_smp_enabled(),
        )?
    };
    let content_len = declaration.content_len();
    // The budget is the caller's word; only its admission authority reserves
    // it, and where children are reserved a caller without it is refused here,
    // before any slot or frame is claimed.
    let reservation = declaration
        .reservation(unsafe { crate::syscalls::frame_reservation_authority(current) })
        .map_err(|_| absd_kernel::syscall::ERROR_NOT_ADMITTED)?;
    let (pid, declaration) =
        unsafe { construct_declared(right, declaration, reservation, foreign) }
            .map_err(|error| error.code())?;
    let index = unsafe { table() }.slot_of(pid).ok_or(ERROR_INVALID)?;
    let identity = staged_spawn::ConstructionIdentity {
        constructor: unsafe { table() }.entries[current].identity(),
        child: unsafe { table() }.entries[index].identity(),
    };
    let resource = DeclaredUnpublished {
        pid,
        identity,
        declaration,
        streamed: 0,
    };
    let stage = Stage::declared(token, content_len, resource).map_err(|_| ERROR_INVALID)?;
    unsafe { declared_slot(current) }.put(stage);
    unsafe { *core::ptr::addr_of_mut!(NEXT_TOKEN) = token + 1 };
    Ok(token)
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn load_declared(
    current: usize,
    stage: Stage<DeclaredUnpublished>,
    request: absd_abi::declared_image::Load,
    source: &UserImage,
) -> Result<(), i64> {
    let streamed = stage.resource.streamed;
    let loaded = stage
        .load(streamed, request.bytes as usize, |child| {
            if !child.identity.valid(unsafe { table() }, current) {
                return Err(staged_spawn::Error::Invalid);
            }
            child
                .declaration
                .load(request, |descriptor, source_address| {
                    if source_address != request.source_address {
                        return Err(absd_kernel::declared_image::Error::Invalid);
                    }
                    let index = unsafe { table() }
                        .slot_of(child.pid)
                        .ok_or(absd_kernel::declared_image::Error::Invalid)?;
                    let address = descriptor
                        .content_address
                        .checked_add(request.content_offset)
                        .ok_or(absd_kernel::declared_image::Error::Invalid)?;
                    unsafe {
                        copy_declared_chunk(&table().entries[index].address_space, address, source)
                    }
                    .map_err(|_| absd_kernel::declared_image::Error::Invalid)
                })
                .map_err(|_| staged_spawn::Error::Invalid)?;
            child.streamed = child
                .streamed
                .checked_add(request.bytes as usize)
                .ok_or(staged_spawn::Error::Invalid)?;
            Ok(())
        })
        .map_err(|_| ERROR_INVALID)?;
    unsafe { declared_slot(current) }.put(loaded);
    Ok(())
}

#[cfg(all(not(absd_host_fixture), feature = "linux-l1", target_arch = "x86_64"))]
pub(crate) unsafe fn complete_declared(
    current: usize,
    stage: Stage<DeclaredUnpublished>,
) -> Result<DeclaredUnpublished, i64> {
    let child = stage.complete().map_err(|_| ERROR_INVALID)?;
    if !child.identity.valid(unsafe { table() }, current) || !child.declaration.is_complete() {
        return Err(ERROR_INVALID);
    }
    // Enrollment may have happened since BEGIN; the stage is dropped here.
    unsafe { SpawnAccounting::Legacy.admit(current) }?;
    Ok(child)
}

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn begin(
    current: usize,
    prefix: &UserImage,
    length: usize,
    transfers: &[Transfer],
    flags: u64,
    binding: SpawnBinding,
    label: absd_kernel::syscall::DisplayLabel,
    crash: absd_kernel::syscall::CrashRequest,
    execute_memory: bool,
) -> Result<u64, i64> {
    // Legacy staging: the creation right is the legacy-spawn decision.
    let right = unsafe { crate::syscalls::fsd_legacy_creation(current) }
        .ok_or(absd_kernel::syscall::ERROR_RIGHTS)?;
    unsafe {
        begin_inner(
            current,
            right,
            prefix,
            length,
            transfers,
            flags,
            binding,
            None,
            label,
            crash,
            execute_memory,
        )
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn begin_construct(
    current: usize,
    prefix: &UserImage,
    length: usize,
    ordinary_count: usize,
    flags: u64,
    binding: SpawnBinding,
    label: absd_kernel::syscall::DisplayLabel,
    crash: absd_kernel::syscall::CrashRequest,
    execute_memory: bool,
) -> Result<u64, i64> {
    if !unsafe { slot(current) }.is_empty() {
        return Err(ERROR_AGAIN);
    }
    let receivers = if flags & absd_kernel::syscall::SPAWN_NO_FSD != 0 {
        0
    } else {
        2
    };
    if ordinary_count == 0 || ordinary_count > MAX_SPAWN_HANDLES - receivers {
        return Err(ERROR_INVALID);
    }
    // Construction: the creation right comes only with the account decision.
    let right = unsafe { crate::syscalls::fsd_construction_preflight(current, flags) }?;
    unsafe {
        begin_inner(
            current,
            right,
            prefix,
            length,
            &[],
            flags,
            binding,
            Some(ordinary_count),
            label,
            crash,
            execute_memory,
        )
    }
}
#[allow(clippy::too_many_arguments)]
unsafe fn begin_inner(
    current: usize,
    right: absd_kernel::process::CreationRight,
    prefix: &UserImage,
    length: usize,
    transfers: &[Transfer],
    flags: u64,
    binding: SpawnBinding,
    construction: Option<usize>,
    label: absd_kernel::syscall::DisplayLabel,
    crash: absd_kernel::syscall::CrashRequest,
    execute_memory: bool,
) -> Result<u64, i64> {
    let token = unsafe { *core::ptr::addr_of!(NEXT_TOKEN) };
    if token > i64::MAX as u64 {
        return Err(ERROR_PID_EXHAUSTED);
    }
    let mut source = PrefixImage {
        prefix,
        length,
        zero_payload: false,
    };
    let image =
        elf::parse_source(&source).map_err(|_| absd_kernel::syscall::ERROR_NOT_EXECUTABLE)?;
    // Reject invalid placements, overlapping rounded segments and excessive
    // leaf geometry before claiming any resource, exactly as the mapper does.
    absd_kernel::frame_geometry::construction_frames(&image)
        .ok_or(absd_kernel::syscall::ERROR_NOT_EXECUTABLE)?;
    source.zero_payload = true;
    let pid = unsafe {
        spawn_from(
            IMAGE_PROGRAM,
            &source,
            right,
            transfers,
            0,
            true,
            init_entry::RootGrants::Withheld,
            binding,
        )
    }
    .map_err(|e| {
        if matches!(e, SpawnError::BadImage) {
            absd_kernel::syscall::ERROR_NOT_EXECUTABLE
        } else {
            e.code()
        }
    })?;
    let child_index = unsafe { table() }.slot_of(pid).ok_or(ERROR_INVALID)?;
    unsafe { table() }.entries[child_index].set_execute_memory(execute_memory);
    let identity = staged_spawn::ConstructionIdentity {
        constructor: unsafe { table() }.entries[current].identity(),
        child: unsafe { table() }.entries[child_index].identity(),
    };
    let mut resource = Unpublished {
        pid,
        identity,
        image,
        flags,
        construction: None,
        crash,
    };
    // The Created child's slot is fresh (EMPTY on claim); release clears it
    // again. A refusal here drops `resource`, which discards the child.
    let index = unsafe { table() }.slot_of(pid).ok_or(ERROR_INVALID)?;
    unsafe { table() }.entries[index].display_label = label;
    // Provisional until publication re-resolves it (see `publish`).
    let caller_live = unsafe { table() }.entries[current].crash_record;
    unsafe { table() }.entries[index].crash_record = crash.resolve(caller_live);
    if let Some(ordinary_count) = construction {
        let reservation =
            unsafe { crate::syscalls::fsd_construction_created(current, pid, flags, token) }?;
        let table = unsafe { table() };
        let index = table.slot_of(pid).ok_or(ERROR_INVALID)?;
        let child = &mut table.entries[index];
        let pair = if flags & absd_kernel::syscall::SPAWN_NO_FSD != 0 {
            None
        } else {
            Some(
                child
                    .handles
                    .reserve_fsd_pair()
                    .map_err(|_| ERROR_TOO_MANY_HANDLES)?,
            )
        };
        let count = ordinary_count + if pair.is_some() { 2 } else { 0 };
        let address = USER_STACK_TOP - (count * 8) as u64;
        let empty = [0u8; MAX_SPAWN_HANDLES * 8];
        unsafe { copy_to_user(&child.address_space, address, &empty[..count * 8]) }
            .map_err(|_| ERROR_FAULT)?;
        child.task.context.set_stack(address & !0xf);
        child.task.context.set_argument(1, address);
        child.task.context.set_argument(2, count as u64);
        resource.construction = Some(Construction {
            ordinary_count,
            pair,
            attached: false,
            redeemed: false,
            reservation,
        });
    }
    let stage = Stage::new(token, length, resource).map_err(|_| ERROR_INVALID)?;
    unsafe { slot(current) }.put(stage);
    unsafe { *core::ptr::addr_of_mut!(NEXT_TOKEN) = token + 1 };
    Ok(token)
}
pub(crate) unsafe fn load(
    current: usize,
    stage: Stage<Unpublished>,
    offset: usize,
    source: &UserImage,
) -> Result<(), i64> {
    let loaded = stage
        .load(offset, source.length, |child| {
            if !child.identity.valid(unsafe { table() }, current) {
                return Err(staged_spawn::Error::Invalid);
            }
            if child
                .construction
                .as_ref()
                .is_some_and(|state| !state.attached)
            {
                return Err(staged_spawn::Error::Invalid);
            }
            if !unsafe { table() }.can_publish(child.pid) {
                return Err(staged_spawn::Error::Invalid);
            }
            let index = unsafe { table() }
                .slot_of(child.pid)
                .ok_or(staged_spawn::Error::Invalid)?;
            let space = unsafe { table() }.entries[index].address_space;
            unsafe { copy_image_chunk(&space, &child.image, offset, source) }
                .map_err(|_| staged_spawn::Error::Invalid)
        })
        .map_err(|_| ERROR_INVALID)?;
    unsafe { slot(current) }.put(loaded);
    Ok(())
}
pub(crate) unsafe fn complete(
    current: usize,
    stage: Stage<Unpublished>,
) -> Result<Unpublished, i64> {
    let child = stage.complete().map_err(|_| ERROR_INVALID)?;
    if !child.identity.valid(unsafe { table() }, current) {
        return Err(ERROR_INVALID);
    }
    match &child.construction {
        None => unsafe { SpawnAccounting::Legacy.admit(current) }?,
        Some(state) if state.reservation.is_none() => {
            unsafe { SpawnAccounting::UnaccountedConstruction(child.flags).admit(current) }?
        }
        Some(_) => {}
    }
    if child
        .construction
        .as_ref()
        .is_some_and(|state| !state.attached || (state.pair.is_some() && !state.redeemed))
    {
        return Err(ERROR_INVALID);
    }
    if !unsafe { table() }.can_publish(child.pid) {
        return Err(ERROR_INVALID);
    }
    if let Some(reservation) = child
        .construction
        .as_ref()
        .and_then(|state| state.reservation.as_ref())
    {
        unsafe { crate::syscalls::fsd_construction_live(reservation.target()) }?;
    }
    let index = unsafe { table() }.slot_of(child.pid).ok_or(ERROR_INVALID)?;
    let space = unsafe { table() }.entries[index].address_space;
    crate::arch_runtime::sync_executable(&space, &child.image);
    Ok(child)
}

/// Finite own-stage attachment under BKL. Refusal never takes the Slot.
pub(crate) unsafe fn attach(current: usize, token: u64, transfers: &[Transfer]) -> Result<(), i64> {
    unsafe { validate(current, token) }?;
    let stage = unsafe { slot(current) }
        .get_mut(token)
        .map_err(|_| ERROR_INVALID)?;
    let resource = &mut stage.resource;
    let state = resource.construction.as_mut().ok_or(ERROR_INVALID)?;
    if state.attached || transfers.len() != state.ordinary_count {
        return Err(ERROR_INVALID);
    }
    if let Some(reservation) = state.reservation.as_ref()
        && !absd_kernel::staged_attachment::ordinary_transfers_allowed(
            unsafe { pipes() },
            reservation.target().account,
            transfers,
        )
    {
        return Err(ERROR_INVALID);
    }
    let table = unsafe { table() };
    if !table.can_publish(resource.pid) {
        return Err(ERROR_INVALID);
    }
    let index = table.slot_of(resource.pid).ok_or(ERROR_INVALID)?;
    let parent = table.entries[current].pid;
    let incarnations = absd_kernel::authority_trace::Incarnations {
        subject: table.entries[current].incarnation,
        related: table.entries[index].incarnation,
    };
    let child = &mut table.entries[index];
    if state
        .pair
        .is_some_and(|pair| !child.handles.owns_fsd_pair(pair))
        || (state.pair.is_none() && child.handles.reserved_count() != 0)
    {
        return Err(ERROR_INVALID);
    }
    let address = child.task.context.argument(1);
    let space = child.address_space;
    let console = child.task.context.argument(0);
    let attach = if state.pair.is_some() {
        absd_kernel::staged_attachment::attach
    } else {
        absd_kernel::staged_attachment::attach_without_fsd
    };
    let receivers = if state.pair.is_some() { 2 } else { 0 };
    let mut issued = [0; MAX_SPAWN_HANDLES];
    let issued_console = attach(
        &mut child.handles,
        console,
        transfers,
        |vector: &[u64]| {
            issued[..vector.len()].copy_from_slice(vector);
            let mut bytes = [0u8; MAX_SPAWN_HANDLES * 8];
            for (i, handle) in vector.iter().enumerate() {
                bytes[i * 8..i * 8 + 8].copy_from_slice(&handle.to_le_bytes());
            }
            unsafe { copy_to_user(&space, address, &bytes[..vector.len() * 8]) }.map_err(|_| ())
        },
        |object, rights| unsafe { retain_object(object, rights) },
    )
    .map_err(|error| match error {
        absd_kernel::staged_attachment::AttachError::Invalid => ERROR_INVALID,
        absd_kernel::staged_attachment::AttachError::Handles => ERROR_TOO_MANY_HANDLES,
        absd_kernel::staged_attachment::AttachError::Write => ERROR_FAULT,
    })?;
    child.task.context.set_argument(0, issued_console);
    state.attached = true;
    let child_parent = child.parent;
    for (index, transfer) in transfers.iter().enumerate() {
        let effective = if index + 1 == transfers.len() {
            issued[index + receivers]
        } else {
            issued[index]
        };
        if absd_kernel::staged_attachment::record_staged_delegation(
            parent,
            child_parent,
            resource.pid,
            incarnations,
            transfer,
            effective,
            crate::syscalls::boot_identity().unwrap_or([0; 16]),
            now(),
        ) {
            table.entries[index].handles.mark_traced(effective);
        }
    }
    Ok(())
}

/// Authenticated issuer adapters may inspect a fully loaded target without
/// taking its Slot. Metadata alone neither reserves nor publishes anything.
pub(crate) unsafe fn fsd_target(
    constructor: u64,
    token: u64,
) -> Result<absd_kernel::fsd_escrow::TargetIdentity, i64> {
    let current = unsafe { table() }
        .slot_of(constructor)
        .ok_or(ERROR_INVALID)?;
    unsafe { validate(current, token) }?;
    let stage = unsafe { slot(current) }
        .get(token)
        .map_err(|_| ERROR_INVALID)?;
    if !stage.is_complete() {
        return Err(ERROR_AGAIN);
    }
    let state = stage.resource.construction.as_ref().ok_or(ERROR_INVALID)?;
    if !state.attached || state.redeemed || state.pair.is_none() {
        return Err(ERROR_INVALID);
    }
    let target = state.reservation.as_ref().ok_or(ERROR_INVALID)?.target();
    if target.process != stage.resource.pid || target.token != token {
        return Err(ERROR_INVALID);
    }
    absd_kernel::fsd_enrollment::validate_constructed_target(unsafe { table() }, current, target)
        .map_err(|_| ERROR_INVALID)?;
    Ok(target)
}

/// Ordinary resources derive their account from the caller's retained Created
/// target. Allocation is allowed before LOAD, but only before attachment.
pub(crate) unsafe fn allocation_account(
    current: usize,
    token: u64,
) -> Result<absd_kernel::fsd_escrow::AccountRef, i64> {
    unsafe { validate(current, token) }?;
    let stage = unsafe { slot(current) }
        .get(token)
        .map_err(|_| ERROR_INVALID)?;
    let state = stage.resource.construction.as_ref().ok_or(ERROR_INVALID)?;
    if state.attached || state.redeemed {
        return Err(ERROR_INVALID);
    }
    let target = state.reservation.as_ref().ok_or(ERROR_INVALID)?.target();
    if target.process != stage.resource.pid || target.token != token {
        return Err(ERROR_INVALID);
    }
    absd_kernel::fsd_enrollment::validate_constructed_target(unsafe { table() }, current, target)
        .map_err(|_| ERROR_INVALID)?;
    Ok(target.account)
}

/// Private issuer operations borrow the actual retained reservation only after
/// full LOAD and exact target validation. The callback is finite/non-reentrant;
/// no ProcessTable borrow crosses it or any endpoint release it may perform.
pub(crate) unsafe fn with_loaded_reservation<T>(
    constructor: u64,
    token: u64,
    operation: impl FnOnce(&mut absd_kernel::fsd_escrow::ConstructionReservation) -> Result<T, i64>,
) -> Result<T, i64> {
    let target = unsafe { fsd_target(constructor, token) }?;
    let current = unsafe { table() }
        .slot_of(constructor)
        .ok_or(ERROR_INVALID)?;
    let stage = unsafe { slot(current) }
        .get_mut(token)
        .map_err(|_| ERROR_INVALID)?;
    let reservation = stage
        .resource
        .construction
        .as_mut()
        .and_then(|state| state.reservation.as_mut())
        .ok_or(ERROR_INVALID)?;
    if reservation.target() != target {
        return Err(ERROR_INVALID);
    }
    operation(reservation)
}

pub(crate) unsafe fn fsd_reserved_target(
    constructor: u64,
    token: u64,
    reference: absd_kernel::fsd_escrow::ReservationRef,
) -> Result<absd_kernel::fsd_escrow::TargetIdentity, i64> {
    unsafe {
        with_loaded_reservation(constructor, token, |reservation| {
            if reservation.reference() != Some(reference) {
                return Err(ERROR_INVALID);
            }
            Ok(reservation.target())
        })
    }
}

/// Copy only metadata from the actual loaded Slot; this snapshot grants no
/// authority and owns no endpoint/frame/process resource.
pub(crate) unsafe fn commit_reservation(
    current: usize,
    token: u64,
    reference: absd_kernel::fsd_escrow::ReservationRef,
) -> Result<absd_kernel::fsd_escrow::ConstructionReservation, i64> {
    let constructor = unsafe { table() }.entries[current].pid;
    unsafe {
        with_loaded_reservation(constructor, token, |reservation| {
            if reservation.reference() != Some(reference) {
                return Err(ERROR_INVALID);
            }
            Ok(*reservation)
        })
    }
}
unsafe fn synchronize_image(child: &Unpublished) {
    let index = unsafe { table() }
        .slot_of(child.pid)
        .expect("validated staged child vanished");
    let space = unsafe { table() }.entries[index].address_space;
    crate::arch_runtime::sync_executable(&space, &child.image);
}
/// All refusal paths precede handoff/activation. No scheduling gap or endpoint
/// destructor is admitted while the caller owns the escrow's mutable turn.
pub(crate) unsafe fn install_reserved(
    current: usize,
    token: u64,
    reference: absd_kernel::fsd_escrow::ReservationRef,
    pipes: [absd_kernel::object::PipeId; 2],
    handoff: impl FnOnce(),
) -> Result<u64, i64> {
    let constructor = unsafe { table() }.entries[current].pid;
    let target = unsafe { fsd_reserved_target(constructor, token, reference) }?;
    let stage = unsafe { slot(current) }
        .get_mut(token)
        .map_err(|_| ERROR_INVALID)?;
    let state = stage.resource.construction.as_mut().ok_or(ERROR_INVALID)?;
    let pair = state.pair.ok_or(ERROR_INVALID)?;
    let count = state
        .ordinary_count
        .checked_add(2)
        .filter(|count| *count <= MAX_SPAWN_HANDLES)
        .ok_or(ERROR_INVALID)?;
    let handle = {
        let table = unsafe { table() };
        if !table.entries[current].may_spawn {
            return Err(absd_kernel::syscall::ERROR_RIGHTS);
        }
        if table.entries[current].stop != absd_kernel::process::StopState::Active
            || !table.can_publish(target.process)
        {
            return Err(ERROR_INVALID);
        }
        let index = table.slot_of(target.process).ok_or(ERROR_INVALID)?;
        let space = table.entries[index].address_space;
        if table.entries[index].task.context.argument(1) != USER_STACK_TOP - (count * 8) as u64
            || table.entries[index].task.context.argument(2) != count as u64
        {
            return Err(ERROR_INVALID);
        }
        // These two entries always occupy one already-mapped stack page.
        unsafe { check_user_range(&space, USER_STACK_TOP - 24, 16, true) }
            .map_err(|_| ERROR_FAULT)?;
        let handle = table.entries[current]
            .handles
            .insert(
                Object::Process(target.process),
                absd_kernel::handle::RIGHT_WAIT | absd_kernel::handle::RIGHT_KILL,
            )
            .map_err(|_| ERROR_TOO_MANY_HANDLES)?;
        let installed =
            table.entries[index]
                .handles
                .install_fsd_pair_with_write(pair, pipes, |issued| {
                    let mut bytes = [0; 16];
                    bytes[..8].copy_from_slice(&issued[0].to_le_bytes());
                    bytes[8..].copy_from_slice(&issued[1].to_le_bytes());
                    unsafe { copy_to_user(&space, USER_STACK_TOP - 24, &bytes) }.map_err(|_| ())
                });
        if let Err(error) = installed {
            table.entries[current]
                .handles
                .close(handle)
                .expect("new process handle changed before publication");
            return Err(match error {
                absd_kernel::handle::SpawnAttachError::Handles => ERROR_TOO_MANY_HANDLES,
                absd_kernel::handle::SpawnAttachError::Write => ERROR_FAULT,
            });
        }
        if stage.resource.flags & absd_kernel::syscall::SPAWN_NO_SPAWN != 0 {
            table.entries[index].may_spawn = false;
        }
        handle
    };
    state.redeemed = true;
    unsafe { synchronize_image(&stage.resource) };
    // Slot and process-handle checks above are stable under this finite BKL turn.
    let stage = unsafe { slot(current) }
        .take(token)
        .expect("validated commit Slot changed");
    // Reached only through a live FSD reservation: accounted by construction.
    let (pid, accounting) = stage.resource.publish(current);
    assert!(
        matches!(accounting, SpawnAccounting::Constructed(_)),
        "reserved stage is not accounted construction"
    );
    handoff();
    unsafe { activate_spawn(pid) };
    Ok(handle)
}
