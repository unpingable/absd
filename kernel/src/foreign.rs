use crate::arch::ExecutionState;
use crate::process::{Process, ProcessState, ProcessTable, WaitKind};
use crate::syscall::{PERSONALITY_LINUX, PERSONALITY_NATIVE};
use absd_abi::foreign::{
    CONVENTION_X64_SYSCALL_SYSV, FOREIGN_WIRE_VERSION_V2, FOREIGN_WIRE_VERSION_V3, ForeignReply,
    ForeignReplyV2, ForeignReplyV3, ForeignRequest, ForeignRequestV2, ForeignRequestV3,
    REQUEST_KIND_TRAP, VERDICT_RESUME_AT,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForeignState {
    pub personality: u64,
    pub next_request: u64,
    pub pending: Option<ForeignRequest>,
    pub pending_v2: Option<ForeignRequestV2>,
    pub pending_v3: Option<ForeignRequestV3>,
    pub wire_version: u64,
    /// The trap convention the child was admitted under (0: native).
    pub convention: u64,
    /// The spawner's personality tag. Copied into requests and compared
    /// with replies; never interpreted.
    pub tag: u64,
    pub supervision_rights: u32,
}

impl ForeignState {
    pub const NATIVE: Self = Self {
        personality: PERSONALITY_NATIVE,
        next_request: 0,
        pending: None,
        pending_v2: None,
        pending_v3: None,
        wire_version: 0,
        convention: 0,
        tag: 0,
        supervision_rights: 0,
    };
    pub const LINUX: Self = Self {
        personality: PERSONALITY_LINUX,
        next_request: 0,
        pending: None,
        pending_v2: None,
        pending_v3: None,
        wire_version: crate::syscall::FOREIGN_WIRE_VERSION,
        convention: CONVENTION_X64_SYSCALL_SYSV,
        tag: PERSONALITY_LINUX,
        supervision_rights: crate::handle::RIGHT_FOREIGN,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForeignError {
    NotLinux,
    Busy,
    Stale,
    WrongPersonality,
    BadPayload,
}

/// Return the initial state by reference so a caller can validate spawn flags
/// without holding a full copy of the pending-request storage during construction.
pub fn spawn_state(flags: u64, smp_enabled: bool) -> Result<&'static ForeignState, i64> {
    use crate::syscall::{ERROR_INVALID, ERROR_NOT_IMPLEMENTED, SPAWN_LINUX};
    if flags & SPAWN_LINUX == 0 {
        return Ok(&ForeignState::NATIVE);
    }
    if !cfg!(feature = "linux-l1") {
        return Err(ERROR_INVALID);
    }
    if smp_enabled {
        return Err(ERROR_NOT_IMPLEMENTED);
    }
    Ok(&ForeignState::LINUX)
}

pub fn native_trap_allowed(personality: u64) -> bool {
    personality != PERSONALITY_LINUX
}

/// A supervised declared child: wire version 2 or 3. The `personality`
/// field is the kernel's native-or-foreign marker; a version 3 child's
/// identity on the wire is its convention and tag.
pub fn supervised(process: &Process) -> bool {
    process.foreign.personality != PERSONALITY_NATIVE
        && matches!(
            process.foreign.wire_version,
            FOREIGN_WIRE_VERSION_V2 | FOREIGN_WIRE_VERSION_V3
        )
}

/// The request a supervised child holds pending, whatever its wire version.
pub fn pending_request_id(process: &Process) -> Option<u64> {
    match process.foreign.wire_version {
        FOREIGN_WIRE_VERSION_V2 => process.foreign.pending_v2.map(|pending| pending.request_id),
        FOREIGN_WIRE_VERSION_V3 => process.foreign.pending_v3.map(|pending| pending.request_id),
        _ => None,
    }
}

/// The pending request of a supervised child that a supervisor may act on
/// now: the child is parked on it and not stopped.
pub fn parked_request_id(process: &Process) -> Option<u64> {
    (process.can_wake() && process.wait_kind == WaitKind::ForeignCall)
        .then(|| pending_request_id(process))
        .flatten()
}

/// A bulk supervised copy (`absd_abi::foreign::SupervisedCopy`) is offered
/// only under wire version 3, and only while the child is parked on exactly
/// `request_id`: the copy is part of answering that request.
pub fn supervised_copy_allowed(process: &Process, request_id: u64) -> Result<(), ForeignError> {
    if !supervised(process) || process.foreign.wire_version != FOREIGN_WIRE_VERSION_V3 {
        return Err(ForeignError::WrongPersonality);
    }
    if parked_request_id(process) != Some(request_id) {
        return Err(ForeignError::Stale);
    }
    Ok(())
}

pub fn supervised_thread_pointer_allowed(
    process: &Process,
    request_id: u64,
) -> Result<(), ForeignError> {
    if !supervised(process) {
        return Err(ForeignError::WrongPersonality);
    }
    if process.state != ProcessState::Waiting
        || process.wait_kind != WaitKind::ForeignCall
        || pending_request_id(process) != Some(request_id)
    {
        return Err(ForeignError::Stale);
    }
    Ok(())
}

/// Foreign state for a supervised declared child. Like `spawn_state`, the
/// private Linux ABI is compiled only on x86_64 with `linux-l1`.
///
/// Like `SPAWN_LINUX`, it is refused while user SMP is enabled: a LINUX child
/// enters the kernel through the BSP's `SYSCALL` stub and per-CPU area, and an
/// AP has neither (EFER.SCE is clear there, so its first call would be `#UD`).
#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
pub fn declared_state(
    rights: u32,
    foreign_selector: u64,
    smp_enabled: bool,
) -> Result<ForeignState, i64> {
    if smp_enabled {
        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);
    }
    let selector = absd_abi::foreign::ForeignSelector::decode(foreign_selector)
        .ok_or(crate::syscall::ERROR_INVALID)?;
    if !convention_supported(selector.convention) {
        return Err(crate::syscall::ERROR_NOT_IMPLEMENTED);
    }
    Ok(ForeignState {
        wire_version: selector.wire_version,
        convention: selector.convention,
        tag: selector.tag,
        supervision_rights: rights,
        ..ForeignState::LINUX
    })
}

/// The trap conventions this kernel can run. Admission refuses any other,
/// before a child exists.
pub const fn convention_supported(convention: u64) -> bool {
    cfg!(all(feature = "linux-l1", target_arch = "x86_64"))
        && convention == CONVENTION_X64_SYSCALL_SYSV
}

pub fn declared_parent_rights(state: &ForeignState) -> u32 {
    crate::handle::RIGHT_WAIT | crate::handle::RIGHT_KILL | state.supervision_rights
}

pub fn parent_rights(personality: u64) -> u32 {
    crate::handle::RIGHT_WAIT
        | crate::handle::RIGHT_KILL
        | if personality == PERSONALITY_LINUX {
            crate::handle::RIGHT_FOREIGN
        } else {
            0
        }
}

pub fn supervisor_present(table: &ProcessTable, process: &Process) -> bool {
    table.slot_of(process.parent).is_some_and(|index| {
        let parent = &table.entries[index];
        parent.is_live()
            && parent.state != ProcessState::Terminating
            && parent
                .handles
                .may_observe_process(process.pid, crate::handle::RIGHT_FOREIGN)
    })
}

pub fn supervised_call_allowed(table: &ProcessTable, process: &Process) -> Result<(), i64> {
    if process.foreign.wire_version == FOREIGN_WIRE_VERSION_V2 {
        // With no supervisor the request parks and doomed_foreign ends the
        // child with SupervisorLost; it never receives a synthetic -EIO.
        return Ok(());
    }
    if process.foreign.personality != PERSONALITY_LINUX || supervisor_present(table, process) {
        Ok(())
    } else {
        Err(crate::syscall::ERROR_IO)
    }
}

#[cfg(feature = "linux-l1")]
pub fn fail_unsupervised(table: &mut ProcessTable) {
    for index in 0..table.entries.len() {
        let process = &table.entries[index];
        let request = if process.can_wake()
            && process.wait_kind == WaitKind::ForeignCall
            && !supervisor_present(table, process)
        {
            read_linux_call(process)
        } else {
            None
        };
        if let Some(request) = request {
            let reply = ForeignReply::for_request(&request, crate::syscall::ERROR_IO as u64);
            reply_linux_call(&mut table.entries[index], &reply)
                .expect("pending request identity changed during reconciliation");
        }
    }
}

pub fn begin_linux_call_v2(
    process: &mut Process,
    number: u64,
    args: [u64; 6],
) -> Result<ForeignRequestV2, ForeignError> {
    if process.foreign.personality != PERSONALITY_LINUX {
        return Err(ForeignError::NotLinux);
    }
    if process.foreign.wire_version != 2 {
        return Err(ForeignError::WrongPersonality);
    }
    if process.foreign.pending_v2.is_some() {
        return Err(ForeignError::Busy);
    }
    let request_id = process.foreign.next_request.wrapping_add(1).max(1);
    let request = ForeignRequestV2::new(process.pid, process.incarnation, request_id, number, args);
    process.foreign.next_request = request_id;
    process.foreign.pending_v2 = Some(request);
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::ForeignCall;
    Ok(request)
}

pub fn read_linux_call_v2(process: &Process) -> Option<ForeignRequestV2> {
    (process.can_wake() && process.wait_kind == WaitKind::ForeignCall)
        .then_some(process.foreign.pending_v2)
        .flatten()
}

pub fn validate_linux_reply_v2(
    process: &Process,
    reply: &ForeignReplyV2,
) -> Result<(), ForeignError> {
    if reply.personality != PERSONALITY_LINUX {
        return Err(ForeignError::WrongPersonality);
    }
    if !process.can_wake() || process.wait_kind != WaitKind::ForeignCall {
        return Err(ForeignError::Stale);
    }
    let Some(pending) = process.foreign.pending_v2 else {
        return Err(ForeignError::Stale);
    };
    if reply.pid != pending.pid
        || reply.incarnation != pending.incarnation
        || reply.request_id != pending.request_id
    {
        return Err(ForeignError::Stale);
    }
    Ok(())
}

pub fn reply_linux_call_v2(
    process: &mut Process,
    reply: &ForeignReplyV2,
) -> Result<(), ForeignError> {
    validate_linux_reply_v2(process, reply)?;
    process.foreign.pending_v2 = None;
    process.clear_wait();
    process.state = ProcessState::Runnable;
    process.task.context.set_result(reply.result as i64);
    Ok(())
}

/// Why the kernel ends a version 2 or 3 child itself. A child without a
/// supervisor cannot be served; it ends with this cause recorded instead of
/// resuming on a value the kernel made up. Version 3 also ends when its
/// request id space is exhausted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Doom {
    /// No live parent holds the child with the foreign right.
    SupervisorLost,
    /// Every request id of this incarnation has been used.
    RequestIdsExhausted,
}

impl Doom {
    pub const fn word(self) -> &'static str {
        match self {
            Self::SupervisorLost => "supervisor-lost",
            Self::RequestIdsExhausted => "request-ids-exhausted",
        }
    }
}

/// Parks a version 3 child on its trap. Every trap is forwarded: the number
/// is data. A request id is never reused within an incarnation; when none is
/// left the child parks with no request, which `doomed_foreign` ends.
pub fn begin_trap_v3(
    process: &mut Process,
    number: u64,
    args: [u64; 6],
    trap_pc: u64,
    next_pc: u64,
) -> Option<ForeignRequestV3> {
    assert_eq!(process.foreign.wire_version, FOREIGN_WIRE_VERSION_V3);
    assert!(
        process.foreign.pending_v3.is_none(),
        "trap with a request pending"
    );
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::ForeignCall;
    let request_id = process.foreign.next_request.checked_add(1)?;
    let request = ForeignRequestV3 {
        convention: process.foreign.convention,
        tag: process.foreign.tag,
        pid: process.pid,
        incarnation: process.incarnation,
        request_id,
        kind: REQUEST_KIND_TRAP,
        thread: 0,
        trap_pc,
        next_pc,
        number,
        args,
    };
    process.foreign.next_request = request_id;
    process.foreign.pending_v3 = Some(request);
    Some(request)
}

/// Records supervisor loss for foreign descendants newly latched by one
/// bound end. Their existing subtree cause and terminal records still describe
/// the bound retirement. `ending_before` is the pending-end snapshot from
/// immediately before the latch; the target is excluded because the foreign
/// doom path records it before starting its own bound end.
pub fn write_bound_supervisor_losses(
    table: &ProcessTable,
    target: usize,
    ending_before: &[bool; crate::process::MAX_PROCESSES],
    mut sink: impl FnMut(&str),
) {
    for (slot, process) in table.entries.iter().enumerate() {
        if slot == target
            || ending_before[slot]
            || process.state != ProcessState::Terminating
            || !matches!(
                process.foreign.wire_version,
                FOREIGN_WIRE_VERSION_V2 | FOREIGN_WIRE_VERSION_V3
            )
            || supervisor_present(table, process)
        {
            continue;
        }
        sink(
            crate::kernel_record::foreign_end(process.identity(), Doom::SupervisorLost.word())
                .as_str(),
        );
    }
}

pub fn read_call_v3(process: &Process) -> Option<ForeignRequestV3> {
    (process.can_wake() && process.wait_kind == WaitKind::ForeignCall)
        .then_some(process.foreign.pending_v3)
        .flatten()
}

/// A version 2 or 3 child the kernel must end now, if any: a version 3
/// child parked with no request (ids exhausted), or either version parked
/// or runnable with no supervisor. A child that owns a CPU is not
/// considered: the callers run where no foreign child does (foreign
/// children exist only without user SMP). A stopped child is left until it
/// is resumed or killed.
pub fn doomed_foreign(table: &ProcessTable) -> Option<(usize, Doom)> {
    table
        .entries
        .iter()
        .enumerate()
        .find_map(|(index, process)| {
            if !matches!(
                process.foreign.wire_version,
                FOREIGN_WIRE_VERSION_V2 | FOREIGN_WIRE_VERSION_V3
            ) {
                return None;
            }
            // Between a reply and its next trap the child is runnable; it
            // must not run on without a supervisor either.
            if matches!(
                process.state,
                ProcessState::Runnable | ProcessState::Running
            ) && process.cpu_owner.is_none()
                && process.stop == crate::process::StopState::Active
            {
                return (!supervisor_present(table, process))
                    .then_some((index, Doom::SupervisorLost));
            }
            if !process.can_wake() || process.wait_kind != WaitKind::ForeignCall {
                return None;
            }
            if process.foreign.wire_version == FOREIGN_WIRE_VERSION_V3
                && process.foreign.pending_v3.is_none()
            {
                Some((index, Doom::RequestIdsExhausted))
            } else if !supervisor_present(table, process) {
                Some((index, Doom::SupervisorLost))
            } else {
                None
            }
        })
}

/// A reply is for the exact pending request of a parked child, under the
/// child's own convention and tag. `user` is the child's user address range;
/// a resume address outside it is refused.
pub fn validate_reply_v3(
    process: &Process,
    reply: &ForeignReplyV3,
    user: (u64, u64),
) -> Result<(), ForeignError> {
    if process.foreign.wire_version != FOREIGN_WIRE_VERSION_V3
        || reply.convention != process.foreign.convention
        || reply.tag != process.foreign.tag
    {
        return Err(ForeignError::WrongPersonality);
    }
    if !process.can_wake() || process.wait_kind != WaitKind::ForeignCall {
        return Err(ForeignError::Stale);
    }
    let Some(pending) = process.foreign.pending_v3 else {
        return Err(ForeignError::Stale);
    };
    if reply.pid != pending.pid
        || reply.incarnation != pending.incarnation
        || reply.request_id != pending.request_id
    {
        return Err(ForeignError::Stale);
    }
    if reply.verdict == VERDICT_RESUME_AT && !(user.0..user.1).contains(&reply.pc) {
        return Err(ForeignError::BadPayload);
    }
    Ok(())
}

/// What applying a version 3 reply did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    Resumed,
    /// The caller ends the child with this status; nothing was changed.
    End(i32),
}

/// Applies a validated reply: the registers the convention lets a reply
/// set, and nothing else of the child's state.
#[cfg(target_arch = "x86_64")]
pub fn reply_call_v3(
    process: &mut Process,
    reply: &ForeignReplyV3,
    user: (u64, u64),
) -> Result<Applied, ForeignError> {
    use absd_abi::foreign::{REPLY_SET_CARRY, REPLY_SET_RESULT0, REPLY_SET_RESULT1, VERDICT_END};
    validate_reply_v3(process, reply, user)?;
    if reply.verdict == VERDICT_END {
        return Ok(Applied::End(reply.end_status()));
    }
    process.foreign.pending_v3 = None;
    process.clear_wait();
    process.state = ProcessState::Runnable;
    crate::arch::linux_syscall::apply_reply(
        &mut process.task.context,
        (reply.set & REPLY_SET_RESULT0 != 0).then_some(reply.result0),
        (reply.set & REPLY_SET_RESULT1 != 0).then_some(reply.result1),
        (reply.set & REPLY_SET_CARRY != 0).then_some(reply.carry != 0),
        (reply.verdict == VERDICT_RESUME_AT).then_some(reply.pc),
    );
    Ok(Applied::Resumed)
}

pub fn begin_linux_call(
    process: &mut Process,
    number: u64,
    args: [u64; 6],
    payload: &[u8],
) -> Result<ForeignRequest, ForeignError> {
    if process.foreign.personality != PERSONALITY_LINUX {
        return Err(ForeignError::NotLinux);
    }
    if process.foreign.pending.is_some() {
        return Err(ForeignError::Busy);
    }
    let request_id = process.foreign.next_request.wrapping_add(1).max(1);
    let mut request =
        ForeignRequest::new(process.pid, process.incarnation, request_id, number, args);
    request
        .set_payload(payload)
        .map_err(|_| ForeignError::BadPayload)?;
    process.foreign.next_request = request_id;
    process.foreign.pending = Some(request);
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::ForeignCall;
    Ok(request)
}

pub fn read_linux_call(process: &Process) -> Option<ForeignRequest> {
    (process.can_wake() && process.wait_kind == WaitKind::ForeignCall)
        .then_some(process.foreign.pending)
        .flatten()
}

pub fn reply_linux_call(process: &mut Process, reply: &ForeignReply) -> Result<(), ForeignError> {
    if reply.personality != PERSONALITY_LINUX {
        return Err(ForeignError::WrongPersonality);
    }
    if !process.can_wake() || process.wait_kind != WaitKind::ForeignCall {
        return Err(ForeignError::Stale);
    }
    let Some(pending) = process.foreign.pending else {
        return Err(ForeignError::Stale);
    };
    if reply.pid != pending.pid
        || reply.incarnation != pending.incarnation
        || reply.request_id != pending.request_id
    {
        return Err(ForeignError::Stale);
    }
    process.foreign.pending = None;
    process.clear_wait();
    process.state = ProcessState::Runnable;
    process.task.context.set_result(reply.result as i64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ForeignError, ForeignState, begin_linux_call, native_trap_allowed, read_linux_call,
        reply_linux_call,
    };
    use crate::process::{Process, ProcessState, WaitKind};
    #[cfg(feature = "linux-l1")]
    use crate::syscall::PERSONALITY_LINUX;
    use absd_abi::foreign::ForeignReply;

    fn linux_process() -> Process {
        Process {
            pid: 7,
            incarnation: 9,
            foreign: ForeignState::LINUX,
            state: ProcessState::Running,
            ..Process::EMPTY
        }
    }

    #[test]
    fn begin_requires_linux_and_captures_all_arguments() {
        let mut process = Process {
            pid: 7,
            incarnation: 9,
            state: ProcessState::Running,
            ..Process::EMPTY
        };
        assert_eq!(
            begin_linux_call(&mut process, 1, [1, 2, 3, 4, 5, 6], b"hi"),
            Err(ForeignError::NotLinux)
        );
        assert_eq!(read_linux_call(&process), None);

        let mut process = linux_process();
        let request = begin_linux_call(&mut process, 1, [1, 2, 3, 4, 5, 6], b"hi").unwrap();
        assert_eq!(request.pid, 7);
        assert_eq!(request.incarnation, 9);
        assert_eq!(request.request_id, 1);
        assert_eq!(request.args, [1, 2, 3, 4, 5, 6]);
        assert_eq!(request.payload(), b"hi");
        assert_eq!(process.state, ProcessState::Waiting);
        assert_eq!(process.wait_kind, WaitKind::ForeignCall);
        assert_eq!(read_linux_call(&process), Some(request));
    }

    #[test]
    fn bad_payload_and_busy_entry_do_not_replace_pending_state() {
        let mut process = linux_process();
        assert_eq!(
            begin_linux_call(&mut process, 1, [0; 6], &[0; 257]),
            Err(ForeignError::BadPayload)
        );
        assert_eq!(read_linux_call(&process), None);
        let first = begin_linux_call(&mut process, 1, [0; 6], b"first").unwrap();
        assert_eq!(
            begin_linux_call(&mut process, 60, [0; 6], b"second"),
            Err(ForeignError::Busy)
        );
        assert_eq!(read_linux_call(&process), Some(first));
    }

    #[test]
    fn wrong_replies_leave_the_context_and_the_pending_request_unchanged() {
        use crate::arch::ExecutionState;
        let mut process = linux_process();
        let request = begin_linux_call(&mut process, 1, [1, 2, 3, 4, 5, 6], b"hi").unwrap();
        process.task.context.set_result(77);
        let mut expected_context = process.task.context;
        let correct = ForeignReply::for_request(&request, 3);
        for (index, reply, expected) in [
            (
                0,
                ForeignReply {
                    personality: 2,
                    ..correct
                },
                ForeignError::WrongPersonality,
            ),
            (1, ForeignReply { pid: 8, ..correct }, ForeignError::Stale),
            (
                2,
                ForeignReply {
                    incarnation: 10,
                    ..correct
                },
                ForeignError::Stale,
            ),
            (
                3,
                ForeignReply {
                    request_id: 2,
                    ..correct
                },
                ForeignError::Stale,
            ),
        ] {
            assert_eq!(
                reply_linux_call(&mut process, &reply),
                Err(expected),
                "case {index}"
            );
            assert_eq!(process.task.context, expected_context, "case {index}");
            assert_eq!(process.state, ProcessState::Waiting, "case {index}");
            assert_eq!(process.wait_kind, WaitKind::ForeignCall, "case {index}");
            assert_eq!(read_linux_call(&process), Some(request), "case {index}");
        }
        reply_linux_call(&mut process, &correct).unwrap();
        expected_context.set_result(3);
        assert_eq!(process.task.context, expected_context);
        assert_eq!(process.state, ProcessState::Runnable);
        assert_eq!(process.wait_kind, WaitKind::None);
        assert_eq!(read_linux_call(&process), None);
        assert_eq!(
            reply_linux_call(&mut process, &correct),
            Err(ForeignError::Stale)
        );
        assert_eq!(process.task.context, expected_context);
    }

    #[test]
    fn spawn_selection_is_optional_and_smp_is_explicitly_refused() {
        use crate::process::SpawnBinding;
        #[cfg(not(feature = "linux-l1"))]
        use crate::syscall::ERROR_INVALID;
        #[cfg(feature = "linux-l1")]
        use crate::syscall::ERROR_NOT_IMPLEMENTED;
        use crate::syscall::SPAWN_LINUX;
        assert_eq!(super::spawn_state(0, false), Ok(&ForeignState::NATIVE));
        assert_eq!(
            SpawnBinding::from_flags(SPAWN_LINUX),
            Err(crate::syscall::ERROR_INVALID)
        );
        #[cfg(not(feature = "linux-l1"))]
        assert_eq!(super::spawn_state(SPAWN_LINUX, false), Err(ERROR_INVALID));
        #[cfg(feature = "linux-l1")]
        {
            assert_eq!(
                super::spawn_state(SPAWN_LINUX, false),
                Ok(&ForeignState::LINUX)
            );
            assert_eq!(
                super::spawn_state(SPAWN_LINUX, true),
                Err(ERROR_NOT_IMPLEMENTED)
            );
            assert_ne!(
                super::parent_rights(PERSONALITY_LINUX) & crate::handle::RIGHT_FOREIGN,
                0
            );
            assert_eq!(
                super::parent_rights(crate::syscall::PERSONALITY_NATIVE),
                crate::handle::RIGHT_WAIT | crate::handle::RIGHT_KILL
            );
        }
    }

    #[test]
    fn supervised_thread_pointer_requires_the_exact_blocked_v2_request() {
        let mut process = linux_process();
        process.foreign.wire_version = 2;
        let request = super::begin_linux_call_v2(&mut process, 158, [1, 2, 3, 0, 0, 0]).unwrap();
        assert_eq!(request.request_id, 1);
        assert_eq!(
            super::supervised_thread_pointer_allowed(&process, 1),
            Ok(())
        );
        assert_eq!(
            super::supervised_thread_pointer_allowed(&process, 2),
            Err(ForeignError::Stale)
        );
        process.state = ProcessState::Running;
        assert_eq!(
            super::supervised_thread_pointer_allowed(&process, 1),
            Err(ForeignError::Stale)
        );
        process.foreign.wire_version = 1;
        assert_eq!(
            super::supervised_thread_pointer_allowed(&process, 1),
            Err(ForeignError::WrongPersonality)
        );
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    #[test]
    fn declared_linux_children_are_refused_under_user_smp_like_spawn_linux() {
        for rights in [crate::handle::RIGHT_FOREIGN, 0xe0] {
            assert_eq!(
                super::declared_state(rights, 2, true),
                Err(crate::syscall::ERROR_NOT_IMPLEMENTED)
            );
            assert!(super::declared_state(rights, 2, false).is_ok());
        }
        assert_eq!(
            super::declared_state(crate::handle::RIGHT_FOREIGN, 2, true),
            super::spawn_state(crate::syscall::SPAWN_LINUX, true).map(|_| ForeignState::LINUX)
        );
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    #[test]
    fn declared_state_carries_only_the_requested_rights_and_wire_version() {
        let state = super::declared_state(0xe0, 2, false).unwrap();
        assert_eq!(state.wire_version, 2);
        assert_eq!(state.supervision_rights, 0xe0);
        assert_eq!(
            super::declared_parent_rights(&state),
            crate::handle::RIGHT_WAIT | crate::handle::RIGHT_KILL | 0xe0
        );
        assert_eq!(state.pending, None);
    }

    #[cfg(feature = "linux-l1")]
    #[test]
    fn lost_supervision_fails_pending_and_new_calls_with_eio() {
        let mut table = crate::process::ProcessTable::new();
        table.entries[0] = Process {
            pid: 2,
            state: ProcessState::Running,
            ..Process::EMPTY
        };
        let mut child = linux_process();
        child.parent = 2;
        table.entries[1] = child;
        let child_handle = table.entries[0]
            .handles
            .insert(
                crate::handle::Object::Process(7),
                crate::handle::RIGHT_FOREIGN,
            )
            .unwrap();
        assert!(super::supervisor_present(&table, &table.entries[1]));
        let request = begin_linux_call(&mut table.entries[1], 1, [0; 6], b"hi").unwrap();
        table.entries[0].handles.close(child_handle).unwrap();
        assert!(!super::supervisor_present(&table, &table.entries[1]));
        super::fail_unsupervised(&mut table);
        assert_eq!(table.entries[1].task.context[14], -5_i64 as u64);
        assert_eq!(table.entries[1].state, ProcessState::Runnable);
        assert_eq!(read_linux_call(&table.entries[1]), None);
        table.entries[1].task.context[14] = 0;
        table.entries[1].state = ProcessState::Running;
        assert_eq!(
            super::supervised_call_allowed(&table, &table.entries[1]),
            Err(-5)
        );
        assert_eq!(request.request_id, 1);
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    #[test]
    fn v2_children_without_a_supervisor_are_doomed_not_answered_with_eio() {
        let mut table = crate::process::ProcessTable::new();
        table.entries[0] = Process {
            pid: 2,
            state: ProcessState::Running,
            ..Process::EMPTY
        };
        let mut child = linux_process();
        child.parent = 2;
        child.foreign = super::declared_state(crate::handle::RIGHT_FOREIGN, 2, false).unwrap();
        table.entries[1] = child;
        let child_handle = table.entries[0]
            .handles
            .insert(
                crate::handle::Object::Process(7),
                crate::handle::RIGHT_FOREIGN,
            )
            .unwrap();
        let request = super::begin_linux_call_v2(&mut table.entries[1], 0, [0; 6]).unwrap();
        table.entries[0].handles.close(child_handle).unwrap();
        super::fail_unsupervised(&mut table);
        assert_eq!(table.entries[1].task.context[14], 0);
        assert_eq!(table.entries[1].state, ProcessState::Waiting);
        assert_eq!(super::read_linux_call_v2(&table.entries[1]), Some(request));
        assert_eq!(
            super::supervised_call_allowed(&table, &table.entries[1]),
            Ok(())
        );
        assert_eq!(
            super::doomed_foreign(&table),
            Some((1, super::Doom::SupervisorLost))
        );
        for state in [ProcessState::Runnable, ProcessState::Running] {
            table.entries[1].state = state;
            assert_eq!(
                super::doomed_foreign(&table),
                Some((1, super::Doom::SupervisorLost))
            );
        }
        table.entries[1].stop = crate::process::StopState::Requested;
        assert_eq!(super::doomed_foreign(&table), None);
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    #[test]
    fn answered_children_are_doomed_when_their_supervisor_starts_ending() {
        for selector in [2, absd_abi::foreign::ForeignSelector::v3(1, 0x4253_4446)] {
            let mut table = crate::process::ProcessTable::new();
            table.entries[0] = Process {
                pid: 2,
                state: ProcessState::Running,
                ..Process::EMPTY
            };
            let mut child = linux_process();
            child.parent = 2;
            child.foreign =
                super::declared_state(crate::handle::RIGHT_FOREIGN, selector, false).unwrap();
            child.state = ProcessState::Runnable;
            table.entries[1] = child;
            table.entries[0]
                .handles
                .insert(
                    crate::handle::Object::Process(7),
                    crate::handle::RIGHT_FOREIGN,
                )
                .unwrap();
            assert_eq!(super::doomed_foreign(&table), None);

            table.entries[0].state = ProcessState::Terminating;
            assert_eq!(
                super::doomed_foreign(&table),
                Some((1, super::Doom::SupervisorLost)),
                "wire selector {selector:#x}"
            );

            table.entries[1].state = ProcessState::Killed;
            assert_eq!(super::doomed_foreign(&table), None);
        }
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    #[test]
    fn bound_children_record_supervisor_loss_and_subtree_end_once() {
        for selector in [2, absd_abi::foreign::ForeignSelector::v3(1, 0x4253_4446)] {
            let mut table = crate::process::ProcessTable::new();
            let supervisor = table
                .claim_with_binding(
                    crate::process::KERNEL_PARENT,
                    1,
                    u64::MAX - 1,
                    crate::process::SpawnBinding::ParentBoundV1,
                )
                .unwrap();
            let supervisor_pid = table.entries[supervisor].pid;
            table.entries[supervisor].state = ProcessState::Runnable;
            let child = table
                .claim_with_binding(
                    supervisor_pid,
                    1,
                    u64::MAX - 1,
                    crate::process::SpawnBinding::Inherit,
                )
                .unwrap();
            let child_pid = table.entries[child].pid;
            table.entries[child].state = ProcessState::Runnable;
            table.entries[child].foreign =
                super::declared_state(crate::handle::RIGHT_FOREIGN, selector, false).unwrap();
            table.entries[supervisor]
                .handles
                .insert(
                    crate::handle::Object::Process(child_pid),
                    crate::handle::RIGHT_FOREIGN,
                )
                .unwrap();
            let child_identity = table.entries[child].identity();
            let supervisor_identity = table.entries[supervisor].identity();
            assert_eq!(table.entries[child].bound_account, supervisor_pid);

            let ending_before = [false; crate::process::MAX_PROCESSES];
            assert!(table.begin_bound_end(supervisor_pid, crate::syscall::Outcome::Exited(0), 10,));
            let mut records = std::vec::Vec::new();
            super::write_bound_supervisor_losses(&table, supervisor, &ending_before, |text| {
                records.push(std::string::String::from(text))
            });
            assert_eq!(
                records,
                [std::format!(
                    "FOREIGN END pid={} incarnation={} cause=supervisor-lost\n",
                    child_identity.pid,
                    child_identity.incarnation,
                )],
                "wire selector {selector:#x}",
            );
            assert_eq!(table.entries[child].state, ProcessState::Terminating);
            assert_eq!(
                table.entries[child].end_cause,
                Some(crate::process::EndCause::Subtree(supervisor_identity)),
            );
            assert_eq!(super::doomed_foreign(&table), None);

            let ending_before =
                std::array::from_fn(|slot| table.entries[slot].pending_end.is_some());
            super::write_bound_supervisor_losses(&table, supervisor, &ending_before, |text| {
                records.push(std::string::String::from(text))
            });
            assert_eq!(records.len(), 1, "wire selector {selector:#x}");

            let mut bound_records = std::vec::Vec::new();
            crate::kernel_record::write_bound_end(
                &table.entries[child],
                crate::syscall::Outcome::Killed,
                |text| bound_records.push(std::string::String::from(text)),
            );
            assert_eq!(
                bound_records[1],
                crate::kernel_record::bound_end_cause(
                    child_identity,
                    Some(crate::process::EndCause::Subtree(supervisor_identity)),
                )
                .as_str(),
            );
        }
    }

    #[test]
    fn linux_personality_cannot_enter_native_syscall_dispatch() {
        assert!(native_trap_allowed(crate::syscall::PERSONALITY_NATIVE));
        assert!(!native_trap_allowed(crate::syscall::PERSONALITY_LINUX));
    }

    #[test]
    fn stopped_process_cannot_be_read_or_resumed() {
        let mut process = linux_process();
        let request = begin_linux_call(&mut process, 1, [0; 6], b"hi").unwrap();
        process.stop = crate::process::StopState::Requested;
        assert_eq!(read_linux_call(&process), None);
        assert_eq!(
            reply_linux_call(&mut process, &ForeignReply::for_request(&request, 2)),
            Err(ForeignError::Stale)
        );
        assert_eq!(process.state, ProcessState::Waiting);
    }

    #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
    mod v3 {
        use super::super::*;
        use absd_abi::foreign::{ForeignReplyV3, ForeignSelector, VERDICT_END_THREAD};

        const TAG: u32 = 0x4253_4446;
        const USER: (u64, u64) = (0x1_0000, 0x4000_0000);

        fn child() -> Process {
            Process {
                pid: 7,
                incarnation: 9,
                parent: 2,
                foreign: declared_state(
                    crate::handle::RIGHT_FOREIGN,
                    ForeignSelector::v3(1, TAG),
                    false,
                )
                .unwrap(),
                state: ProcessState::Running,
                ..Process::EMPTY
            }
        }

        /// Fills `table` in place: a table is too large to return by value
        /// on a test thread's stack.
        fn supervise(table: &mut crate::process::ProcessTable) -> u64 {
            table.entries[0] = Process {
                pid: 2,
                state: ProcessState::Running,
                ..Process::EMPTY
            };
            table.entries[1] = child();
            table.entries[0]
                .handles
                .insert(
                    crate::handle::Object::Process(7),
                    crate::handle::RIGHT_FOREIGN,
                )
                .unwrap()
        }

        #[test]
        fn admission_names_a_convention_and_keeps_the_tag_opaque() {
            let state = child().foreign;
            assert_eq!(
                (state.wire_version, state.convention, state.tag),
                (3, 1, TAG as u64)
            );
            // Any tag, including the Linux and native values, is only a tag.
            for tag in [0, 1, u32::MAX] {
                assert!(declared_state(0x10, ForeignSelector::v3(1, tag), false).is_ok());
            }
            // A convention this kernel cannot run is refused before a child exists.
            assert_eq!(
                declared_state(0x10, ForeignSelector::v3(2, TAG), false),
                Err(crate::syscall::ERROR_NOT_IMPLEMENTED)
            );
            assert_eq!(
                declared_state(0x10, 3, false),
                Err(crate::syscall::ERROR_INVALID)
            );
            assert_eq!(
                declared_state(0x10, ForeignSelector::v3(1, TAG), true),
                Err(crate::syscall::ERROR_NOT_IMPLEMENTED)
            );
            // Version 2 is what it was.
            let v2 = declared_state(0x10, 2, false).unwrap();
            assert_eq!((v2.wire_version, v2.tag), (2, PERSONALITY_LINUX));
        }

        #[test]
        fn no_trap_number_changes_what_the_kernel_does() {
            for number in [0, 1, 4, 60, 231, 999, u64::MAX] {
                let mut process = child();
                let request = begin_trap_v3(
                    &mut process,
                    number,
                    [1, 2, 3, 4, 5, 6],
                    0x20_1000,
                    0x20_1002,
                )
                .unwrap();
                assert_eq!(process.state, ProcessState::Waiting);
                assert_eq!(process.wait_kind, WaitKind::ForeignCall);
                assert_eq!(
                    request,
                    ForeignRequestV3 {
                        convention: 1,
                        tag: TAG as u64,
                        pid: 7,
                        incarnation: 9,
                        request_id: 1,
                        kind: REQUEST_KIND_TRAP,
                        thread: 0,
                        trap_pc: 0x20_1000,
                        next_pc: 0x20_1002,
                        number,
                        args: [1, 2, 3, 4, 5, 6],
                    }
                );
                assert_eq!(read_call_v3(&process), Some(request));
                assert_eq!(parked_request_id(&process), Some(1));
            }
        }

        #[test]
        fn a_bulk_copy_needs_a_version_3_child_parked_on_that_request() {
            let mut process = child();
            assert_eq!(
                supervised_copy_allowed(&process, 1),
                Err(ForeignError::Stale)
            );
            let request = begin_trap_v3(&mut process, 3, [0; 6], 0x1000, 0x1002).unwrap();
            assert_eq!(
                supervised_copy_allowed(&process, request.request_id),
                Ok(())
            );
            assert_eq!(
                supervised_copy_allowed(&process, request.request_id + 1),
                Err(ForeignError::Stale)
            );
            // Answered: the request is gone, so is the copy.
            process.foreign.pending_v3 = None;
            process.state = ProcessState::Runnable;
            assert_eq!(
                supervised_copy_allowed(&process, request.request_id),
                Err(ForeignError::Stale)
            );
            // A version 2 child parked on the same id is not offered it.
            let mut linux = super::linux_process();
            linux.foreign.wire_version = 2;
            let v2 = begin_linux_call_v2(&mut linux, 0, [0; 6]).unwrap();
            assert_eq!(
                supervised_copy_allowed(&linux, v2.request_id),
                Err(ForeignError::WrongPersonality)
            );
        }

        #[test]
        fn a_reply_must_carry_the_childs_own_convention_and_tag() {
            let mut process = child();
            let request = begin_trap_v3(&mut process, 4, [0; 6], 0x1000, 0x1002).unwrap();
            let good = ForeignReplyV3::resume(&request, 3);
            // Well-formed replies that decode, differing only in identity.
            for wrong in [
                ForeignReplyV3 {
                    tag: PERSONALITY_LINUX,
                    ..good
                },
                ForeignReplyV3 {
                    tag: TAG as u64 + 1,
                    ..good
                },
                ForeignReplyV3 {
                    convention: 2,
                    ..good
                },
            ] {
                assert_eq!(ForeignReplyV3::from_bytes(&wrong.to_bytes()), Some(wrong));
                assert_eq!(
                    reply_call_v3(&mut process, &wrong, USER),
                    Err(ForeignError::WrongPersonality)
                );
            }
            for stale in [
                ForeignReplyV3 {
                    request_id: 2,
                    ..good
                },
                ForeignReplyV3 {
                    incarnation: 8,
                    ..good
                },
                ForeignReplyV3 { pid: 8, ..good },
            ] {
                assert_eq!(
                    reply_call_v3(&mut process, &stale, USER),
                    Err(ForeignError::Stale)
                );
            }
            assert_eq!(read_call_v3(&process), Some(request));
            assert_eq!(
                reply_call_v3(&mut process, &good, USER),
                Ok(Applied::Resumed)
            );
            assert_eq!(process.state, ProcessState::Runnable);
            assert_eq!(process.task.context[14], 3);
            assert_eq!(
                reply_call_v3(&mut process, &good, USER),
                Err(ForeignError::Stale)
            );
        }

        #[test]
        fn a_reply_sets_only_the_registers_it_names() {
            let mut process = child();
            process.task.context[14] = 4;
            process.task.context[12] = 0x77;
            process.task.context[15] = 0x20_1002;
            process.task.context[17] = 0x202;
            let request = begin_trap_v3(&mut process, 4, [0; 6], 0x20_1000, 0x20_1002).unwrap();
            let reply = ForeignReplyV3::resume_with(&request, 22, 9, true);
            assert_eq!(
                reply_call_v3(&mut process, &reply, USER),
                Ok(Applied::Resumed)
            );
            assert_eq!(process.task.context[14], 22);
            assert_eq!(process.task.context[12], 9);
            assert_eq!(process.task.context[17], 0x203);
            assert_eq!(process.task.context[15], 0x20_1002);

            // Restart: resume at the trap instruction, registers untouched.
            let request = begin_trap_v3(&mut process, 4, [0; 6], 0x20_1000, 0x20_1002).unwrap();
            assert_eq!(request.request_id, 2);
            for outside in [0, USER.0 - 1, USER.1, 0xffff_8000_0010_0000] {
                assert_eq!(
                    reply_call_v3(
                        &mut process,
                        &ForeignReplyV3::resume_at(&request, outside),
                        USER
                    ),
                    Err(ForeignError::BadPayload)
                );
            }
            let restart = ForeignReplyV3::resume_at(&request, request.trap_pc);
            assert_eq!(
                reply_call_v3(&mut process, &restart, USER),
                Ok(Applied::Resumed)
            );
            assert_eq!(process.task.context[15], 0x20_1000);
            assert_eq!(process.task.context[14], 22);
            assert_eq!(process.task.context[17], 0x203);
        }

        #[test]
        fn end_is_the_supervisors_verdict_and_end_thread_is_refused() {
            let mut process = child();
            let request = begin_trap_v3(&mut process, 1, [0; 6], 0x1000, 0x1002).unwrap();
            let end = ForeignReplyV3::end(&request, -7);
            let before = process;
            assert_eq!(
                reply_call_v3(&mut process, &end, USER),
                Ok(Applied::End(-7))
            );
            // The caller ends the child; the reply itself changed nothing.
            assert_eq!(process, before);
            // Reserved for threads: no record with this verdict decodes, so
            // the reply call refuses it before it can reach a child.
            let thread = ForeignReplyV3 {
                verdict: VERDICT_END_THREAD,
                ..end
            };
            assert_eq!(ForeignReplyV3::from_bytes(&thread.to_bytes()), None);
            let thread = ForeignReplyV3 {
                verdict: VERDICT_END_THREAD,
                ..ForeignReplyV3::resume(&request, 0)
            };
            assert_eq!(ForeignReplyV3::from_bytes(&thread.to_bytes()), None);
        }

        #[test]
        fn request_ids_are_never_reused() {
            let mut process = child();
            process.foreign.next_request = u64::MAX - 1;
            let last = begin_trap_v3(&mut process, 1, [0; 6], 0x1000, 0x1002).unwrap();
            assert_eq!(last.request_id, u64::MAX);
            let reply = ForeignReplyV3::resume(&last, 0);
            assert_eq!(
                reply_call_v3(&mut process, &reply, USER),
                Ok(Applied::Resumed)
            );
            assert_eq!(begin_trap_v3(&mut process, 1, [0; 6], 0x1000, 0x1002), None);
            assert_eq!(process.state, ProcessState::Waiting);
            assert_eq!(read_call_v3(&process), None);
            let mut table = crate::process::ProcessTable::new();
            table.entries[3] = process;
            assert_eq!(doomed_foreign(&table), Some((3, Doom::RequestIdsExhausted)));
        }

        #[test]
        fn a_child_without_a_supervisor_is_doomed_not_resumed() {
            let mut table = crate::process::ProcessTable::new();
            let handle = supervise(&mut table);
            let request = begin_trap_v3(&mut table.entries[1], 60, [0; 6], 0x1000, 0x1002).unwrap();
            assert_eq!(doomed_foreign(&table), None);
            // Version 1's reconciliation does not touch a version 3 child.
            fail_unsupervised(&mut table);
            assert_eq!(read_call_v3(&table.entries[1]), Some(request));
            // A stopped child is left for its resume or kill.
            table.entries[0].handles.close(handle).unwrap();
            table.entries[1].stop = crate::process::StopState::Requested;
            assert_eq!(doomed_foreign(&table), None);
            table.entries[1].stop = crate::process::StopState::Active;
            assert_eq!(doomed_foreign(&table), Some((1, Doom::SupervisorLost)));
            fail_unsupervised(&mut table);
            assert_eq!(table.entries[1].state, ProcessState::Waiting);
            assert_eq!(table.entries[1].task.context[14], 0);
        }

        #[test]
        fn a_runnable_child_without_a_supervisor_is_doomed_before_it_runs() {
            let mut table = crate::process::ProcessTable::new();
            let handle = supervise(&mut table);
            // Answered and not yet run again: no request is pending.
            table.entries[1].state = ProcessState::Runnable;
            assert_eq!(doomed_foreign(&table), None);
            table.entries[0].handles.close(handle).unwrap();
            table.entries[1].stop = crate::process::StopState::Requested;
            assert_eq!(doomed_foreign(&table), None);
            table.entries[1].stop = crate::process::StopState::Active;
            assert_eq!(doomed_foreign(&table), Some((1, Doom::SupervisorLost)));
            // Version 1 keeps its separate -EIO reconciliation.
            table.entries[1].foreign.wire_version = 1;
            assert_eq!(doomed_foreign(&table), None);
        }

        #[test]
        fn a_supervisor_that_ended_is_the_same_loss() {
            let mut table = crate::process::ProcessTable::new();
            supervise(&mut table);
            begin_trap_v3(&mut table.entries[1], 1, [0; 6], 0x1000, 0x1002).unwrap();
            table.entries[0].state = ProcessState::Exited;
            assert_eq!(doomed_foreign(&table), Some((1, Doom::SupervisorLost)));
            assert_eq!(Doom::SupervisorLost.word(), "supervisor-lost");
            assert_eq!(Doom::RequestIdsExhausted.word(), "request-ids-exhausted");
        }

        #[test]
        fn supervised_calls_name_the_pending_request_of_either_version() {
            let mut process = child();
            assert!(supervised(&process));
            assert_eq!(
                supervised_thread_pointer_allowed(&process, 1),
                Err(ForeignError::Stale)
            );
            begin_trap_v3(&mut process, 1, [0; 6], 0x1000, 0x1002).unwrap();
            assert_eq!(supervised_thread_pointer_allowed(&process, 1), Ok(()));
            assert_eq!(
                supervised_thread_pointer_allowed(&process, 2),
                Err(ForeignError::Stale)
            );
            let mut v2 = child();
            v2.foreign = declared_state(0x10, 2, false).unwrap();
            let request = begin_linux_call_v2(&mut v2, 1, [0; 6]).unwrap();
            assert_eq!(parked_request_id(&v2), Some(request.request_id));
            assert_eq!(supervised_thread_pointer_allowed(&v2, 1), Ok(()));
            assert!(!supervised(&Process::EMPTY));
        }
    }
}
