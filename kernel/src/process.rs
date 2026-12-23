//! Process records, lifecycle states, and the fixed-capacity process table.
//!
//! Lifecycle: `Created` -> `Runnable` -> `Running` -> (`Waiting` ->
//! `Runnable`)* -> (`Terminating` ->) `Exited` | `Faulted` -> `Empty`.
//! Bound subtree retirement retains nonterminal metadata until its drain.
//! A `Created` entry is being
//! loaded in place and is never scheduled. A terminal entry has already
//! returned its frames; only PID, parent, and outcome remain until the parent
//! reaps it or, for kernel-owned processes, until the kernel releases it.

use crate::handle::HandleTable;
use crate::layout::{USER_STACK_BASE, USER_STACK_TOP};
use crate::memory::PAGE_SIZE;
use crate::object::{CellId, PipeId};
use crate::syscall::{
    CRASH_RECORD_BYTES, CrashRegs, MAX_MAP_PAGES, OUTCOME_BYTES, OUTCOME_PC_BYTES, Outcome,
};

mod session;
pub use session::{DrainPhase, EndCause, Identity, PendingEnd, SpawnAbort, SpawnBinding};

pub const MAX_PROCESSES: usize = absd_abi::syscall::MAX_PROCESS_SLOTS;
pub const SAVED_FRAME_WORDS: usize = 20;
/// Leaf geometry ceiling. Tables are hierarchy-owned and physically charged;
/// ordinary processes no longer share an artificial 32-leaf slot budget.
pub const MAX_USER_PAGE_TABLES: usize = crate::frame_geometry::MAX_LEAF_TABLES;
/// Parent identifier for processes started directly by the kernel.
pub const KERNEL_PARENT: u64 = 0;

/// Which decision issued a [`CreationRight`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreationKind {
    /// `fsd_enrollment::legacy_creation`: the legacy-spawn decision.
    Legacy,
    /// `fsd_enrollment::accounted_creation`: the construction decision.
    Accounted,
    /// [`KernelCreator::child_right`]: a child of the kernel itself.
    Kernel,
    /// Host tests and fixtures only (bare-parent claims).
    #[cfg(any(test, feature = "host-fixture"))]
    Fixture,
}

/// The authority to create one process (B2-F3). The only production claim,
/// [`ProcessTable::claim_created`], consumes one and checks it against the
/// live table: a user decision's right names its parent by PID and
/// incarnation, so it cannot be spent for another parent or after that
/// parent's slot is reused; a kernel right names only [`KERNEL_PARENT`].
/// Outside this crate a right comes only from `fsd_enrollment::legacy_creation`,
/// `fsd_enrollment::accounted_creation` or a held [`KernelCreator`]: every
/// constructor is crate-private.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct CreationRight {
    parent: u64,
    incarnation: u64,
    kind: CreationKind,
}
impl CreationRight {
    /// A user decision's right for the live process in `slot`.
    pub(crate) fn for_caller(table: &ProcessTable, slot: usize, kind: CreationKind) -> Self {
        let caller = &table.entries[slot];
        Self {
            parent: caller.pid,
            incarnation: caller.incarnation,
            kind,
        }
    }
    const fn kernel() -> Self {
        Self {
            parent: KERNEL_PARENT,
            incarnation: 0,
            kind: CreationKind::Kernel,
        }
    }
    pub const fn parent(&self) -> u64 {
        self.parent
    }
    pub const fn incarnation(&self) -> u64 {
        self.incarnation
    }
    pub const fn kind(&self) -> CreationKind {
        self.kind
    }
}

/// The kernel's authority to create its own children (init, the boot
/// probes, the startup actors and boot fixtures). There is one per boot:
/// [`KernelCreator::take`] hands it out once, the boot path holds it and
/// lends it to exactly the code that creates kernel children, and nothing
/// can obtain it again, so no syscall path can mint a kernel right.
#[derive(Debug)]
pub struct KernelCreator(());
static KERNEL_CREATOR_TAKEN: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
impl KernelCreator {
    /// `Some` exactly once per boot.
    pub fn take() -> Option<Self> {
        (!KERNEL_CREATOR_TAKEN.swap(true, core::sync::atomic::Ordering::AcqRel)).then_some(Self(()))
    }
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self(())
    }
    pub fn child_right(&self) -> CreationRight {
        CreationRight::kernel()
    }
}
/// SysV permits leaf functions to use 128 bytes below RSP without moving it.
pub const USER_STACK_RED_ZONE: u64 = crate::arch::USER_RED_ZONE;

/// Exclusive execution ownership. A PID identifies a process for the boot;
/// the epoch distinguishes successive CPU claims of its same table slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuClaim {
    pub cpu: u8,
    pub epoch: u64,
}

/// A stop request is not permission to reclaim. Only `Departed` means that
/// the owning CPU has abandoned the task stack, CR3, TSS.RSP0 and handler
/// references. A terminal outcome is published after the single drain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopState {
    Active,
    Requested,
    Observed,
    Departed,
}

/// Classifies the only fault eligible for stack growth and returns the page
/// to map. Growth is one page, directly below the mapped range, and
/// RSP must already be in that page or within one red zone above the fault.
pub fn stack_growth_page(
    error: u64,
    address: u64,
    user_rsp: u64,
    mapped_bottom: u64,
) -> Option<u64> {
    // Normalized translation, data read or write, user fault. Refuse every
    // other class rather than turning protection, execute, or reserved-bit
    // faults into allocations.
    let fault = crate::arch::memory_fault(error);
    if fault.class != crate::arch::FaultClass::Translation
        || !matches!(
            fault.access,
            crate::arch::Access::Read | crate::arch::Access::Write
        )
        || !fault.from_user
        || mapped_bottom <= USER_STACK_BASE
        || mapped_bottom > USER_STACK_TOP
        || !mapped_bottom.is_multiple_of(PAGE_SIZE)
    {
        return None;
    }
    let page = mapped_bottom.checked_sub(PAGE_SIZE)?;
    let fault_page = address & !(PAGE_SIZE - 1);
    if page < USER_STACK_BASE
        || fault_page != page
        || user_rsp < page
        || user_rsp > address.saturating_add(USER_STACK_RED_ZONE)
    {
        return None;
    }
    Some(page)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessState {
    Empty,
    /// Claimed a slot and PID; the loader is still building it in place.
    Created,
    Runnable,
    Running,
    /// Blocked on `wait_kind`; RT Waiting/Blocked/Exhausted is explicit in class.
    Waiting,
    /// Kernel-owned subtree retirement, not a terminal outcome or CPU fence.
    Terminating,
    /// Deferred memory-object teardown outside the bound-end continuation.
    RuntimeExitPending,
    Exited,
    Faulted,
    /// Ended by its parent's `kill` while runnable or blocked.
    Killed,
}

pub use crate::arch::{AddressSpace, FpuState, PageTableSlot};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Task {
    pub tid: u64,
    pub fpu: FpuState,
    /// Lowest address of the contiguous kernel stack; zero once released.
    pub kernel_stack_base: u64,
    pub kernel_stack_top: u64,
    pub user_stack_top: u64,
    /// Lowest currently mapped page of the reserved grow-down user stack.
    pub user_stack_bottom: u64,
    pub context: crate::arch::ExecutionContext,
    pub context_valid: bool,
    pub thread_pointer: u64,
    pub stack_growable: bool,
}

impl Task {
    pub const EMPTY: Self = Self {
        tid: 0,
        fpu: FpuState::INITIAL,
        kernel_stack_base: 0,
        kernel_stack_top: 0,
        user_stack_top: 0,
        user_stack_bottom: 0,
        context: crate::arch::EMPTY_CONTEXT,
        context_valid: false,
        thread_pointer: 0,
        stack_growable: false,
    };
}

/// Faults with crash-record capture off versus on (#231): counts only, never
/// register data. The owner's A-fallback measurement: how often a fault
/// happens where opt-in capture was not requested.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CrashCapture {
    pub off: u64,
    pub on: u64,
}

impl CrashCapture {
    pub const ZERO: Self = Self { off: 0, on: 0 };
    /// At a fault of `process`: keep `regs` only when its parent spawned it
    /// with `SPAWN_CRASH_RECORD`, and count which case this was.
    pub fn record(&mut self, process: &mut Process, regs: CrashRegs) {
        if process.crash_record {
            process.crash_regs = regs;
            self.on += 1;
        } else {
            self.off += 1;
        }
    }
}

/// A reap's record, exactly as many bytes as the waiter's call writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OutcomeRecord {
    bytes: [u8; CRASH_RECORD_BYTES],
    len: usize,
}

impl OutcomeRecord {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Process {
    pub pid: u64,
    pub parent: u64,
    /// Exact current parent, maintained at creation and adoption.
    pub parent_incarnation: u64,
    /// The consumed creation decision. Adoption changes only the parent.
    pub creation_origin: Option<CreationOrigin>,
    /// This entry's incarnation: issued when it is claimed, from a boot-wide
    /// counter that never moves back (a never-published pid may be handed
    /// back and claimed again; its incarnation never is). Zero only for an
    /// empty slot; zero is never issued.
    pub incarnation: u64,
    /// The authority trace ring's next sequence when this entry was claimed:
    /// no event of this incarnation has a lower sequence. Reported as the
    /// summary's answer floor (`authority_trace::TargetState`); zero only for
    /// an empty slot.
    pub trace_floor: u64,
    /// Boot-unique account root PID, or zero for an unbound process.
    pub bound_account: u64,
    /// The account root's incarnation (its own for the root), fixed at claim
    /// with `bound_account`; zero for an unbound process.
    pub bound_incarnation: u64,
    /// Why its bound end began: fixed with the first latched bound end
    /// (`ProcessTable::begin_bound_end`), never replaced; `None` before
    /// that and for an end outside the bound continuation.
    pub end_cause: Option<EndCause>,
    /// Exact escrow account generation. Unlike an unpublished PID, its issue
    /// is never rewound; retained pipes keep their own copy after record loss.
    pub escrow_account: Option<crate::fsd_escrow::AccountRef>,
    /// Boot-unique staged construction issue; never inherited by descendants.
    pub construction_token: u64,
    /// Reserved record capacity, present only on the account's root record.
    pub bound_limit: u8,
    pub pending_end: Option<PendingEnd>,
    pub program: usize,
    /// What the parent declared for the operator to read; never identity.
    /// Cleared with the slot (EMPTY on claim and release).
    pub display_label: absd_abi::syscall::DisplayLabel,
    pub handles: HandleTable,
    /// Runtime-manager placement fixed by startup construction, not adoption.
    pub operator_bsp_pin: bool,
    pub address_space: AddressSpace,
    #[cfg(feature = "memory-object-experiment")]
    pub runtime_return: Option<crate::runtime_memory::ReturnRegistration>,
    #[cfg(feature = "memory-object-experiment")]
    pub runtime_exit_pending: bool,
    #[cfg(feature = "memory-object-experiment")]
    pub runtime_exit_state: ProcessState,
    #[cfg(feature = "memory-object-experiment")]
    pub runtime_abort: Option<SpawnAbort>,
    /// Inline declarations belong to this exact process incarnation. They are
    /// not copied with AddressSpace or a temporary user-memory view.
    pub region_owner: Option<Identity>,
    pub region_plan: crate::regions::RegionPlan,
    pub task: Task,
    pub state: ProcessState,
    pub exit_status: i32,
    pub fault_vector: u64,
    pub fault_address: u64,
    pub fault_error: u64,
    /// The faulting instruction's address; zero unless `Faulted`. Delivered
    /// only by `wait_outcome_pc`; never observed (src/observation.rs).
    pub fault_pc: u64,
    /// The parent spawned this process with `SPAWN_CRASH_RECORD` (#231).
    /// Cleared with the slot and on adoption, so only the original parent's
    /// request ever captures.
    pub crash_record: bool,
    /// General-purpose registers at this process's fault, captured only when
    /// `crash_record`; `CrashRegs::NONE` otherwise. Delivered only by
    /// `wait_crash_record`, and only for a `Faulted` outcome (the encoder
    /// gate); never observed (src/observation.rs) or written to serial.
    pub crash_regs: CrashRegs,
    /// Record contract 1: this process's own end evidence (its `USER EXIT`,
    /// or its `USER FAULT` with its fields, PC and crash record) has been
    /// written. Set and read only by `ProcessTable::exit`/`fault`.
    pub end_recorded: bool,
    /// While `Waiting` for a child: the child PID awaited, or zero for any.
    pub wait_target: u64,
    /// While `Waiting` for a child: user address receiving the outcome.
    pub wait_record: u64,
    /// While `Waiting` for a child: the record's length, `CRASH_RECORD_BYTES`
    /// for `wait_crash_record`, `OUTCOME_PC_BYTES` for `wait_outcome_pc` and
    /// otherwise `OUTCOME_BYTES`. Cleared with `wait_record`, so a waiter
    /// never receives a longer record than its own call writes.
    pub wait_record_bytes: usize,
    /// While `Waiting` for a cell: the cell and the version already seen.
    pub wait_cell: Option<(CellId, u64)>,
    /// While `Waiting` on a pipe: which pipe.
    pub wait_pipe: Option<PipeId>,
    /// Transient bounded read-readiness set; owns no object references.
    pub wait_readable: Option<crate::readable_wait::ReadWait>,
    /// While `Waiting` on a pipe or the console: the transfer the kernel
    /// completes, against this process's memory, when it can proceed.
    pub wait_transfer: Option<TransferWait>,
    /// What a `Waiting` process is blocked on.
    pub wait_kind: WaitKind,
    /// While `Waiting`: tick at which the wait is cut short (timeout) or, for
    /// a sleep, ends.
    pub wake_at: Option<u64>,
    /// Absolute deadline of a rewound console write. Waking clears only its
    /// one-tick sleep, leaving this deadline for the resumed native trap.
    pub console_write_deadline: Option<u64>,
    pub class: crate::rt::SchedulingClass,
    /// Optional foreign ABI state; native processes carry no pending request.
    pub foreign: crate::foreign::ForeignState,
    /// `None` is the only state eligible for a new CPU claim.
    pub cpu_owner: Option<CpuClaim>,
    pub cpu_time: crate::accounting::CpuTime,
    pub claim_epoch: u64,
    pub stop: StopState,
    /// Whether `spawn` and `spawn_many_copy` are permitted. The kernel grants
    /// it to init; a child keeps it only if spawned without `SPAWN_NO_SPAWN`.
    pub may_spawn: bool,
    /// Fixed at spawn: this process may move its own runtime anonymous pages
    /// between data and code. Never inherited without an explicit request.
    pub execute_memory: bool,
    /// The parent spawned this process with `SPAWN_ACCOUNTED_ONLY`: legacy
    /// spawn and unaccounted construction are refused to it
    /// (`fsd_enrollment`). Set only by [`Process::restrict_to_accounted_spawn`]
    /// while `Created`, cleared only with the slot; it narrows, never grants.
    pub accounted_spawn_only: bool,
    /// Private v0 comparison: only trusted root construction grants this;
    /// neither ordinary spawn permission nor copied handles confer it.
    #[cfg(feature = "frame-admission-v0")]
    pub may_admit_frames: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationOrigin {
    pub kind: CreationKind,
    pub creator: Option<Identity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitKind {
    None,
    Child,
    Cell,
    Pipe,
    Console,
    Readable,
    Sleep,
    /// Kernel-owned periodic release / budget suspension, preserves registers.
    RtRelease,
    /// `nic_receive`: woken by a received frame, a disabled NIC, or its
    /// deadline (a NIC receive always has one).
    Nic,
    /// One authorized read awaiting the BSP. Its arguments belong to this
    /// wait only. Completion resolves the grant and mapping again.
    NicObservation {
        handle: u64,
        address: u64,
        query: u64,
    },
    /// A remote stop is pending; wait for departed-then-drained completion.
    StopFence,
    /// A userspace personality owns one bounded request and its exact reply.
    ForeignCall,
    /// A console write refused for serial queue room (B3) sleeps one tick;
    /// its wake writes no result, and the task resumes at the same trap with
    /// every register as it trapped, so the write is issued again.
    ConsoleWrite,
}

/// A read or write that could not proceed and is retried by the kernel,
/// against the waiter's own memory, when the object changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferWait {
    pub address: u64,
    pub length: usize,
    pub write: bool,
}

impl Process {
    pub const EMPTY: Self = Self {
        pid: 0,
        parent: KERNEL_PARENT,
        parent_incarnation: 0,
        creation_origin: None,
        incarnation: 0,
        trace_floor: 0,
        bound_account: 0,
        bound_incarnation: 0,
        end_cause: None,
        escrow_account: None,
        construction_token: 0,
        bound_limit: 0,
        pending_end: None,
        program: 0,
        display_label: absd_abi::syscall::DisplayLabel::NONE,
        handles: HandleTable::new(0),
        operator_bsp_pin: false,
        address_space: AddressSpace::EMPTY,
        #[cfg(feature = "memory-object-experiment")]
        runtime_return: None,
        #[cfg(feature = "memory-object-experiment")]
        runtime_exit_pending: false,
        #[cfg(feature = "memory-object-experiment")]
        runtime_exit_state: ProcessState::Empty,
        #[cfg(feature = "memory-object-experiment")]
        runtime_abort: None,
        region_owner: None,
        region_plan: crate::regions::RegionPlan::EMPTY,
        task: Task::EMPTY,
        state: ProcessState::Empty,
        exit_status: 0,
        fault_vector: 0,
        fault_address: 0,
        fault_error: 0,
        fault_pc: 0,
        crash_record: false,
        crash_regs: CrashRegs::NONE,
        end_recorded: false,
        wait_target: 0,
        wait_record: 0,
        wait_record_bytes: 0,
        wait_cell: None,
        wait_pipe: None,
        wait_readable: None,
        wait_transfer: None,
        wait_kind: WaitKind::None,
        wake_at: None,
        console_write_deadline: None,
        class: crate::rt::SchedulingClass::Normal,
        foreign: crate::foreign::ForeignState::NATIVE,
        cpu_owner: None,
        cpu_time: crate::accounting::CpuTime::ZERO,
        claim_epoch: 0,
        stop: StopState::Active,
        may_spawn: false,
        execute_memory: false,
        accounted_spawn_only: false,
        #[cfg(feature = "frame-admission-v0")]
        may_admit_frames: false,
    };
    /// The boot caller explicitly grants this to the designated init before
    /// activation. Common constructors, including other kernel roots, do not.
    /// There is no userspace setter or inheritance path.
    #[cfg(feature = "frame-admission-v0")]
    pub fn grant_bootstrap_frame_admission(&mut self) {
        assert_eq!(self.state, ProcessState::Created);
        assert_eq!(self.parent, KERNEL_PARENT);
        self.may_admit_frames = true;
    }
    /// This entry's incarnation identity: its boot-scoped pid with the
    /// incarnation the kernel issued at its claim.
    pub const fn identity(&self) -> Identity {
        Identity {
            pid: self.pid,
            incarnation: self.incarnation,
        }
    }
    /// The account root this entry is bound to (itself for a root), or
    /// `None` for an unbound entry.
    pub const fn bound_root(&self) -> Option<Identity> {
        if self.bound_account == 0 {
            None
        } else {
            Some(Identity {
                pid: self.bound_account,
                incarnation: self.bound_incarnation,
            })
        }
    }
    pub fn is_runnable(&self) -> bool {
        self.state == ProcessState::Runnable
            && self.cpu_owner.is_none()
            && self.stop == StopState::Active
            && self.class.eligible()
    }
    /// An ending task may still execute its bounded kernel continuation.
    /// This is an ownership check, never evidence of hardware departure.
    /// Installs immutable construction input once, before any publication.
    /// Scheduler serialization supplies the surrounding resource transaction.
    pub fn bind_regions(&mut self, identity: Identity, plan: crate::regions::RegionPlan) -> bool {
        if self.state != ProcessState::Created
            || self.pending_end.is_some()
            || self.stop != StopState::Active
            || identity.pid == 0
            || identity.incarnation == 0
            || identity.pid != self.pid
            || identity.incarnation != self.incarnation
            || self.region_owner.is_some()
        {
            return false;
        }
        self.region_owner = Some(identity);
        self.region_plan = plan;
        true
    }
    pub fn region_allows(
        &self,
        identity: Identity,
        address: u64,
        writable: bool,
        executable: bool,
    ) -> bool {
        self.region_owner == Some(identity)
            && identity.pid == self.pid
            && identity.incarnation == self.incarnation
            && matches!(
                self.state,
                ProcessState::Created
                    | ProcessState::Runnable
                    | ProcessState::Running
                    | ProcessState::Waiting
            )
            && self.pending_end.is_none()
            && self.stop == StopState::Active
            && (self.region_plan.allows(address, writable, executable)
                || ((self.execute_memory
                    || cfg!(any(absd_mutant_exec_rights, absd_mutant_exec_late_refusal)))
                    && executable
                    && !writable
                    && self.region_plan.allows_runtime_execute(address)))
    }

    /// Runtime W^X transitions are a separate authority-gated operation over
    /// already-backed anonymous pages, not a widening of image/stack/guard
    /// declarations or of the initial backing rules.
    #[cfg(feature = "executable-memory-experiment")]
    pub fn runtime_region_allows(
        &self,
        identity: Identity,
        address: u64,
        writable: bool,
        executable: bool,
    ) -> bool {
        !(writable && executable)
            && self.region_allows(identity, address, writable, false)
            && self.region_plan.regions().iter().any(|region| {
                region.kind() == crate::regions::Kind::Anonymous
                    && (region.start()..region.end()).contains(&address)
            })
    }

    pub fn has_execution_claim(&self) -> bool {
        self.cpu_owner.is_some()
            && self.stop != StopState::Departed
            && (self.state == ProcessState::Running
                || (self.state == ProcessState::Terminating && self.pending_end.is_some()))
    }
    /// No waker may copy into user memory or commit a wait result after a
    /// stop request. Check this before side effects, under serialization.
    pub fn can_wake(&self) -> bool {
        self.state == ProcessState::Waiting
            && self.cpu_owner.is_none()
            && self.stop == StopState::Active
    }
    /// `SPAWN_ACCOUNTED_ONLY`: the parent narrows its own child before the
    /// child can run. Refused (false, nothing changed) unless `Created`, so a
    /// published process, which may already have run, is never the target.
    /// There is no inverse.
    /// Validates a spawn rights word before any resource is charged. Only
    /// bit 9 is defined, and a holder must explicitly request it for the child.
    pub fn execute_memory_request(&self, rights: u64) -> Result<bool, i64> {
        if rights & !crate::syscall::RIGHT_EXECUTE_MEMORY != 0 {
            return Err(crate::syscall::ERROR_INVALID);
        }
        let requested = rights & crate::syscall::RIGHT_EXECUTE_MEMORY != 0;
        if requested && !self.execute_memory {
            return Err(crate::syscall::ERROR_RIGHTS);
        }
        Ok(requested)
    }
    /// A running caller has no blocked operation retained on its address space.
    pub fn runtime_protection_allowed(&self) -> Result<(), i64> {
        if !self.execute_memory
            && !cfg!(any(absd_mutant_exec_rights, absd_mutant_exec_late_refusal))
        {
            return Err(crate::syscall::ERROR_RIGHTS);
        }
        if self.wait_kind != WaitKind::None || self.wait_transfer.is_some() {
            return Err(crate::syscall::ERROR_AGAIN);
        }
        Ok(())
    }
    pub fn runtime_protection_request_allowed(
        &self,
        address: u64,
        pages: u64,
        _executable: bool,
    ) -> Result<(), i64> {
        self.runtime_protection_allowed()?;
        if pages == 0 || pages > MAX_MAP_PAGES || !address.is_multiple_of(PAGE_SIZE) {
            return Err(crate::syscall::ERROR_INVALID);
        }
        #[cfg(absd_mutant_exec_late_refusal)]
        if _executable {
            use core::sync::atomic::{AtomicUsize, Ordering};
            static RX_REQUESTS: AtomicUsize = AtomicUsize::new(0);
            if RX_REQUESTS.fetch_add(1, Ordering::Relaxed) != 0 {
                return Err(crate::syscall::ERROR_RIGHTS);
            }
        }
        Ok(())
    }
    /// Installs the validated choice while the child cannot run. Slot reset is
    /// the only operation that clears this authority after publication.
    pub fn set_execute_memory(&mut self, granted: bool) {
        assert_eq!(self.state, ProcessState::Created);
        self.execute_memory = granted;
    }
    #[must_use]
    pub fn restrict_to_accounted_spawn(&mut self) -> bool {
        if self.state != ProcessState::Created {
            return false;
        }
        self.accounted_spawn_only = true;
        true
    }
    /// Claim this process once, while the process table is serialized.
    pub fn claim_cpu(&mut self, cpu: u8) -> CpuClaim {
        assert_eq!(self.state, ProcessState::Runnable);
        assert!(self.cpu_owner.is_none());
        assert_eq!(self.stop, StopState::Active);
        self.claim_epoch = self
            .claim_epoch
            .checked_add(1)
            .expect("CPU claim epoch exhausted");
        let claim = CpuClaim {
            cpu,
            epoch: self.claim_epoch,
        };
        self.cpu_owner = Some(claim);
        self.state = ProcessState::Running;
        claim
    }
    /// Clear ownership only after the hardware departure predicate succeeds.
    pub fn depart_cpu(&mut self, claim: CpuClaim) {
        assert_eq!(self.cpu_owner, Some(claim));
        self.cpu_owner = None;
        if self.stop == StopState::Requested || self.stop == StopState::Observed {
            self.stop = StopState::Departed;
        }
    }
    #[cfg(feature = "memory-object-experiment")]
    pub fn defer_runtime_exit(&mut self) {
        if !self.runtime_exit_pending {
            self.runtime_exit_state = self.state;
        }
        self.runtime_exit_pending = true;
        if self.pending_end.is_none() {
            self.state = ProcessState::RuntimeExitPending;
        }
    }

    #[cfg(feature = "memory-object-experiment")]
    pub fn complete_runtime_exit(&mut self) {
        if self.runtime_exit_pending {
            self.state = if self.pending_end.is_some() {
                ProcessState::Terminating
            } else {
                self.runtime_exit_state
            };
        }
        self.runtime_exit_pending = false;
        self.runtime_exit_state = ProcessState::Empty;
    }

    pub fn assert_pending_end_bridge(&self) {
        if self.state == ProcessState::Terminating {
            assert!(self.pending_end.is_some());
        }
    }

    pub const fn is_retiring(&self) -> bool {
        matches!(
            self.state,
            ProcessState::Terminating | ProcessState::RuntimeExitPending
        )
    }

    pub const fn is_terminal(&self) -> bool {
        matches!(
            self.state,
            ProcessState::Exited | ProcessState::Faulted | ProcessState::Killed
        )
    }
    pub const fn is_live(&self) -> bool {
        matches!(
            self.state,
            ProcessState::Created
                | ProcessState::Runnable
                | ProcessState::Running
                | ProcessState::Waiting
                | ProcessState::Terminating
                | ProcessState::RuntimeExitPending
        )
    }
    /// Record contract 1: the process's one end outcome, fixed by the first
    /// end latched (a pending bound end) or else its terminal state. `None`
    /// while it has not ended.
    pub fn end_outcome(&self) -> Option<Outcome> {
        self.pending_end
            .map(|end| end.outcome)
            .or_else(|| self.outcome())
    }
    /// Record contract 1: `USER EXIT pid=N status=S` may be written for this
    /// process only when its one end outcome is `Exited(S)`.
    pub fn exit_recorded_as(&self, status: i32) -> bool {
        self.end_outcome() == Some(Outcome::Exited(status))
    }
    pub fn outcome(&self) -> Option<Outcome> {
        match self.state {
            ProcessState::Exited => Some(Outcome::Exited(self.exit_status)),
            ProcessState::Faulted => Some(Outcome::Faulted {
                vector: self.fault_vector,
                address: self.fault_address,
                error: self.fault_error,
            }),
            ProcessState::Killed => Some(Outcome::Killed),
            _ => None,
        }
    }
    /// The bytes a reap delivers to a waiter whose record is `waiter_bytes`
    /// long: `CRASH_RECORD_BYTES` (`wait_crash_record`) gets the 320-byte
    /// record with this entry's PC and crash registers, `OUTCOME_PC_BYTES`
    /// (`wait_outcome_pc`) the 40-byte record with its PC; any other length,
    /// a `wait` waiter's included, gets exactly the 32-byte record. `None`
    /// unless terminal.
    pub fn outcome_record(&self, waiter_bytes: usize) -> Option<OutcomeRecord> {
        let outcome = self.outcome()?;
        Some(if waiter_bytes == CRASH_RECORD_BYTES {
            OutcomeRecord {
                bytes: outcome.to_crash_bytes(self.fault_pc, &self.crash_regs),
                len: CRASH_RECORD_BYTES,
            }
        } else if waiter_bytes == OUTCOME_PC_BYTES {
            let mut bytes = [0; CRASH_RECORD_BYTES];
            bytes[..OUTCOME_PC_BYTES].copy_from_slice(&outcome.to_pc_bytes(self.fault_pc));
            OutcomeRecord {
                bytes,
                len: OUTCOME_PC_BYTES,
            }
        } else {
            let mut bytes = [0; CRASH_RECORD_BYTES];
            bytes[..OUTCOME_BYTES].copy_from_slice(&outcome.to_bytes());
            OutcomeRecord {
                bytes,
                len: OUTCOME_BYTES,
            }
        })
    }
    /// Blocks this entry in `wait` (`bytes` = `OUTCOME_BYTES`),
    /// `wait_outcome_pc` (`OUTCOME_PC_BYTES`) or `wait_crash_record`
    /// (`CRASH_RECORD_BYTES`) for `target` (zero: any child).
    pub fn block_for_child(&mut self, target: u64, record: u64, bytes: usize) {
        self.state = ProcessState::Waiting;
        self.wait_kind = WaitKind::Child;
        self.wait_target = target;
        self.wait_record = record;
        self.wait_record_bytes = bytes;
    }
    /// The record address and length a blocked `wait` stored, for the wake
    /// path's delivery.
    pub const fn child_wait_record(&self) -> (u64, usize) {
        (self.wait_record, self.wait_record_bytes)
    }
    /// Whether this entry is blocked in `wait` for a child.
    pub const fn is_waiting_for_child(&self) -> bool {
        matches!(self.state, ProcessState::Waiting)
            && matches!(self.stop, StopState::Active)
            && matches!(self.wait_kind, WaitKind::Child)
    }
    /// A requested stop that this entry departed for publishes `Killed`
    /// (`finish_departed_stop`). A fault it overtook is not delivered as one:
    /// its crash registers go with the fault (#231).
    pub fn end_by_departed_stop(&mut self) {
        self.clear_wait();
        self.state = ProcessState::Killed;
        self.crash_regs = CrashRegs::NONE;
    }
    /// Forgets whatever this entry was blocked on.
    pub const fn clear_wait(&mut self) {
        self.wait_target = 0;
        self.wait_record = 0;
        self.wait_record_bytes = 0;
        self.wait_cell = None;
        self.wait_pipe = None;
        self.wait_readable = None;
        self.wait_transfer = None;
        self.wait_kind = WaitKind::None;
        self.wake_at = None;
    }

    /// The result a timed-out wait's wake writes: none for a console write
    /// that resumes at its own trap (`ConsoleWrite`) or an RT release, 0 for
    /// a `sleep`, `-110` otherwise.
    pub fn timed_wake_result(&self) -> Option<i64> {
        if matches!(self.wait_kind, WaitKind::ConsoleWrite | WaitKind::RtRelease) {
            None
        } else if self.wait_kind == WaitKind::Sleep {
            Some(0)
        } else {
            Some(crate::syscall::ERROR_TIMEOUT)
        }
    }
    /// Whether a `wait` from `parent` for `target` (zero = any) covers this entry.
    pub fn is_child_of(&self, parent: u64, target: u64) -> bool {
        self.state != ProcessState::Empty
            && self.parent == parent
            && (target == 0 || self.pid == target)
    }
    /// Whether this occupied record has had its `SPAWN OK`. A construction
    /// child (still Created, or ended from Created) has not, and its PID can
    /// be rewound and given to a later, different process.
    pub fn published(&self) -> bool {
        self.state != ProcessState::Created && !self.pending_end.is_some_and(|end| end.was_created)
    }
}

pub struct ProcessTable {
    pub entries: [Process; MAX_PROCESSES],
    /// Installed only by successful trusted init construction, before activation.
    pub keyboard: Option<crate::keyboard_control::Authority>,
    next_pid: u64,
    /// The next incarnation to issue. Only `claim_admitted` moves it, and
    /// only forward: nothing hands an incarnation back.
    next_incarnation: u64,
}

/// What a user fault did to its process's outcome (`ProcessTable::fault`).
pub struct FaultRecord {
    /// This fault fixed the outcome (it was unbound and nothing ended first).
    pub fixed: bool,
    /// The outcome is this fault, so its `USER FAULT` records are written.
    pub recorded: bool,
    /// Its `USER END CAUSE` (`self`), written after the fault records, for
    /// every unbound process (a bound one gets a `BOUND END CAUSE` instead).
    pub cause: Option<crate::kernel_record::Line>,
}

/// What an exit syscall did to its process's outcome (`ProcessTable::exit`).
pub struct ExitRecord {
    /// This exit fixed the outcome (it was unbound and nothing ended first).
    pub fixed: bool,
    /// Its `USER EXIT` line, present only for an `Exited(status)` outcome.
    pub record: Option<crate::kernel_record::Line>,
    /// Its `USER END CAUSE` (`self`), written after `record`, for every
    /// unbound process (a bound one gets a `BOUND END CAUSE` instead).
    pub cause: Option<crate::kernel_record::Line>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimError {
    Full,
    PidExhausted,
    ProcessLimit,
    AccountReset,
    ParentClosing,
}

impl ProcessTable {
    /// Host fixtures keep the large static-table equivalent off test stacks.
    #[cfg(test)]
    pub(crate) fn boxed_for_test() -> std::boxed::Box<Self> {
        let mut table = std::boxed::Box::<Self>::new_uninit();
        let ptr = table.as_mut_ptr();
        // Initialize every field in place. No reference to the table is formed
        // until all entries, authority state and PID state are initialized.
        unsafe {
            let entries = core::ptr::addr_of_mut!((*ptr).entries).cast::<Process>();
            for index in 0..MAX_PROCESSES {
                entries.add(index).write(Process::EMPTY);
            }
            core::ptr::addr_of_mut!((*ptr).keyboard).write(None);
            core::ptr::addr_of_mut!((*ptr).next_pid).write(1);
            core::ptr::addr_of_mut!((*ptr).next_incarnation).write(1);
            table.assume_init()
        }
    }

    pub const fn new() -> Self {
        Self {
            entries: [Process::EMPTY; MAX_PROCESSES],
            keyboard: None,
            next_pid: 1,
            next_incarnation: 1,
        }
    }
    /// Host tests of PID reuse past a published end: the allocator itself
    /// only rewinds a never-published PID, so a successor of an exited,
    /// killed or faulted incarnation must be forced to collide.
    #[cfg(test)]
    pub(crate) fn reuse_pid_for_test(&mut self, pid: u64) {
        assert!(self.slot_of(pid).is_none(), "reuse of a present pid");
        self.next_pid = pid;
    }
    /// Reserves the next PID. Only `rewind_newest_pid` can return a number:
    /// failed construction or boot-time self-tests that leave no live handle.
    pub fn allocate_pid(&mut self) -> u64 {
        let pid = self.next_pid;
        self.next_pid += 1;
        pid
    }
    pub fn has_free_slot(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.state == ProcessState::Empty)
    }
    /// Host tests and host fixtures only: claim with a bare parent PID. The
    /// kernel binary cannot enable `host-fixture` (main.rs refuses it) and
    /// claims only through [`ProcessTable::claim_created`].
    #[cfg(any(test, feature = "host-fixture"))]
    pub fn claim_with_binding(
        &mut self,
        parent: u64,
        program: usize,
        max_pid: u64,
        binding: SpawnBinding,
    ) -> Result<usize, ClaimError> {
        let right = CreationRight {
            parent,
            incarnation: 0,
            kind: CreationKind::Fixture,
        };
        self.claim_created(right, program, max_pid, binding)
    }
    /// Claims the first empty slot for a new `Created` process with a fresh
    /// PID and returns its index; the caller fills the entry in place.
    #[cfg(any(test, feature = "host-fixture"))]
    pub fn claim(&mut self, parent: u64, program: usize) -> Option<usize> {
        self.claim_with_max_pid(parent, program, u64::MAX - 1).ok()
    }
    /// Claims a slot only when the next PID is representable by its consumer.
    /// A full table is reported before PID exhaustion because no PID would be
    /// consumed in that case. Either refusal leaves both table and PID state
    /// unchanged.
    #[cfg(any(test, feature = "host-fixture"))]
    pub fn claim_with_max_pid(
        &mut self,
        parent: u64,
        program: usize,
        max_pid: u64,
    ) -> Result<usize, ClaimError> {
        self.claim_with_binding(parent, program, max_pid, SpawnBinding::Inherit)
    }

    /// Account admission has already succeeded; claim before allocating any
    /// frames or copied references. Only the account admission path calls this.
    fn claim_admitted(
        &mut self,
        parent: u64,
        program: usize,
        max_pid: u64,
    ) -> Result<usize, ClaimError> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.state == ProcessState::Empty)
            .ok_or(ClaimError::Full)?;
        if self.next_pid > max_pid || self.next_incarnation == u64::MAX {
            return Err(ClaimError::PidExhausted);
        }
        let pid = self.allocate_pid();
        let incarnation = self.next_incarnation;
        if !cfg!(absd_mutant_trace_reissue_incarnation) {
            self.next_incarnation += 1;
        }
        let entry = &mut self.entries[index];
        *entry = Process::EMPTY;
        entry.pid = pid;
        entry.incarnation = incarnation;
        if !cfg!(absd_mutant_trace_floor_unset) {
            entry.trace_floor = crate::authority_trace::next_sequence();
        }
        entry.parent = parent;
        entry.program = program;
        entry.handles.reset(pid);
        entry.state = ProcessState::Created;
        Ok(index)
    }
    /// The first process holds the grant from boot so every later holder has
    /// an unbroken chain of explicit parent requests.
    pub fn grant_bootstrap_execute_memory(&mut self, index: usize) {
        assert_eq!(self.entries[index].parent, KERNEL_PARENT);
        self.entries[index].set_execute_memory(true);
    }
    /// Trusted boot registration, never called by generic root construction.
    /// The owner is the exact successful root PID before its first activation.
    pub fn register_keyboard_init(&mut self, pid: u64) {
        assert!(self.keyboard.is_none(), "keyboard init already registered");
        let p = &self.entries[self.slot_of(pid).expect("constructed init")];
        assert_eq!(p.state, ProcessState::Created);
        assert_eq!(p.parent, KERNEL_PARENT);
        self.keyboard = Some(crate::keyboard_control::Authority::new(pid));
    }
    /// Begin scheduler rollback before any Created child's handle/resource drain.
    pub fn begin_created_abort(&mut self, pid: u64) -> usize {
        let index = self.slot_of(pid).expect("abort unknown spawn");
        assert_eq!(
            self.entries[index].state,
            ProcessState::Created,
            "abort outside Created"
        );
        self.retire_keyboard_process(pid);
        index
    }
    /// Retire eligibility before teardown, even when no READ ever existed.
    /// Also used before scheduler drains, whose object releases may scan waits.
    pub fn retire_keyboard_process(&mut self, pid: u64) {
        if let Some(keyboard) = &mut self.keyboard {
            keyboard.process_exit(pid);
        }
    }
    /// Releases a slot, discarding retained terminal metadata.
    pub fn release(&mut self, index: usize) {
        assert!(
            !self.entries[index].is_retiring(),
            "release of closing process"
        );
        self.assert_bound_release(index);
        assert!(
            self.entries[index].cpu_owner.is_none(),
            "release of CPU-owned process"
        );
        assert!(
            !matches!(
                self.entries[index].stop,
                StopState::Requested | StopState::Observed
            ),
            "release before remote departure"
        );
        self.retire_keyboard_process(self.entries[index].pid);
        self.entries[index] = Process::EMPTY;
    }
    /// Record contract 1: an unbound exit fixes the outcome only if no end is
    /// latched yet. Returns whether this call fixed it.
    pub fn latch_exit(&mut self, index: usize, status: i32) -> bool {
        let entry = &mut self.entries[index];
        if entry.end_outcome().is_some() {
            return false;
        }
        entry.exit_status = status;
        entry.state = ProcessState::Exited;
        true
    }
    /// Record contract 1, the exit syscall's whole effect on the outcome, in
    /// one table operation that does not rely on the kernel lock: it fixes
    /// `exited` only when no end is latched (`fixed`), and writes its
    /// `USER EXIT` only when the current outcome is `Exited(status)` and this
    /// process's end evidence has not been written. A kill or fault latched
    /// first, at any point before this call, keeps its outcome and fields and
    /// gets no `USER EXIT`. A bound exit latches through `begin_bound_end`
    /// first and so is never `fixed` here.
    pub fn exit(&mut self, index: usize, status: i32) -> ExitRecord {
        let entry = &mut self.entries[index];
        let fixed = entry.end_outcome().is_none();
        if fixed {
            entry.exit_status = status;
            entry.state = ProcessState::Exited;
        }
        let due = !entry.end_recorded && entry.end_outcome() == Some(Outcome::Exited(status));
        if due {
            entry.end_recorded = true;
        }
        let unbound = due && entry.bound_account == 0;
        ExitRecord {
            fixed,
            record: due.then(|| crate::kernel_record::user_exit(entry.pid, status)),
            cause: unbound
                .then(|| crate::kernel_record::user_end_cause(entry.identity(), EndCause::Own)),
        }
    }
    /// Record contract 1 (U3), the fault path's whole effect on the outcome,
    /// in one table operation that does not rely on the kernel lock: an
    /// unbound fault fixes `faulted` only when no end is latched (`fixed`);
    /// the fault's evidence (its fields here, and the caller's PC, crash
    /// record and records) is due only when the current outcome is exactly
    /// this fault and this process's end evidence has not been written. A
    /// kill, exit or earlier fault latched first, at any point before this
    /// call, keeps its outcome and fields; nothing is written and nothing
    /// panics. A bound fault latches through `begin_bound_end` first.
    pub fn fault(&mut self, index: usize, vector: u64, address: u64, error: u64) -> FaultRecord {
        let outcome = Outcome::Faulted {
            vector,
            address,
            error,
        };
        let entry = &mut self.entries[index];
        let fixed = entry.end_outcome().is_none();
        if fixed {
            entry.state = ProcessState::Faulted;
            entry.fault_vector = vector;
            entry.fault_address = address;
            entry.fault_error = error;
        }
        let recorded = !entry.end_recorded && entry.end_outcome() == Some(outcome);
        if recorded {
            entry.end_recorded = true;
            entry.fault_vector = vector;
            entry.fault_address = address;
            entry.fault_error = error;
        }
        let unbound = recorded && entry.bound_account == 0;
        FaultRecord {
            fixed,
            recorded,
            cause: unbound
                .then(|| crate::kernel_record::user_end_cause(entry.identity(), EndCause::Own)),
        }
    }
    /// A child's spawn record follows its parent's `SPAWN OK` (record
    /// contract 3): the parent has published, or is not in the table (the
    /// kernel, or a parent already reaped after it ran).
    pub fn parent_published(&self, index: usize) -> bool {
        self.slot_of(self.entries[index].parent)
            .is_none_or(|parent| self.entries[parent].published())
    }
    /// #231: ends a construction refusal with its one `SPAWN ABORTED` record.
    /// Its handle entries were never retained (a spawn retains references only
    /// after it succeeds), so they are discarded, not released, exactly as
    /// `unclaim` would; `record` then sees the emptied entry, before the claim
    /// is given back.
    pub fn refuse_construction(&mut self, index: usize, record: impl FnOnce(&Process)) {
        assert_eq!(
            self.entries[index].state,
            ProcessState::Created,
            "refusal outside Created"
        );
        assert!(
            self.parent_published(index),
            "SPAWN ABORTED before its parent's SPAWN OK"
        );
        while self.entries[index].handles.take_any().is_some() {}
        record(&self.entries[index]);
        self.unclaim(index);
    }
    /// Undoes a `claim` whose load failed before the process ever ran. The
    /// PID is given back when it is still the newest, so a refused spawn
    /// leaves no trace in the numbering either.
    pub fn unclaim(&mut self, index: usize) {
        let pid = self.entries[index].pid;
        if self.entries[index].state == ProcessState::Created {
            self.release(index);
            self.rewind_newest_pid(pid);
        } else {
            self.release(index);
        }
    }
    /// Gives back `pid` if it is the newest and no longer in the table, so
    /// a process that left no trace does not consume a number either.
    pub fn rewind_newest_pid(&mut self, pid: u64) -> bool {
        if pid + 1 == self.next_pid && self.slot_of(pid).is_none() {
            self.retire_keyboard_process(pid);
            self.next_pid -= 1;
            true
        } else {
            false
        }
    }
    /// `SPAWN_ACCOUNTED_ONLY` at the spawn call's narrowing site: narrows the
    /// child `pid` that call just created. False (nothing changed) when no
    /// live slot holds `pid` or it is no longer `Created`; the caller then
    /// discards the child unpublished.
    #[must_use]
    pub fn restrict_created_child(&mut self, pid: u64) -> bool {
        self.slot_of(pid)
            .is_some_and(|index| self.entries[index].restrict_to_accounted_spawn())
    }
    pub fn slot_of(&self, pid: u64) -> Option<usize> {
        if pid == 0 {
            return None;
        }
        self.entries
            .iter()
            .position(|entry| entry.state != ProcessState::Empty && entry.pid == pid)
    }
    pub fn first_runnable(&self) -> Option<usize> {
        self.next_runnable_after(MAX_PROCESSES - 1)
    }
    pub fn next_runnable_after(&self, current: usize) -> Option<usize> {
        self.next_runnable_after_if(current, |_, _| true)
    }
    /// Preserve priority/round-robin policy while applying an execution
    /// eligibility constraint (e.g. a qualification CPU placement).
    pub fn next_runnable_after_if(
        &self,
        current: usize,
        eligible: impl Fn(usize, &Process) -> bool,
    ) -> Option<usize> {
        let priority = self
            .entries
            .iter()
            .enumerate()
            .filter(|(i, entry)| entry.is_runnable() && eligible(*i, entry))
            .map(|(_, entry)| entry.class.priority())
            .max()?;
        (1..=MAX_PROCESSES)
            .map(|offset| (current + offset) % MAX_PROCESSES)
            .find(|&index| {
                self.entries[index].is_runnable()
                    && eligible(index, &self.entries[index])
                    && self.entries[index].class.priority() == priority
            })
    }
    pub fn live_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.is_live()).count()
    }
    pub fn occupied_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.state != ProcessState::Empty)
            .count()
    }
    /// First terminal, unreaped child matching a `wait` from `parent`.
    pub fn terminal_child(&self, parent: u64, target: u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.is_child_of(parent, target) && entry.is_terminal())
    }
    pub fn has_child(&self, parent: u64, target: u64) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.is_child_of(parent, target))
    }

    /// Adopts every child of `exiting_pid` into a live userspace init. `None`
    /// selects the kernel fallback because PID 1 is the exiting process,
    /// absent, or already terminal; `Some` reports the number adopted.
    pub fn reparent_children_to_live_init(&mut self, exiting_pid: u64) -> Option<usize> {
        if exiting_pid == 1 {
            return None;
        }
        let init = self.slot_of(1)?;
        if !self.entries[init].is_live() || self.entries[init].is_retiring() {
            return None;
        }
        let init_incarnation = self.entries[init].incarnation;
        let mut adopted = 0;
        for child in &mut self.entries {
            if child.state != ProcessState::Empty
                && child.parent == exiting_pid
                && child.bound_account == 0
            {
                child.parent = 1;
                child.parent_incarnation = init_incarnation;
                // Crash registers go only to the original parent (#231).
                child.crash_record = false;
                child.crash_regs = CrashRegs::NONE;
                adopted += 1;
            }
        }
        Some(adopted)
    }
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "process/session_tests.rs"]
mod session_tests;

#[cfg(test)]
#[path = "process/session_lifecycle_tests.rs"]
mod session_lifecycle_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn device_observation_waits_for_departure_and_timeout_discards_arguments() {
        let mut p = Process {
            state: ProcessState::Runnable,
            ..Process::EMPTY
        };
        let claim = p.claim_cpu(1);
        p.wait_kind = WaitKind::NicObservation {
            handle: 5,
            address: 0x1000,
            query: 512,
        };
        p.wake_at = Some(101);
        p.state = ProcessState::Waiting;
        assert!(!p.can_wake());
        p.depart_cpu(claim);
        assert!(p.can_wake());
        assert_eq!(p.timed_wake_result(), Some(crate::syscall::ERROR_TIMEOUT));
        p.clear_wait();
        assert_eq!(p.wait_kind, WaitKind::None);
        assert!(p.wake_at.is_none());
    }

    #[test]
    fn stopped_waiter_never_enters_any_wake_path() {
        // The shared predicate gates every waker before user copy, wait
        // clearing, context mutation, or Runnable publication. Exercise each
        // supported continuation, including both pipe directions (whose
        // direction lives in TransferWait rather than WaitKind).
        let kinds = [
            WaitKind::Child,
            WaitKind::Cell,
            WaitKind::Pipe,
            WaitKind::Console,
            WaitKind::Readable,
            WaitKind::Sleep,
            WaitKind::RtRelease,
            WaitKind::Nic,
            WaitKind::NicObservation {
                handle: 1,
                address: 0x1000,
                query: 256,
            },
            WaitKind::StopFence,
            WaitKind::ForeignCall,
            WaitKind::ConsoleWrite,
        ];
        for kind in kinds {
            for direction in [false, true] {
                let mut entry = Process {
                    state: ProcessState::Waiting,
                    wait_kind: kind,
                    wait_transfer: (kind == WaitKind::Pipe).then_some(TransferWait {
                        address: 0x1000,
                        length: 1,
                        write: direction,
                    }),
                    ..Process::EMPTY
                };
                assert!(entry.can_wake(), "active {kind:?} must be serviceable");
                for stop in [
                    StopState::Requested,
                    StopState::Observed,
                    StopState::Departed,
                ] {
                    entry.stop = stop;
                    assert!(!entry.can_wake(), "{kind:?} woke after {stop:?}");
                }
            }
        }
    }
    fn process(pid: u64, parent: u64, state: ProcessState) -> Process {
        Process {
            pid,
            parent,
            state,
            ..Process::EMPTY
        }
    }
    fn insert(table: &mut ProcessTable, process: Process) -> Option<usize> {
        let index = table.claim(process.parent, process.program)?;
        let pid = table.entries[index].pid;
        table.entries[index] = Process { pid, ..process };
        Some(index)
    }
    #[cfg(feature = "memory-object-experiment")]
    #[test]
    fn deferred_runtime_teardown_restores_the_exact_original_state() {
        for state in [
            ProcessState::Exited,
            ProcessState::Faulted,
            ProcessState::Killed,
            ProcessState::Created,
            ProcessState::Terminating,
        ] {
            let mut process = Process {
                state,
                exit_status: 42,
                fault_vector: 14,
                fault_address: 0x1234,
                fault_error: 7,
                ..Process::EMPTY
            };
            let original = process;
            process.defer_runtime_exit();
            assert_eq!(process.state, ProcessState::RuntimeExitPending);
            assert!(process.runtime_exit_pending);
            process.defer_runtime_exit();
            process.complete_runtime_exit();
            assert_eq!(process.state, original.state);
            assert_eq!(process.outcome(), original.outcome());
            assert!(!process.runtime_exit_pending);
        }
    }

    #[test]
    fn display_label_does_not_survive_slot_reuse() {
        let mut raw = [0u8; absd_abi::syscall::SPAWN_DISPLAY_LABEL_RECORD_BYTES];
        raw[..8].copy_from_slice(&4u64.to_le_bytes());
        raw[8..12].copy_from_slice(b"make");
        let label = absd_abi::syscall::DisplayLabel::parse(&raw).unwrap();
        let mut table = ProcessTable::new();
        for undo in [ProcessTable::release, ProcessTable::unclaim] {
            let index = table.claim(0, 3).unwrap();
            assert_eq!(
                table.entries[index].display_label,
                absd_abi::syscall::DisplayLabel::NONE
            );
            table.entries[index].display_label = label;
            undo(&mut table, index);
            assert_eq!(
                table.entries[index].display_label,
                absd_abi::syscall::DisplayLabel::NONE
            );
            let again = table.claim(0, 4).unwrap();
            assert_eq!(again, index);
            assert_eq!(
                table.entries[again].display_label,
                absd_abi::syscall::DisplayLabel::NONE
            );
            table.release(again);
        }
    }
    #[test]
    fn slots_are_reused_but_pids_are_not() {
        let mut table = ProcessTable::new();
        let a = table.claim(0, 3).unwrap();
        assert_eq!(a, 0);
        assert_eq!(table.entries[a].pid, 1);
        assert_eq!(table.entries[a].program, 3);
        assert_eq!(table.entries[a].state, ProcessState::Created);
        assert_eq!(table.first_runnable(), None);
        assert!(table.entries[a].is_live());
        table.entries[a].state = ProcessState::Exited;
        table.release(a);
        let b = table.claim(0, 0).unwrap();
        assert_eq!((table.entries[b].pid, b), (2, 0));
        assert_eq!(table.slot_of(1), None);
        assert_eq!(table.slot_of(2), Some(0));
        assert_eq!(table.slot_of(0), None);
    }
    #[test]
    fn unclaim_gives_back_the_newest_pid_only() {
        let mut table = ProcessTable::new();
        let a = table.claim(0, 0).unwrap();
        table.unclaim(a);
        let b = table.claim(0, 0).unwrap();
        assert_eq!(table.entries[b].pid, 1);
        table.entries[b].state = ProcessState::Runnable;
        let c = table.claim(0, 0).unwrap();
        assert_eq!(table.entries[c].pid, 2);
        table.unclaim(b);
        assert_eq!(table.entries[b].state, ProcessState::Empty);
        let d = table.claim(0, 0).unwrap();
        assert_eq!(table.entries[d].pid, 3);
    }

    /// #231: a construction refusal records once, on an entry whose handles
    /// are gone but whose pid/parent/program are still readable, and only then
    /// gives the claim (and the newest pid) back.
    #[test]
    fn a_construction_refusal_records_once_after_its_handles_are_gone() {
        use crate::handle::Object;
        let mut table = ProcessTable::new();
        let parent = table.claim(0, 0).unwrap();
        table.entries[parent].state = ProcessState::Runnable;
        let parent_pid = table.entries[parent].pid;
        let child = table.claim(parent_pid, 7).unwrap();
        let child_pid = table.entries[child].pid;
        for object in [
            Object::Console,
            Object::Machine,
            Object::Pipe(PipeId::for_tests(3)),
        ] {
            table.entries[child].handles.insert(object, 1).unwrap();
        }
        let mut records = std::vec::Vec::new();
        table.refuse_construction(child, |entry| {
            assert_eq!(entry.handles.live_count(), 0);
            assert_eq!(entry.state, ProcessState::Created);
            records.push((entry.pid, entry.parent, entry.program));
        });
        assert_eq!(records, [(child_pid, parent_pid, 7)]);
        assert_eq!(table.entries[child].state, ProcessState::Empty);
        let again = table.claim(parent_pid, 0).unwrap();
        assert_eq!(table.entries[again].pid, child_pid);
    }

    #[test]
    #[should_panic(expected = "refusal outside Created")]
    fn a_published_process_is_never_refused() {
        let mut table = ProcessTable::new();
        let index = table.claim(0, 0).unwrap();
        table.entries[index].state = ProcessState::Runnable;
        table.refuse_construction(index, |_| {});
    }

    #[test]
    fn table_is_bounded_and_reports_occupancy() {
        let mut table = ProcessTable::new();
        for _ in 0..MAX_PROCESSES {
            assert!(table.claim(1, 0).is_some());
        }
        assert!(!table.has_free_slot());
        assert!(table.claim(1, 0).is_none());
        table.entries[3].state = ProcessState::Faulted;
        assert_eq!(table.live_count(), MAX_PROCESSES - 1);
        assert_eq!(table.occupied_count(), MAX_PROCESSES);
        table.release(3);
        assert!(table.has_free_slot());
        assert_eq!(table.occupied_count(), MAX_PROCESSES - 1);
    }
    #[test]
    fn full_table_and_pid_exhaustion_are_distinct_and_nonmutating() {
        let mut table = ProcessTable::new();
        for _ in 0..MAX_PROCESSES {
            table.claim(1, 0).unwrap();
        }

        let next_pid = table.next_pid;
        assert_eq!(table.claim_with_max_pid(1, 0, 0), Err(ClaimError::Full));
        assert_eq!(table.next_pid, next_pid);
        assert_eq!(table.occupied_count(), MAX_PROCESSES);

        table.release(3);
        let occupancy = table.occupied_count();
        assert_eq!(
            table.claim_with_max_pid(1, 0, next_pid - 1),
            Err(ClaimError::PidExhausted)
        );
        assert_eq!(table.next_pid, next_pid);
        assert_eq!(table.occupied_count(), occupancy);
        assert_eq!(table.entries[3], Process::EMPTY);

        let index = table.claim_with_max_pid(1, 0, next_pid).unwrap();
        assert_eq!(index, 3);
        assert_eq!(table.entries[index].pid, next_pid);
    }
    #[test]
    fn round_robin_skips_terminal_waiting_and_empty_slots() {
        let mut table = ProcessTable::new();
        insert(&mut table, process(1, 0, ProcessState::Waiting));
        insert(&mut table, process(2, 1, ProcessState::Runnable));
        insert(&mut table, process(3, 1, ProcessState::Runnable));
        insert(&mut table, process(4, 1, ProcessState::Runnable));
        table.entries[1].state = ProcessState::Exited;
        assert_eq!(table.first_runnable(), Some(2));
        assert_eq!(table.next_runnable_after(2), Some(3));
        assert_eq!(table.next_runnable_after(3), Some(2));
        table.entries[3].state = ProcessState::Faulted;
        assert_eq!(table.next_runnable_after(2), Some(2));
        table.entries[2].state = ProcessState::Running;
        assert_eq!(table.next_runnable_after(2), None);
    }

    #[test]
    fn stack_growth_accepts_data_access_only_with_adjacency_and_rsp_proximity() {
        let bottom = USER_STACK_TOP - 2 * PAGE_SIZE;
        let page = bottom - PAGE_SIZE;
        for error in [0x4, 0x6] {
            assert_eq!(
                stack_growth_page(error, page + 32, page + 32, bottom),
                Some(page)
            );
            // A leaf may touch the red zone just below an RSP still in the
            // mapped page.
            assert_eq!(
                stack_growth_page(error, bottom - 8, bottom + 64, bottom),
                Some(page)
            );
            assert_eq!(
                stack_growth_page(error, page - PAGE_SIZE, page, bottom),
                None
            );
            assert_eq!(stack_growth_page(error, page, bottom + 129, bottom), None);
            assert_eq!(stack_growth_page(error, page, page - 1, bottom), None);
            assert_eq!(
                stack_growth_page(error, USER_STACK_BASE - 1, USER_STACK_BASE, USER_STACK_BASE),
                None
            );
        }
        // Present/protection, execute, reserved-bit and supervisor faults are
        // never demand-stack growth, whichever data access was attempted.
        for error in [0x0, 0x2, 0x5, 0x7, 0x14, 0x16, 0x24, 0x26] {
            assert_eq!(stack_growth_page(error, page, page, bottom), None);
        }
    }
    #[test]
    fn wait_matching_respects_parentage_and_terminal_state() {
        let mut table = ProcessTable::new();
        insert(&mut table, process(1, 0, ProcessState::Running));
        insert(&mut table, process(2, 1, ProcessState::Runnable));
        insert(&mut table, process(3, 1, ProcessState::Runnable));
        insert(&mut table, process(4, 2, ProcessState::Runnable));
        table.entries[2].state = ProcessState::Exited;
        table.entries[3].state = ProcessState::Faulted;
        assert!(table.has_child(1, 2));
        assert!(!table.has_child(1, 4));
        assert!(!table.has_child(2, 1));
        assert_eq!(table.terminal_child(1, 0), Some(2));
        assert_eq!(table.terminal_child(1, 2), None);
        assert_eq!(table.terminal_child(2, 0), Some(3));
        assert_eq!(
            table.entries[3].outcome(),
            Some(Outcome::Faulted {
                vector: 0,
                address: 0,
                error: 0
            })
        );
        assert_eq!(table.entries[1].outcome(), None);
    }

    #[test]
    fn a_waiters_record_length_is_cleared_with_its_record() {
        let mut waiter = Process::EMPTY;
        waiter.wait_record = 0x1000;
        waiter.wait_record_bytes = absd_abi::syscall::OUTCOME_PC_BYTES;
        waiter.clear_wait();
        assert_eq!((waiter.wait_record, waiter.wait_record_bytes), (0, 0));
        assert_eq!(Process::EMPTY.fault_pc, 0);
    }

    /// What `deliver_outcome` writes: exactly `outcome_record(len)`, into a
    /// guarded user buffer (copy_to_user copies the slice it is given).
    fn delivered(child: &Process, waiter_bytes: usize) -> [u8; 48] {
        let mut user = [0xa5u8; 48];
        let record = child.outcome_record(waiter_bytes).unwrap();
        user[..record.as_bytes().len()].copy_from_slice(record.as_bytes());
        user
    }

    fn faulted_child() -> Process {
        let mut child = process(5, 1, ProcessState::Faulted);
        (child.fault_vector, child.fault_address, child.fault_error) = (14, 0x100_0000_0010, 6);
        child.fault_pc = 0x80_0040_1a2b;
        child
    }

    #[test]
    fn a_legacy_waiter_is_never_written_past_32_bytes_on_either_path() {
        let child = faulted_child();
        let words = child.outcome().unwrap().to_bytes();
        // Immediate path: syscall_wait passes its own length.
        let user = delivered(&child, OUTCOME_BYTES);
        assert_eq!(&user[..32], &words);
        assert_eq!(&user[32..], &[0xa5; 16]);
        // Blocked path: the length stored when it blocked, read at the wake.
        let mut waiter = process(1, 0, ProcessState::Running);
        waiter.block_for_child(5, 0x2000, OUTCOME_BYTES);
        assert!(waiter.is_waiting_for_child());
        let (record, bytes) = waiter.child_wait_record();
        assert_eq!(record, 0x2000);
        let user = delivered(&child, bytes);
        assert_eq!(&user[32..], &[0xa5; 16]);
        // A cleared or never-set length is the legacy record, not the longer one.
        waiter.clear_wait();
        assert_eq!(waiter.child_wait_record(), (0, 0));
        assert_eq!(&delivered(&child, 0)[32..], &[0xa5; 16]);
        assert_eq!(&delivered(&child, 39)[32..], &[0xa5; 16]);
    }

    #[test]
    fn a_pc_waiter_gets_40_bytes_on_either_path_and_the_pc_only_of_a_fault() {
        let child = faulted_child();
        let words = child.outcome().unwrap().to_bytes();
        for blocked in [false, true] {
            let bytes = if blocked {
                let mut waiter = process(1, 0, ProcessState::Running);
                waiter.block_for_child(0, 0x2000, OUTCOME_PC_BYTES);
                waiter.child_wait_record().1
            } else {
                OUTCOME_PC_BYTES
            };
            let user = delivered(&child, bytes);
            assert_eq!(&user[..32], &words);
            assert_eq!(&user[32..40], &0x80_0040_1a2bu64.to_le_bytes());
            assert_eq!(&user[40..], &[0xa5; 8]);
        }
        // A stale PC on an entry that did not fault is never delivered.
        for state in [ProcessState::Exited, ProcessState::Killed] {
            let mut ended = faulted_child();
            ended.state = state;
            let user = delivered(&ended, OUTCOME_PC_BYTES);
            assert_eq!(&user[32..40], &[0; 8]);
            assert_eq!(&user[40..], &[0xa5; 8]);
        }
        let mut live = faulted_child();
        live.state = ProcessState::Running;
        assert_eq!(live.outcome_record(OUTCOME_PC_BYTES), None);
    }

    fn crash_regs() -> CrashRegs {
        let words: [u64; absd_abi::syscall::CRASH_REGS_X86_64_WORDS] =
            core::array::from_fn(|i| 0x5e00_0000_0000_0000 | i as u64);
        CrashRegs::new(absd_abi::syscall::CRASH_ARCH_X86_64, &words).unwrap()
    }

    fn crash_child() -> Process {
        let mut child = faulted_child();
        child.crash_record = true;
        child.crash_regs = crash_regs();
        child
    }

    /// `delivered`, with room for the crash record and its guard.
    fn delivered_long(child: &Process, waiter_bytes: usize) -> [u8; CRASH_RECORD_BYTES + 16] {
        let mut user = [0xa5u8; CRASH_RECORD_BYTES + 16];
        let record = child.outcome_record(waiter_bytes).unwrap();
        user[..record.as_bytes().len()].copy_from_slice(record.as_bytes());
        user
    }

    #[test]
    fn a_crash_waiter_gets_320_bytes_on_either_path_and_registers_only_of_a_fault() {
        let child = crash_child();
        let pc_record = child.outcome().unwrap().to_pc_bytes(child.fault_pc);
        for blocked in [false, true] {
            let bytes = if blocked {
                let mut waiter = process(1, 0, ProcessState::Running);
                waiter.block_for_child(0, 0x2000, CRASH_RECORD_BYTES);
                waiter.child_wait_record().1
            } else {
                CRASH_RECORD_BYTES
            };
            let user = delivered_long(&child, bytes);
            assert_eq!(&user[..OUTCOME_PC_BYTES], &pc_record);
            assert_eq!(&user[40..48], &child.crash_regs.header().to_le_bytes());
            for (index, word) in child.crash_regs.registers().iter().enumerate() {
                let at = 48 + index * 8;
                assert_eq!(&user[at..at + 8], &word.to_le_bytes());
            }
            assert!(
                user[48 + 20 * 8..CRASH_RECORD_BYTES]
                    .iter()
                    .all(|&b| b == 0)
            );
            assert_eq!(&user[CRASH_RECORD_BYTES..], &[0xa5; 16]);
        }
        // Shorter waiters, blocked or immediate, get exactly their own record.
        for (bytes, end) in [
            (OUTCOME_BYTES, 32),
            (OUTCOME_PC_BYTES, 40),
            (0, 32),
            (319, 32),
        ] {
            let user = delivered_long(&child, bytes);
            assert!(user[end..].iter().all(|&b| b == 0xa5), "length {bytes}");
        }
        // The encoder gate: registers held by a slot whose outcome is not a
        // fault (a stop overtaking the fault, say) are never delivered.
        for state in [ProcessState::Exited, ProcessState::Killed] {
            let mut ended = crash_child();
            ended.state = state;
            let user = delivered_long(&ended, CRASH_RECORD_BYTES);
            assert!(
                user[OUTCOME_BYTES..CRASH_RECORD_BYTES]
                    .iter()
                    .all(|&b| b == 0)
            );
        }
        // A fault without a capture: the PC record, then a zero section.
        let user = delivered_long(&faulted_child(), CRASH_RECORD_BYTES);
        assert_eq!(&user[..OUTCOME_PC_BYTES], &pc_record);
        assert!(
            user[OUTCOME_PC_BYTES..CRASH_RECORD_BYTES]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn crash_registers_do_not_survive_slot_reuse() {
        let empty = core::hint::black_box(Process::EMPTY);
        assert!(!empty.crash_record);
        assert!(empty.crash_regs.is_none());
        let mut table = ProcessTable::boxed_for_test();
        for undo in [ProcessTable::release, ProcessTable::unclaim] {
            let index = table.claim(0, 3).unwrap();
            table.entries[index].crash_record = true;
            table.entries[index].crash_regs = crash_regs();
            undo(&mut table, index);
            // Release itself clears the slot ...
            assert!(!table.entries[index].crash_record);
            assert!(table.entries[index].crash_regs.is_none());
            // ... and a claim clears whatever an Empty slot still holds.
            table.entries[index].crash_record = true;
            table.entries[index].crash_regs = crash_regs();
            let again = table.claim(0, 4).unwrap();
            assert_eq!(again, index);
            assert!(!table.entries[again].crash_record);
            assert!(table.entries[again].crash_regs.is_none());
            table.release(again);
        }
    }

    #[test]
    fn a_fault_counts_capture_off_or_on_and_keeps_registers_only_when_on() {
        let mut counts = CrashCapture::ZERO;
        let mut plain = faulted_child();
        counts.record(&mut plain, crash_regs());
        assert_eq!(counts, CrashCapture { off: 1, on: 0 });
        assert!(plain.crash_regs.is_none(), "captured without the flag");
        let mut opted = faulted_child();
        opted.crash_record = true;
        counts.record(&mut opted, crash_regs());
        assert_eq!(counts, CrashCapture { off: 1, on: 1 });
        assert_eq!(opted.crash_regs, crash_regs());
    }

    #[test]
    fn a_stop_that_overtakes_a_fault_clears_the_slots_registers() {
        let mut child = crash_child();
        child.wait_record = 0x2000;
        child.end_by_departed_stop();
        assert_eq!(child.state, ProcessState::Killed);
        assert!(
            child.crash_regs.is_none(),
            "registers survived a stop over the fault"
        );
        assert_eq!(child.wait_record, 0);
        let user = delivered_long(&child, CRASH_RECORD_BYTES);
        assert_eq!(&user[..OUTCOME_BYTES], &Outcome::Killed.to_bytes());
        assert!(
            user[OUTCOME_BYTES..CRASH_RECORD_BYTES]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn adoption_drops_the_crash_record_of_live_and_terminal_orphans() {
        let mut table = ProcessTable::boxed_for_test();
        insert(&mut table, process(1, 0, ProcessState::Running)).unwrap();
        let parent = insert(&mut table, process(2, 1, ProcessState::Running)).unwrap();
        let mut live = process(3, 2, ProcessState::Runnable);
        live.crash_record = true;
        let live = insert(&mut table, live).unwrap();
        let mut faulted = crash_child();
        (faulted.pid, faulted.parent) = (4, 2);
        let faulted = insert(&mut table, faulted).unwrap();
        table.entries[parent].state = ProcessState::Exited;
        assert_eq!(table.reparent_children_to_live_init(2), Some(2));
        // Init collects the outcome and PC, never registers it did not ask
        // for, and a live orphan's later fault captures nothing.
        assert!(!table.entries[live].crash_record);
        assert!(!table.entries[faulted].crash_record);
        assert!(table.entries[faulted].crash_regs.is_none());
        let user = delivered_long(&table.entries[faulted], CRASH_RECORD_BYTES);
        assert_eq!(&user[32..40], &0x80_0040_1a2bu64.to_le_bytes());
        assert!(
            user[OUTCOME_PC_BYTES..CRASH_RECORD_BYTES]
                .iter()
                .all(|&b| b == 0)
        );
    }

    #[test]
    fn live_init_adopts_both_live_and_terminal_orphans() {
        let mut table = ProcessTable::new();
        let init = insert(&mut table, process(1, 0, ProcessState::Running)).unwrap();
        let parent = insert(&mut table, process(2, 1, ProcessState::Running)).unwrap();
        let live = insert(&mut table, process(3, 2, ProcessState::Runnable)).unwrap();
        let terminal = insert(&mut table, process(4, 2, ProcessState::Exited)).unwrap();
        table.entries[parent].state = ProcessState::Exited;
        let exiting_pid = table.entries[parent].pid;
        assert_eq!(table.reparent_children_to_live_init(exiting_pid), Some(2));
        assert_eq!(table.entries[live].parent, 1);
        assert_eq!(table.entries[terminal].parent, 1);
        assert_eq!(table.reparent_children_to_live_init(1), None);
        table.entries[init].state = ProcessState::Exited;
        table.entries[live].parent = exiting_pid;
        assert_eq!(table.reparent_children_to_live_init(exiting_pid), None);
        assert_eq!(table.entries[live].parent, exiting_pid);
    }
    #[test]
    fn execute_memory_delegation_requires_a_holder_and_an_explicit_request() {
        let mut parent = Process::EMPTY;
        assert_eq!(parent.execute_memory_request(0), Ok(false));
        assert_eq!(
            parent.execute_memory_request(crate::syscall::RIGHT_EXECUTE_MEMORY),
            Err(crate::syscall::ERROR_RIGHTS)
        );
        assert_eq!(
            parent.execute_memory_request(crate::syscall::RIGHT_READ),
            Err(crate::syscall::ERROR_INVALID)
        );
        parent.execute_memory = true;
        assert_eq!(parent.execute_memory_request(0), Ok(false));
        assert_eq!(
            parent.execute_memory_request(crate::syscall::RIGHT_EXECUTE_MEMORY),
            Ok(true)
        );
    }

    #[test]
    fn valid_protection_requires_execute_memory_grant() {
        let mut process = Process::EMPTY;
        assert_eq!(
            process.runtime_protection_allowed(),
            Err(crate::syscall::ERROR_RIGHTS)
        );
        process.execute_memory = true;
        assert_eq!(process.runtime_protection_allowed(), Ok(()));
    }

    #[test]
    fn malformed_protection_checks_authority_before_shape() {
        let mut process = Process::EMPTY;
        let malformed = [(1, 1), (0, 0), (0, MAX_MAP_PAGES + 1)];
        for (address, pages) in malformed {
            assert_eq!(
                process.runtime_protection_request_allowed(address, pages, true),
                Err(crate::syscall::ERROR_RIGHTS)
            );
        }
        process.execute_memory = true;
        for (address, pages) in malformed {
            assert_eq!(
                process.runtime_protection_request_allowed(address, pages, true),
                Err(crate::syscall::ERROR_INVALID)
            );
        }
    }

    #[test]
    fn no_grant_control_rejects_a_successful_first_transition() {
        let process = Process::EMPTY;
        let address = 0x4000;
        let first = process.runtime_protection_request_allowed(address, 1, true);
        if first == Err(crate::syscall::ERROR_RIGHTS) {
            return;
        }
        assert_eq!(first, Ok(()));
        assert_eq!(
            process.runtime_protection_request_allowed(address, 1, false),
            Ok(())
        );
        for (bad_address, pages) in [(address + 1, 1), (address, 0), (address, MAX_MAP_PAGES + 1)] {
            assert_eq!(
                process.runtime_protection_request_allowed(bad_address, pages, true),
                Err(crate::syscall::ERROR_INVALID)
            );
        }
        assert_eq!(
            process.runtime_protection_request_allowed(address, 1, true),
            Err(crate::syscall::ERROR_RIGHTS)
        );
        panic!("a successful first transition must fail the no-grant control");
    }

    #[test]
    fn protection_refuses_without_authority_or_with_a_retained_operation() {
        let mut process = Process::EMPTY;
        assert_eq!(
            process.runtime_protection_allowed(),
            Err(crate::syscall::ERROR_RIGHTS)
        );
        process.execute_memory = true;
        process.wait_kind = WaitKind::Pipe;
        process.wait_transfer = Some(TransferWait {
            address: 0x4000,
            length: 8,
            write: true,
        });
        assert_eq!(
            process.runtime_protection_allowed(),
            Err(crate::syscall::ERROR_AGAIN)
        );
        process.clear_wait();
        assert_eq!(process.runtime_protection_allowed(), Ok(()));
    }

    #[test]
    fn execute_memory_survives_adoption_and_is_cleared_by_slot_reuse() {
        let mut table = ProcessTable::new();
        let init = table.claim(0, 0).unwrap();
        table.grant_bootstrap_execute_memory(init);
        assert!(table.entries[init].execute_memory);
        let parent = table.claim(1, 0).unwrap();
        let child = table.claim(2, 0).unwrap();
        assert!(!table.entries[child].execute_memory);
        table.entries[child].set_execute_memory(true);
        assert!(table.entries[child].execute_memory);
        table.entries[parent].state = ProcessState::Exited;
        assert_eq!(
            table.reparent_children_to_live_init(table.entries[parent].pid),
            Some(1)
        );
        assert!(table.entries[child].execute_memory);
        table.entries[child].state = ProcessState::Exited;
        table.release(child);
        assert!(!table.entries[child].execute_memory);
        let reused = table.claim(42, 0).unwrap();
        assert_eq!(reused, child);
        assert!(!table.entries[reused].execute_memory);
    }

    #[test]
    fn initial_fpu_image_masks_exceptions() {
        let image = FpuState::INITIAL.0;
        assert_eq!(u16::from_le_bytes([image[0], image[1]]), 0x37f);
        assert_eq!(
            u32::from_le_bytes([image[24], image[25], image[26], image[27]]),
            0x1f80
        );
        assert_eq!(core::mem::align_of::<FpuState>(), 16);
    }

    #[cfg(feature = "frame-admission-v0")]
    #[test]
    fn frame_admission_grant_is_separate_from_spawn_and_copied_objects() {
        use crate::handle::{Object, RIGHT_WRITE};
        let mut table = ProcessTable::new();
        let root = table.claim(0, 0).unwrap();
        table.entries[root].grant_bootstrap_frame_admission();
        let child = table.claim(table.entries[root].pid, 1).unwrap();
        table.entries[child].may_spawn = true;
        let machine = table.entries[child]
            .handles
            .insert(Object::Machine, RIGHT_WRITE)
            .unwrap();
        table.entries[child]
            .handles
            .duplicate(machine, RIGHT_WRITE)
            .unwrap();
        assert!(table.entries[root].may_admit_frames);
        assert!(table.entries[child].may_spawn);
        assert!(!table.entries[child].may_admit_frames);
        table.entries[root].may_spawn = false;
        assert!(table.entries[root].may_admit_frames);
        let other_root = table.claim(KERNEL_PARENT, 1).unwrap();
        assert_ne!(table.entries[other_root].pid, 1);
        assert!(!table.entries[other_root].may_admit_frames);
        table.entries[other_root].grant_bootstrap_frame_admission();
        assert!(table.entries[other_root].may_admit_frames);
        table.entries[child].parent = KERNEL_PARENT;
        assert!(!table.entries[child].may_admit_frames);
    }

    #[cfg(feature = "frame-admission-v0")]
    #[test]
    fn frame_admission_authority_cannot_return_through_slot_reuse_or_failed_creation() {
        let mut table = ProcessTable::new();
        let root = table.claim(0, 0).unwrap();
        table.entries[root].grant_bootstrap_frame_admission();
        assert!(table.entries[root].may_admit_frames);
        table.unclaim(root);
        assert!(!table.entries[root].may_admit_frames);
        let reused = table.claim(42, 0).unwrap();
        assert_eq!(root, reused);
        assert!(!table.entries[reused].may_admit_frames);
        table.entries[reused].state = ProcessState::Exited;
        table.release(reused);
        assert!(!table.entries[reused].may_admit_frames);
    }

    #[cfg(feature = "frame-admission-v0")]
    #[test]
    fn reparenting_to_init_does_not_confer_admission_authority() {
        let mut table = ProcessTable::new();
        let root = table.claim(0, 0).unwrap();
        table.entries[root].grant_bootstrap_frame_admission();
        table.entries[root].state = ProcessState::Running;
        let parent = table.claim(1, 0).unwrap();
        let orphan = table.claim(table.entries[parent].pid, 0).unwrap();
        let pid = table.entries[orphan].pid;
        assert_eq!(
            table.reparent_children_to_live_init(table.entries[parent].pid),
            Some(1)
        );
        assert_eq!(table.entries[orphan].parent, 1);
        assert_eq!(table.entries[orphan].pid, pid);
        assert!(!table.entries[orphan].may_admit_frames);
    }
}

#[cfg(test)]
mod priority_tests {
    use super::*;
    use crate::rt::{BoundedRt, Priority, SchedulingClass, State};
    fn rt(priority: Priority) -> SchedulingClass {
        let mut rt = BoundedRt::new(priority, 10, 20, 5);
        rt.release_at(10);
        SchedulingClass::BoundedRt(rt)
    }
    #[test]
    fn execution_eligibility_preserves_priority_and_round_robin() {
        let mut table = ProcessTable::new();
        for i in 0..3 {
            table.entries[i].state = ProcessState::Runnable;
        }
        table.entries[1].class = rt(Priority::RtHigh);
        assert_eq!(table.next_runnable_after_if(0, |i, _| i != 1), Some(2));
        assert_eq!(table.next_runnable_after_if(2, |i, _| i != 1), Some(0));
        assert_eq!(table.next_runnable_after_if(0, |_, _| true), Some(1));
        assert_eq!(table.next_runnable_after_if(0, |_, _| false), None);
    }
    #[test]
    fn priority_fairness_and_exhaustion_gate() {
        let mut table = ProcessTable::new();
        for index in [0, 1, 2] {
            table.entries[index].state = ProcessState::Runnable;
        }
        table.entries[0].class = rt(Priority::RtLow);
        assert_eq!(table.first_runnable(), Some(0));
        assert_eq!(table.next_runnable_after(0), Some(0));
        table.entries[2].class = rt(Priority::RtLow);
        assert_eq!(table.next_runnable_after(0), Some(2));
        assert_eq!(table.next_runnable_after(2), Some(0));
        table.entries[2].class = rt(Priority::RtHigh);
        assert_eq!(table.next_runnable_after(0), Some(2));
        let rt = table.entries[2].class.rt_mut().unwrap();
        rt.state = State::Exhausted;
        rt.consumed = 5;
        // Even a generic Runnable state cannot bypass RT exhaustion.
        assert_eq!(table.next_runnable_after(0), Some(0));
        table.entries[0].state = ProcessState::Waiting;
        assert_eq!(table.next_runnable_after(0), Some(1));
        table.release(2);
        assert_eq!(table.entries[2].class, SchedulingClass::Normal);
    }
    #[test]
    fn fresh_child_does_not_inherit_class_and_waiting_has_no_runnable_path() {
        let mut table = ProcessTable::new();
        let parent = table.claim(0, 0).unwrap();
        table.entries[parent].class = rt(Priority::RtHigh);
        let child = table.claim(table.entries[parent].pid, 0).unwrap();
        assert_eq!(table.entries[child].class, SchedulingClass::Normal);
        table.entries[parent].state = ProcessState::Waiting;
        table.entries[parent].class =
            SchedulingClass::BoundedRt(BoundedRt::new(Priority::RtHigh, 10, 20, 5));
        assert_eq!(table.first_runnable(), None);
        table.entries[parent].class.rt_mut().unwrap().release_at(10);
        table.entries[parent].state = ProcessState::Runnable;
        assert_eq!(table.first_runnable(), Some(parent));
        table.release(parent);
        assert_eq!(table.entries[parent].class, SchedulingClass::Normal);
    }
}

/// A userspace exception reaches shared isolation policy only after decoding.
pub fn user_fault_disposition(fault: crate::arch::UserFault) -> Option<ProcessState> {
    fault.from_user.then_some(ProcessState::Faulted)
}
#[cfg(test)]
mod fault_policy_tests {
    use super::*;
    #[test]
    fn terminal_fault_policy_refuses_non_user_metadata() {
        for class in [
            crate::arch::FaultClass::Translation,
            crate::arch::FaultClass::Permission,
            crate::arch::FaultClass::Alignment,
            crate::arch::FaultClass::Undefined,
            crate::arch::FaultClass::FloatingPoint,
            crate::arch::FaultClass::Other,
        ] {
            let mut fault = crate::arch::UserFault {
                class,
                access: None,
                from_user: true,
                address: 1,
            };
            assert_eq!(user_fault_disposition(fault), Some(ProcessState::Faulted));
            fault.from_user = false;
            assert_eq!(user_fault_disposition(fault), None);
        }
    }
}

#[cfg(test)]
mod mixed_capacity_tests {
    use super::*;
    #[test]
    fn six_shells_three_foreground_children_each_fit_and_upper_slots_reuse() {
        std::println!(
            "LAYOUT Handle={} HandleTable={} Process={} ProcessTable={} Queues={} FrameAllocator={} processes={} kernel_stack={}",
            core::mem::size_of::<crate::handle::Handle>(),
            core::mem::size_of::<crate::handle::HandleTable>(),
            core::mem::size_of::<Process>(),
            core::mem::size_of::<ProcessTable>(),
            core::mem::size_of::<crate::run_queue::Queues>(),
            core::mem::size_of::<crate::memory::FrameAllocator>(),
            MAX_PROCESSES,
            crate::layout::KERNEL_STACK_PAGES * 4096
        );
        let mut table = ProcessTable::new();
        // init, fsd, sshd, logd; two local and four remote shells; 18 children.
        for _ in 0..28 {
            assert!(table.claim(0, 0).is_some());
        }
        for _ in 28..MAX_PROCESSES {
            assert!(table.claim(0, 0).is_some());
        }
        assert!(table.claim(0, 0).is_none());
        let old = table.entries.get(23).unwrap().pid;
        table.release(23);
        let slot = table.claim(0, 0).unwrap();
        assert_eq!(slot, 23);
        assert_ne!(table.entries[slot].pid, old);
    }
}

#[cfg(test)]
mod escrow_account_tests {
    use super::*;
    use crate::fsd_escrow::AccountRef;
    #[test]
    fn account_stamp_refuses_unbound_invalid_or_published_records_without_changes() {
        let mut table = ProcessTable::boxed_for_test();
        let parent = table.claim(KERNEL_PARENT, 1).unwrap();
        let parent_pid = table.entries[parent].pid;
        let mut account = AccountRef {
            slot: 0,
            issue: 1,
            root: parent_pid,
        };
        assert!(!table.stamp_escrow_account(parent, account));
        let root = table
            .claim_with_binding(parent_pid, 2, u64::MAX - 1, SpawnBinding::ParentBoundV1)
            .unwrap();
        account.root = table.entries[root].pid;
        for invalid in [
            AccountRef {
                issue: 0,
                ..account
            },
            AccountRef { slot: 6, ..account },
            AccountRef {
                root: parent_pid,
                ..account
            },
        ] {
            assert!(!table.stamp_escrow_account(root, invalid));
            assert_eq!(table.entries[root].escrow_account, None);
        }
        table.entries[root].state = ProcessState::Runnable;
        assert!(!table.stamp_escrow_account(root, account));
        table.entries[root].state = ProcessState::Created;
        table.entries[root].stop = StopState::Requested;
        assert!(!table.stamp_escrow_account(root, account));
        table.entries[root].stop = StopState::Active;
        assert!(table.stamp_escrow_account(root, account));
    }

    #[test]
    fn exact_account_issue_follows_descendants_and_is_not_rebound_in_place() {
        let mut table = ProcessTable::boxed_for_test();
        let parent = table.claim(KERNEL_PARENT, 1).unwrap();
        let parent_pid = table.entries[parent].pid;
        let root = table
            .claim_with_binding(parent_pid, 2, u64::MAX - 1, SpawnBinding::ParentBoundV1)
            .unwrap();
        let root_pid = table.entries[root].pid;
        let account = AccountRef {
            slot: 0,
            issue: 7,
            root: root_pid,
        };
        assert!(table.stamp_escrow_account(root, account));
        assert!(table.stamp_escrow_account(root, account));
        assert!(!table.stamp_escrow_account(
            root,
            AccountRef {
                issue: 8,
                ..account
            }
        ));
        let child = table.claim(root_pid, 3).unwrap();
        assert_eq!(table.entries[child].escrow_account, Some(account));
        assert_eq!(table.entries[parent].escrow_account, None);
        assert!(!table.stamp_escrow_account(child, account));
        table.unclaim(child);
        table.unclaim(root);
        let replacement = table
            .claim_with_binding(parent_pid, 2, u64::MAX - 1, SpawnBinding::ParentBoundV1)
            .unwrap();
        assert_eq!(table.entries[replacement].pid, root_pid);
        assert_eq!(table.entries[replacement].escrow_account, None);
        let next = AccountRef {
            issue: 9,
            ..account
        };
        assert!(table.stamp_escrow_account(replacement, next));
        assert_eq!(table.entries[replacement].escrow_account, Some(next));
    }
}

#[cfg(test)]
mod timed_wake_tests {
    use super::*;

    #[test]
    fn a_sleep_wakes_with_zero_and_other_timed_waits_with_timeout() {
        let sleep = Process {
            wait_kind: WaitKind::Sleep,
            ..Process::EMPTY
        };
        assert_eq!(sleep.timed_wake_result(), Some(0));
        let pipe = Process {
            wait_kind: WaitKind::Pipe,
            ..Process::EMPTY
        };
        assert_eq!(
            pipe.timed_wake_result(),
            Some(crate::syscall::ERROR_TIMEOUT)
        );
    }

    #[test]
    fn a_console_write_retry_and_an_rt_release_wake_without_a_result() {
        let mut retry = Process {
            state: ProcessState::Waiting,
            wait_kind: WaitKind::ConsoleWrite,
            wake_at: Some(5),
            ..Process::EMPTY
        };
        assert_eq!(retry.timed_wake_result(), None, "registers stay as trapped");
        assert!(retry.can_wake());
        retry.clear_wait();
        assert_eq!(retry.wait_kind, WaitKind::None);
        assert_eq!(
            retry.timed_wake_result(),
            Some(crate::syscall::ERROR_TIMEOUT),
            "the next ordinary timed wait is not a retry"
        );
        let rt = Process {
            wait_kind: WaitKind::RtRelease,
            ..Process::EMPTY
        };
        assert_eq!(rt.timed_wake_result(), None);
    }
}
