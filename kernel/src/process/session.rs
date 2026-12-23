//! Inherited process-account admission. The scheduler serializes all access
//! with the same lock as construction, publication and record reclamation.
use super::{
    ClaimError, CpuClaim, CreationKind, CreationRight, KERNEL_PARENT, Outcome, ProcessState,
    ProcessTable, StopState,
};

/// First-slice qualification envelope, including its account root record.
pub const PARENT_BOUND_V1_LIMIT: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnBinding {
    Inherit,
    ParentBoundV1,
}

impl SpawnBinding {
    pub fn from_flags(flags: u64) -> Result<Self, i64> {
        use crate::syscall::{ERROR_INVALID, SPAWN_CONSOLE, SPAWN_NO_SPAWN, SPAWN_PARENT_BOUND_V1};
        if flags & !(SPAWN_CONSOLE | SPAWN_NO_SPAWN | SPAWN_PARENT_BOUND_V1) != 0 {
            return Err(ERROR_INVALID);
        }
        Ok(if flags & SPAWN_PARENT_BOUND_V1 != 0 {
            Self::ParentBoundV1
        } else {
            Self::Inherit
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainPhase {
    Pending,
    Draining,
    Drained,
}

/// #231: why a never-published (`Created`) child was retired. A closed set:
/// the kernel writes exactly one `SPAWN ABORTED pid=N parent=N program=NAME
/// reason=WORD` record per such child, and never a `BOUND END TERMINAL` for it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpawnAbort {
    /// Its spawner's bound subtree ended; kernel retirement reaped it.
    BoundEnd,
    /// Its spawner's own resources drained with the stage still held.
    Drained,
    /// The spawn sequence ended without publication: an error, a refusal at
    /// commit, or the spawner's explicit abort.
    Abandoned,
}

impl SpawnAbort {
    pub const fn word(self) -> &'static str {
        match self {
            Self::BoundEnd => "bound-end",
            Self::Drained => "drained",
            Self::Abandoned => "abandoned",
        }
    }
}

/// A process incarnation: its boot-scoped pid and the incarnation the
/// kernel issued when it claimed the entry. Incarnation 0 is never issued;
/// in a record it means "not known".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub pid: u64,
    pub incarnation: u64,
}

/// Why a bound end began for a process (`BOUND END CAUSE`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndCause {
    /// Its own exit or fault.
    Own,
    /// An authorized kill by this process. The kernel accepts a kill only
    /// from the target's parent (`syscall_kill`'s `has_child` check).
    Kill(Identity),
    /// The end of this bound ancestor (or, for a bound root, of its parent)
    /// ended the subtree the process was in.
    Subtree(Identity),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingEnd {
    pub outcome: Outcome,
    pub deadline: u64,
    pub phase: DrainPhase,
    pub was_created: bool,
    pub stop_claim: Option<CpuClaim>,
}

impl ProcessTable {
    /// Eligibility for the kernel-owned bound continuation, including terminal
    /// bound records. This predicate grants no caller authority.
    pub fn has_bound_end_scope(&self, pid: u64) -> bool {
        self.slot_of(pid).is_some_and(|index| {
            let entry = &self.entries[index];
            entry.bound_account != 0
                || entry.pending_end.is_some()
                || self.bound_child_record(pid).is_some()
        })
    }

    /// The caller owns a previously constructed, unpublished PID. Missing
    /// means its asynchronous retirement already won; closing transfers the
    /// one drain to the kernel continuation rather than a staged Drop.
    /// #231: the abort path's record, or `None` when no abort may run. A
    /// child already in bound retirement gets `SpawnAbort::BoundEnd` from that
    /// continuation instead, and a released pid has had its one record.
    pub fn spawn_abort_reason(&self, pid: u64) -> Option<SpawnAbort> {
        if self.unpublished_retired_or_closing(pid) {
            return None;
        }
        let child = &self.entries[self.slot_of(pid)?];
        let spawner_live = self.slot_of(child.parent).is_some_and(|slot| {
            let spawner = &self.entries[slot];
            !spawner.is_terminal() && !spawner.is_retiring()
        });
        Some(if spawner_live {
            SpawnAbort::Abandoned
        } else {
            SpawnAbort::Drained
        })
    }

    pub fn unpublished_retired_or_closing(&self, pid: u64) -> bool {
        self.slot_of(pid).is_none_or(|slot| {
            let p = &self.entries[slot];
            p.state == ProcessState::RuntimeExitPending
                || p.state == ProcessState::Terminating
                    && p.pending_end.is_some_and(|end| end.was_created)
        })
    }

    /// Observe this exact kernel-owned target, not a rewound PID's successor.
    /// This grants no authority and does not gate independent FSD retirement.
    pub fn construction_settled(&self, target: crate::fsd_escrow::TargetIdentity) -> bool {
        if target.process == 0 || target.token == 0 {
            return false;
        }
        let Some(index) = self.slot_of(target.process) else {
            return true;
        };
        let process = &self.entries[index];
        if process.construction_token != target.token {
            return true;
        }
        if process.escrow_account != Some(target.account) {
            return false;
        }
        process.is_terminal()
            && process.cpu_owner.is_none()
            && !matches!(process.stop, StopState::Requested | StopState::Observed)
            && process.pending_end.is_none()
            && process.address_space.root == 0
            && process.task.kernel_stack_base == 0
            && process.task.kernel_stack_top == 0
            && process.handles.live_count() == 0
            && process.handles.reserved_count() == 0
            && self.bound_child_record(target.process).is_none()
    }

    /// Final activation checks the exact retained ancestry, not just the
    /// parent's stop bit. A sibling subtree can remain open in the account.
    pub fn can_publish(&self, pid: u64) -> bool {
        let Some(index) = self.slot_of(pid) else {
            return false;
        };
        let entry = &self.entries[index];
        if entry.state != ProcessState::Created
            || entry.pending_end.is_some()
            || entry.stop != StopState::Active
            || !self.bound_ancestry_open(entry.parent)
        {
            return false;
        }
        // Record contract 3: a child's `SPAWN OK` follows its parent's, so a
        // child never publishes before its parent has.
        if !self.parent_published(index) {
            return false;
        }
        if entry.bound_account == 0 {
            return true;
        }
        let Some(root) = self.slot_of(entry.bound_account) else {
            return false;
        };
        let anchor = &self.entries[root];
        anchor.bound_account == anchor.pid
            && anchor.bound_limit != 0
            && self.account_usage(anchor.pid) <= usize::from(anchor.bound_limit)
    }

    /// Seal first, while serialized with every claim/commit. The scheduler
    /// subsequently requests CPU stops and drives the retained continuation.
    /// False selects legacy unbound teardown or an already terminal record.
    pub fn begin_bound_end(&mut self, pid: u64, outcome: Outcome, deadline: u64) -> bool {
        let Some(index) = self.slot_of(pid) else {
            return false;
        };
        let entry = &self.entries[index];
        if entry.is_terminal()
            || (entry.bound_account == 0
                && entry.pending_end.is_none()
                && self.bound_child_record(pid).is_none())
        {
            return false;
        }
        // The cause each newly latched entry records: the target's own end
        // or the kill by its parent; every other entry, the target's end.
        let origin = entry.identity();
        let target_cause = match outcome {
            Outcome::Killed => EndCause::Kill(self.identity_of(entry.parent)),
            Outcome::Exited(_) | Outcome::Faulted { .. } => EndCause::Own,
        };
        for slot in 0..self.entries.len() {
            if slot != index && !self.is_bound_descendant(slot, pid) {
                continue;
            }
            let entry = &mut self.entries[slot];
            if entry.is_terminal() || entry.pending_end.is_some() {
                continue;
            }
            entry.end_cause = Some(if slot == index {
                target_cause
            } else {
                EndCause::Subtree(origin)
            });
            #[cfg(feature = "memory-object-experiment")]
            let was_created = entry.state == ProcessState::Created
                || (entry.runtime_exit_pending
                    && entry.runtime_exit_state == ProcessState::Created);
            #[cfg(not(feature = "memory-object-experiment"))]
            let was_created = entry.state == ProcessState::Created;
            #[cfg(feature = "memory-object-experiment")]
            if was_created {
                entry.runtime_abort = None;
            }
            entry.pending_end = Some(PendingEnd {
                outcome: if slot == index {
                    outcome
                } else {
                    Outcome::Killed
                },
                deadline,
                phase: DrainPhase::Pending,
                was_created,
                stop_claim: None,
            });
            entry.state = ProcessState::Terminating;
            entry.clear_wait();
        }
        true
    }

    /// The incarnation of a live entry, or incarnation 0 ("not known") when
    /// `pid` is not in the table (the kernel, or an entry already released).
    pub fn identity_of(&self, pid: u64) -> Identity {
        self.slot_of(pid).map_or(
            Identity {
                pid,
                incarnation: 0,
            },
            |index| self.entries[index].identity(),
        )
    }

    /// Publish exactly one stop request for the current incarnation. The
    /// scheduler sends its existing IPI only for the returned exact token.
    pub fn request_bound_stop(&mut self, pid: u64) -> Option<(usize, CpuClaim)> {
        let slot = self.slot_of(pid)?;
        let entry = &mut self.entries[slot];
        if entry.state != ProcessState::Terminating || entry.stop != StopState::Active {
            return None;
        }
        let claim = entry.cpu_owner?;
        let end = entry.pending_end.as_mut()?;
        assert_eq!(end.phase, DrainPhase::Pending);
        assert!(end.stop_claim.is_none(), "bound stop claim was reset");
        end.stop_claim = Some(claim);
        entry.stop = StopState::Requested;
        Some((slot, claim))
    }

    /// Claims the one resource drain after actual CPU departure. Merely
    /// observing a stop request cannot satisfy this predicate.
    pub fn take_bound_drain(&mut self, pid: u64) -> bool {
        let Some(index) = self.slot_of(pid) else {
            return false;
        };
        let entry = &mut self.entries[index];
        if entry.state != ProcessState::Terminating
            || entry.cpu_owner.is_some()
            || matches!(entry.stop, StopState::Requested | StopState::Observed)
        {
            return false;
        }
        let Some(end) = &mut entry.pending_end else {
            return false;
        };
        if end.phase != DrainPhase::Pending {
            return false;
        }
        end.phase = DrainPhase::Draining;
        true
    }

    /// Returns a claimed drain to the retry queue after its resource callback
    /// defers. The bound continuation retains sole ownership throughout.
    pub fn defer_bound_drain(&mut self, pid: u64) -> bool {
        let Some(index) = self.slot_of(pid) else {
            return false;
        };
        let entry = &mut self.entries[index];
        if entry.state != ProcessState::Terminating
            || entry.cpu_owner.is_some()
            || matches!(entry.stop, StopState::Requested | StopState::Observed)
        {
            return false;
        }
        let Some(end) = &mut entry.pending_end else {
            return false;
        };
        if end.phase != DrainPhase::Draining {
            return false;
        }
        end.phase = DrainPhase::Pending;
        true
    }

    /// Called only after the scheduler has released the exact resources.
    pub fn mark_bound_drained(&mut self, pid: u64) -> bool {
        let Some(index) = self.slot_of(pid) else {
            return false;
        };
        let entry = &mut self.entries[index];
        if entry.state != ProcessState::Terminating
            || entry.cpu_owner.is_some()
            || matches!(entry.stop, StopState::Requested | StopState::Observed)
        {
            return false;
        }
        let Some(end) = &mut entry.pending_end else {
            return false;
        };
        if end.phase != DrainPhase::Draining {
            return false;
        }
        end.phase = DrainPhase::Drained;
        true
    }

    /// Terminal child records are reclaimed by the dying parent's kernel
    /// continuation first. No terminal result exposes an undrained subtree.
    pub fn publish_bound_end(&mut self, pid: u64) -> Option<Outcome> {
        let index = self.slot_of(pid)?;
        let entry = &self.entries[index];
        let end = entry.pending_end?;
        if entry.state != ProcessState::Terminating
            || entry.cpu_owner.is_some()
            || matches!(entry.stop, StopState::Requested | StopState::Observed)
            || end.phase != DrainPhase::Drained
            || self.bound_child_record(pid).is_some()
            || (entry.bound_limit != 0 && self.account_usage(pid) != 1)
        {
            return None;
        }
        let entry = &mut self.entries[index];
        entry.exit_status = 0;
        entry.fault_vector = 0;
        entry.fault_address = 0;
        entry.fault_error = 0;
        // Only the process's own fault (sched.rs user_exception) begins a
        // Faulted end, and it records the PC itself; any other end has none.
        if !matches!(end.outcome, Outcome::Faulted { .. }) {
            entry.fault_pc = 0;
            entry.crash_regs = crate::syscall::CrashRegs::NONE;
        }
        entry.state = match end.outcome {
            Outcome::Exited(code) => {
                entry.exit_status = code;
                ProcessState::Exited
            }
            Outcome::Faulted {
                vector,
                address,
                error,
            } => {
                entry.fault_vector = vector;
                entry.fault_address = address;
                entry.fault_error = error;
                ProcessState::Faulted
            }
            Outcome::Killed => ProcessState::Killed,
        };
        entry.pending_end = None;
        Some(end.outcome)
    }

    /// Deadline ownership is the process incarnation, never a userspace
    /// waiter that might itself die while remote CPUs are departing.
    pub fn expired_bound_end(&self, tick: u64) -> Option<u64> {
        self.entries
            .iter()
            .find(|entry| {
                entry.state == ProcessState::Terminating
                    && entry.pending_end.is_some_and(|end| end.deadline <= tick)
            })
            .map(|entry| entry.pid)
    }

    pub fn bound_child_record(&self, parent: u64) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.state != ProcessState::Empty && entry.parent == parent && entry.bound_account != 0
        })
    }

    fn is_bound_descendant(&self, mut index: usize, ancestor: u64) -> bool {
        for _ in 0..self.entries.len() {
            let entry = &self.entries[index];
            if entry.state == ProcessState::Empty || entry.bound_account == 0 {
                return false;
            }
            if entry.parent == ancestor {
                return true;
            }
            let Some(parent) = self.slot_of(entry.parent) else {
                return false;
            };
            if self.entries[parent].bound_account != entry.bound_account {
                return false;
            }
            index = parent;
        }
        false
    }

    fn bound_ancestry_open(&self, mut parent: u64) -> bool {
        for _ in 0..=self.entries.len() {
            if parent == 0 {
                return true;
            }
            let Some(index) = self.slot_of(parent) else {
                return false;
            };
            let entry = &self.entries[index];
            if entry.is_terminal()
                || entry.state == ProcessState::Terminating
                || entry.stop != StopState::Active
            {
                return false;
            }
            if entry.bound_account == 0 {
                return true;
            }
            parent = entry.parent;
        }
        false
    }

    /// Reserve a record before construction. A new root reserves its complete
    /// envelope; unrelated claims may use only capacity outside reservations.
    /// Occupied records, including Created and unreaped terminal records, are
    /// the charges, so rollback/reaping cannot desynchronize a second counter.
    ///
    /// The kernel's only claim: it consumes the [`CreationRight`] whose
    /// policy decision named `parent`, so no route creates a process without
    /// one (B2-F3; see `fsd_enrollment::legacy_creation`).
    pub fn claim_created(
        &mut self,
        right: CreationRight,
        program: usize,
        max_pid: u64,
        binding: SpawnBinding,
    ) -> Result<usize, ClaimError> {
        let parent = right.parent();
        // The right must be spent for the creation it was issued for: a
        // kernel right only for a kernel child; a user decision's right only
        // while its parent is the same live incarnation it was issued to.
        match right.kind() {
            CreationKind::Kernel => {
                if parent != KERNEL_PARENT {
                    return Err(ClaimError::ParentClosing);
                }
            }
            CreationKind::Legacy | CreationKind::Accounted => {
                let live = self.slot_of(parent).is_some_and(|slot| {
                    let entry = &self.entries[slot];
                    entry.incarnation == right.incarnation()
                        && !entry.is_terminal()
                        && entry.state != ProcessState::Terminating
                });
                if parent == KERNEL_PARENT || !live {
                    return Err(ClaimError::ParentClosing);
                }
            }
            #[cfg(any(test, feature = "host-fixture"))]
            CreationKind::Fixture => {}
        }
        let inherited = self
            .slot_of(parent)
            .map_or(0, |index| self.entries[index].bound_account);
        let inherited_incarnation = self
            .slot_of(parent)
            .map_or(0, |index| self.entries[index].bound_incarnation);
        let escrow_account = self
            .slot_of(parent)
            .and_then(|index| self.entries[index].escrow_account);
        if escrow_account.is_some_and(|account| account.root != inherited || inherited == 0) {
            return Err(ClaimError::ParentClosing);
        }
        // Generic table fixtures historically allow an absent unbound parent;
        // actual syscall construction always supplies its current live PID.
        // New roots and every retained real ancestry must be checked here.
        if (self.slot_of(parent).is_some() || binding == SpawnBinding::ParentBoundV1)
            && !self.bound_ancestry_open(parent)
        {
            return Err(ClaimError::ParentClosing);
        }
        let free = self.entries.len() - self.occupied_count();
        match (binding, inherited) {
            (SpawnBinding::ParentBoundV1, root) if root != 0 => {
                return Err(ClaimError::AccountReset);
            }
            (SpawnBinding::ParentBoundV1, _) => {
                if free < self.remaining_bound_reservations() + usize::from(PARENT_BOUND_V1_LIMIT) {
                    return Err(ClaimError::Full);
                }
            }
            (SpawnBinding::Inherit, root) if root != 0 => {
                let index = self.slot_of(root).expect("bound account root missing");
                let limit = self.entries[index].bound_limit;
                assert_ne!(limit, 0, "bound account anchor has no reservation");
                if self.account_usage(root) >= usize::from(limit) {
                    return Err(ClaimError::ProcessLimit);
                }
            }
            (SpawnBinding::Inherit, _) => {
                if free <= self.remaining_bound_reservations() {
                    return Err(ClaimError::Full);
                }
            }
        }
        let index = self.claim_admitted(parent, program, max_pid)?;
        let entry = &mut self.entries[index];
        let parent_incarnation = right.incarnation();
        entry.parent_incarnation = parent_incarnation;
        if matches!(
            right.kind(),
            CreationKind::Kernel | CreationKind::Legacy | CreationKind::Accounted
        ) {
            entry.creation_origin = Some(super::CreationOrigin {
                kind: right.kind(),
                creator: (parent_incarnation != 0).then_some(Identity {
                    pid: parent,
                    incarnation: parent_incarnation,
                }),
            });
        }
        if binding == SpawnBinding::ParentBoundV1 {
            entry.bound_account = entry.pid;
            entry.bound_incarnation = entry.incarnation;
            entry.bound_limit = PARENT_BOUND_V1_LIMIT;
        } else {
            entry.bound_account = inherited;
            entry.bound_incarnation = inherited_incarnation;
            entry.escrow_account = escrow_account;
        }
        Ok(index)
    }

    /// Kernel adapter calls this after its actual Created root and escrow
    /// association exist, before ordinary allocation or child activation.
    /// The association is metadata, not another process-credit reservation.
    pub fn stamp_escrow_account(
        &mut self,
        index: usize,
        account: crate::fsd_escrow::AccountRef,
    ) -> bool {
        let Some(entry) = self.entries.get(index) else {
            return false;
        };
        if account.issue == 0
            || usize::from(account.slot) >= crate::fsd_escrow::ACCOUNTS
            || account.root == 0
            || entry.pid != account.root
            || entry.bound_account != account.root
            || entry.bound_limit == 0
            || entry.state != ProcessState::Created
            || entry.stop != StopState::Active
            || entry.pending_end.is_some()
            || self.account_usage(account.root) != 1
        {
            return false;
        }
        if let Some(current) = entry.escrow_account {
            return current == account;
        }
        self.entries[index].escrow_account = Some(account);
        true
    }

    pub fn account_usage(&self, root: u64) -> usize {
        assert_ne!(root, 0, "unbound processes do not share an account");
        self.entries
            .iter()
            .filter(|entry| entry.state != ProcessState::Empty && entry.bound_account == root)
            .count()
    }

    /// Idle records still reserved for open accounts. A sealed account (its
    /// root Terminating or terminal) can never admit another member
    /// (`bound_ancestry_open`), so it holds only the records it occupies:
    /// its idle envelope and every record it reaps return to the pool (#229
    /// O1/O2). Sealing is monotonic: Terminating -> terminal -> Empty.
    fn remaining_bound_reservations(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                entry.state != ProcessState::Empty
                    && entry.bound_limit != 0
                    && !entry.is_terminal()
                    && entry.state != ProcessState::Terminating
            })
            .map(|entry| {
                assert_eq!(
                    entry.bound_account, entry.pid,
                    "reservation outside account root"
                );
                usize::from(entry.bound_limit)
                    .checked_sub(self.account_usage(entry.pid))
                    .expect("process account overcharged")
            })
            .sum()
    }

    pub(super) fn assert_bound_release(&self, index: usize) {
        let entry = &self.entries[index];
        if entry.bound_limit != 0 {
            assert_eq!(
                self.account_usage(entry.pid),
                1,
                "account root still has members"
            );
        }
        if entry.bound_account != 0 {
            assert!(
                !self.entries.iter().any(|child| {
                    child.state != ProcessState::Empty
                        && child.parent == entry.pid
                        && child.bound_account == entry.bound_account
                }),
                "bound parent still has child records"
            );
        }
    }
}

#[cfg(test)]
mod construction_settlement_tests {
    use super::*;
    use crate::handle::{Object, RIGHT_WRITE};
    use crate::process::Process;
    #[test]
    fn settlement_matches_token_and_requires_terminal_cpu_frame_handle_closure() {
        let mut table = ProcessTable::new();
        let account = crate::fsd_escrow::AccountRef {
            slot: 0,
            issue: 1,
            root: 7,
        };
        let target = crate::fsd_escrow::TargetIdentity {
            constructor: 2,
            process: 7,
            token: 11,
            account,
        };
        table.entries[0] = Process {
            pid: 7,
            parent: 2,
            construction_token: 11,
            escrow_account: Some(account),
            state: ProcessState::Created,
            ..Process::EMPTY
        };
        assert!(!table.construction_settled(target));
        table.entries[0].state = ProcessState::Exited;
        table.entries[0].cpu_owner = Some(CpuClaim { cpu: 1, epoch: 3 });
        assert!(!table.construction_settled(target));
        table.entries[0].cpu_owner = None;
        table.entries[0].stop = StopState::Requested;
        assert!(!table.construction_settled(target));
        table.entries[0].stop = StopState::Observed;
        assert!(!table.construction_settled(target));
        table.entries[0].stop = StopState::Departed;
        table.entries[0].task.kernel_stack_base = 4096;
        assert!(!table.construction_settled(target));
        table.entries[0].task.kernel_stack_base = 0;
        table.entries[0].address_space.root = 8192;
        assert!(!table.construction_settled(target));
        table.entries[0].address_space.root = 0;
        let h = table.entries[0]
            .handles
            .insert(Object::Console, RIGHT_WRITE)
            .unwrap();
        assert!(!table.construction_settled(target));
        table.entries[0].handles.close(h).unwrap();
        assert!(table.construction_settled(target));
        table.entries[0].construction_token = 12;
        table.entries[0].state = ProcessState::Running;
        table.entries[0].cpu_owner = Some(CpuClaim { cpu: 1, epoch: 4 });
        assert!(
            table.construction_settled(target),
            "a different globally issued construction token is not the old process incarnation"
        );
        table.entries[0].construction_token = 11;
        table.entries[0].escrow_account = Some(crate::fsd_escrow::AccountRef {
            issue: 2,
            ..account
        });
        assert!(
            !table.construction_settled(target),
            "same-token account mismatch is unknown, not settlement"
        );
        table.entries[0] = Process::EMPTY;
        assert!(table.construction_settled(target));
    }
}
