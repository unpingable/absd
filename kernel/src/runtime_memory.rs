//! Fixed per-address-space transition records for acknowledged runtime memory.
//! The model makes stale-translation reachability explicit so host tests can
//! check break/fence/make ordering without claiming processor evidence.

use crate::process::MAX_PROCESSES;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const CPU_LIMIT: usize = crate::run_queue::MAX_CPUS;
const CPU_MASK: u64 = (1 << CPU_LIMIT) - 1;
const _: () = assert!(MAX_PROCESSES <= 64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    NONE,
    R,
    RW,
    RX,
}

impl Protection {
    fn allows(self, access: Access) -> bool {
        match access {
            Access::Read => self != Self::NONE,
            Access::Write => self == Self::RW,
            Access::Execute => self == Self::RX,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionKind {
    Protect,
    Revoke,
    Unmap,
    End,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransitionState {
    Breaking,
    Revoking,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub root: u64,
    pub kind: TransitionKind,
    pub base: u64,
    pub pages: u64,
    pub target: Protection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationError {
    Changed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shootdown {
    pub root: u64,
    pub sequence: u64,
    pub base: u64,
    pub pages: u64,
}

pub struct Publication {
    version: AtomicU64,
    active: AtomicBool,
    root: AtomicU64,
    sequence: AtomicU64,
    base: AtomicU64,
    pages: AtomicU64,
    waiting: AtomicU64,
}

pub struct PublicationRead<'a> {
    publication: &'a Publication,
    version: u64,
    active: bool,
    root: u64,
    sequence: u64,
    base: u64,
    pages: u64,
    waiting: u64,
}

impl Publication {
    pub const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            active: AtomicBool::new(false),
            root: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
            base: AtomicU64::new(0),
            pages: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
        }
    }

    fn begin_write(&self) {
        assert_eq!(self.version.fetch_add(1, Ordering::AcqRel) & 1, 0);
        // A reader that observes any following payload store pairs its acquire
        // fence with this release fence. The odd increment then happens-before
        // its closing version load, which therefore cannot accept the prior
        // even version with this writer's payload.
        core::sync::atomic::fence(Ordering::Release);
    }

    fn end_write(&self) {
        self.version.fetch_add(1, Ordering::Release);
    }

    pub fn publish(&self, request: Request, sequence: u64, waiting: u64, resume: bool) {
        if resume {
            validate_publication_resume(
                self.active.load(Ordering::Acquire),
                self.root.load(Ordering::Relaxed),
                self.sequence.load(Ordering::Relaxed),
                self.waiting.load(Ordering::Relaxed),
                request,
                sequence,
                waiting,
            );
            self.begin_write();
            self.waiting.store(waiting, Ordering::Relaxed);
            self.end_write();
            return;
        }
        assert!(!self.active.load(Ordering::Acquire));
        self.begin_write();
        self.root.store(request.root, Ordering::Relaxed);
        self.sequence.store(sequence, Ordering::Relaxed);
        self.base.store(request.base, Ordering::Relaxed);
        self.pages.store(request.pages, Ordering::Relaxed);
        self.waiting.store(waiting, Ordering::Relaxed);
        self.active.store(true, Ordering::Relaxed);
        self.end_write();
    }

    pub fn complete(&self) {
        self.begin_write();
        self.active.store(false, Ordering::Relaxed);
        self.end_write();
    }

    pub fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn sequence(&self) -> u64 {
        self.sequence.load(Ordering::Relaxed)
    }

    pub fn start(&self) -> PublicationRead<'_> {
        let version = loop {
            let version = self.version.load(Ordering::Acquire);
            if version & 1 == 0 {
                break version;
            }
            core::hint::spin_loop();
        };
        PublicationRead {
            publication: self,
            version,
            active: self.active.load(Ordering::Relaxed),
            root: self.root.load(Ordering::Relaxed),
            sequence: self.sequence.load(Ordering::Relaxed),
            base: self.base.load(Ordering::Relaxed),
            pages: self.pages.load(Ordering::Relaxed),
            waiting: self.waiting.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot(&self, cpu: u8) -> Option<Shootdown> {
        loop {
            match self.start().validate(cpu) {
                Ok(snapshot) => return snapshot,
                Err(PublicationError::Changed) => core::hint::spin_loop(),
            }
        }
    }
}

impl PublicationRead<'_> {
    pub fn validate(self, cpu: u8) -> Result<Option<Shootdown>, PublicationError> {
        core::sync::atomic::fence(Ordering::Acquire);
        if self.publication.version.load(Ordering::Relaxed) != self.version {
            return Err(PublicationError::Changed);
        }
        if cpu >= 64 || !self.active || self.waiting & (1u64 << cpu) == 0 {
            return Ok(None);
        }
        Ok(Some(Shootdown {
            root: self.root,
            sequence: self.sequence,
            base: self.base,
            pages: self.pages,
        }))
    }
}

impl Default for Publication {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    pub request: Request,
    pub sequence: u64,
    pub waiting_cpus: u64,
    pub returners: u64,
    pub state: TransitionState,
    previous: Protection,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ack {
    pub root: u64,
    pub sequence: u64,
    pub cpu: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReturnToken {
    pub root: u64,
    pub sequence: u64,
    pub process: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReturnFence {
    pub base: u64,
    pub pages: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeginError {
    Busy,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Pending,
    Complete,
}

#[derive(Clone, Copy)]
struct Space {
    root: u64,
    sequence: u64,
    completed: u64,
    current: Protection,
    active: Option<Transition>,
}

impl Space {
    const EMPTY: Self = Self {
        root: 0,
        sequence: 0,
        completed: 0,
        current: Protection::NONE,
        active: None,
    };
}

pub struct SpaceTable {
    spaces: [Space; MAX_PROCESSES],
}

impl SpaceTable {
    pub const fn new() -> Self {
        Self {
            spaces: [Space::EMPTY; MAX_PROCESSES],
        }
    }

    fn position(&self, root: u64) -> Option<usize> {
        self.spaces.iter().position(|space| space.root == root)
    }

    fn position_or_insert(&mut self, root: u64) -> Option<usize> {
        if let Some(index) = self.position(root) {
            return Some(index);
        }
        let index = self.spaces.iter().position(|space| space.root == 0)?;
        self.spaces[index].root = root;
        Some(index)
    }

    pub fn begin(
        &mut self,
        request: Request,
        active_cpus: u64,
        returners: u64,
        local_cpu: u8,
    ) -> Result<u64, BeginError> {
        if request.root == 0
            || request.pages == 0
            || request.target == Protection::RW && request.kind != TransitionKind::Protect
            || request.target == Protection::RX && request.kind != TransitionKind::Protect
            || active_cpus & !CPU_MASK != 0
            || local_cpu as usize >= CPU_LIMIT
        {
            return Err(BeginError::Invalid);
        }
        let index = self
            .position_or_insert(request.root)
            .ok_or(BeginError::Invalid)?;
        let space = &mut self.spaces[index];
        if space.active.is_some() {
            return Err(BeginError::Busy);
        }
        let sequence = space.sequence.checked_add(1).ok_or(BeginError::Invalid)?;
        let local = 1u64 << local_cpu;
        let transition = Transition {
            request,
            sequence,
            waiting_cpus: active_cpus & !local,
            returners,
            state: match request.kind {
                TransitionKind::Protect => TransitionState::Breaking,
                TransitionKind::Revoke | TransitionKind::Unmap | TransitionKind::End => {
                    TransitionState::Revoking
                }
            },
            previous: space.current,
        };
        space.sequence = sequence;
        space.current = Protection::NONE;
        space.active = Some(transition);
        Ok(sequence)
    }

    fn active_mut(&mut self, root: u64, sequence: u64) -> Option<&mut Transition> {
        let space = &mut self.spaces[self.position(root)?];
        let transition = space.active.as_mut()?;
        (transition.sequence == sequence || cfg!(absd_mutant_runtime_stale_ack))
            .then_some(transition)
    }

    pub fn acknowledge(&mut self, ack: Ack) -> bool {
        if ack.cpu as usize >= CPU_LIMIT {
            return false;
        }
        let sequence_matches = self
            .transition(ack.root)
            .is_some_and(|transition| transition.sequence == ack.sequence)
            || cfg!(absd_mutant_runtime_stale_ack);
        if !sequence_matches {
            return false;
        }
        let Some(transition) = self.active_mut(ack.root, ack.sequence) else {
            return false;
        };
        let bit = 1u64 << ack.cpu;
        if transition.waiting_cpus & bit == 0 && !cfg!(absd_mutant_runtime_duplicate_ack) {
            return false;
        }
        transition.waiting_cpus &= !bit;
        true
    }

    pub fn depart(&mut self, root: u64, sequence: u64, cpu: u8) -> bool {
        if cpu as usize >= CPU_LIMIT {
            return false;
        }
        let Some(transition) = self.active_mut(root, sequence) else {
            return false;
        };
        let bit = 1u64 << cpu;
        if transition.waiting_cpus & bit == 0 {
            return false;
        }
        transition.waiting_cpus &= !bit;
        true
    }

    pub fn return_fence(&mut self, token: ReturnToken) -> Option<ReturnFence> {
        if token.process >= 64 || cfg!(absd_mutant_runtime_skip_return_fence) {
            return None;
        }
        let transition = self.active_mut(token.root, token.sequence)?;
        let bit = 1u64 << token.process;
        if transition.returners & bit == 0 {
            return None;
        }
        transition.returners &= !bit;
        Some(ReturnFence {
            base: transition.request.base,
            pages: transition.request.pages,
        })
    }

    pub fn ready(&self, request: Request) -> Option<bool> {
        let transition = self.transition(request.root)?;
        if transition.request != request {
            return None;
        }
        Some(
            cfg!(absd_mutant_runtime_drop_ack_wait)
                || transition.waiting_cpus == 0 && transition.returners == 0,
        )
    }

    pub fn finish(&mut self, request: Request) -> Option<Completion> {
        let index = self.position(request.root)?;
        let space = &mut self.spaces[index];
        let transition = space.active.as_ref()?;
        if transition.request != request {
            return None;
        }
        if !cfg!(absd_mutant_runtime_drop_ack_wait)
            && (transition.waiting_cpus != 0 || transition.returners != 0)
        {
            return Some(Completion::Pending);
        }
        let sequence = transition.sequence;
        space.current = request.target;
        space.completed = sequence;
        space.active = None;
        Some(Completion::Complete)
    }

    pub fn resume(&self, request: Request) -> Option<u64> {
        let transition = self.transition(request.root)?;
        (transition.request == request).then_some(transition.sequence)
    }

    pub fn transition(&self, root: u64) -> Option<Transition> {
        self.spaces[self.position(root)?].active
    }

    pub fn sequence(&self, root: u64) -> u64 {
        self.position(root)
            .map_or(0, |index| self.spaces[index].sequence)
    }

    pub fn completed(&self, root: u64) -> u64 {
        self.position(root)
            .map_or(0, |index| self.spaces[index].completed)
    }

    pub fn protection(&self, root: u64) -> Protection {
        self.position(root)
            .map_or(Protection::NONE, |index| self.spaces[index].current)
    }

    pub fn quarantined(&self, root: u64) -> bool {
        self.transition(root).is_some()
    }

    pub fn user_access(&self, root: u64, process: u8, cpu: u8, access: Access) -> bool {
        let Some(index) = self.position(root) else {
            return false;
        };
        if cpu as usize >= CPU_LIMIT {
            return false;
        }
        let space = &self.spaces[index];
        if let Some(transition) = space.active {
            if process < 64 && transition.returners & (1u64 << process) != 0 {
                return false;
            }
            if transition.waiting_cpus & (1u64 << cpu) != 0 {
                return transition.previous.allows(access);
            }
        }
        space.current.allows(access)
    }
}

impl Default for SpaceTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReturnRegistration {
    pub token: ReturnToken,
    pub base: u64,
    pub pages: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    New(u64),
    Resume(u64),
}

pub fn validate_publication_resume(
    active: bool,
    published_root: u64,
    published_sequence: u64,
    published_waiting: u64,
    request: Request,
    sequence: u64,
    waiting: u64,
) {
    assert!(active);
    assert_eq!(published_root, request.root);
    assert_eq!(published_sequence, sequence);
    assert_eq!(waiting & !published_waiting, 0);
}

/// CPU-specific operations for one released-lock runtime-memory wait.
/// No process-table, allocator, object or runtime reference crosses the wait.
pub trait WaitWindow {
    type Pin: Copy + Eq;

    fn current_cpu(&self) -> u8;
    fn assert_held(&self, cpu: u8);
    fn wait_pin(&self, cpu: u8) -> Self::Pin;
    fn release(&mut self, cpu: u8);
    fn bounded_pause(&mut self);
    fn acquire(&mut self, cpu: u8);
    fn assert_wait_pin(&self, cpu: u8, pin: Self::Pin);
}

/// Release and reacquire as the CPU that entered the memory call. The bounded
/// pause needs no timer or ACK interrupt to wake a halted processor.
pub fn runtime_memory_wait<W: WaitWindow>(window: &mut W) {
    let cpu = window.current_cpu();
    window.assert_held(cpu);
    let pin = window.wait_pin(cpu);
    window.release(cpu);
    window.bounded_pause();
    window.acquire(cpu);
    window.assert_wait_pin(cpu, pin);
}

pub struct Runtime {
    pub spaces: SpaceTable,
    operation: Option<Request>,
    exit_owner: Option<crate::process::Identity>,
}

impl Runtime {
    pub const fn new() -> Self {
        Self {
            spaces: SpaceTable::new(),
            operation: None,
            exit_owner: None,
        }
    }

    pub fn operation(&self) -> Option<Request> {
        self.operation
    }

    pub fn begin(
        &mut self,
        request: Request,
        active_cpus: u64,
        returners: u64,
        local_cpu: u8,
    ) -> Result<Start, BeginError> {
        if self.exit_owner.is_some() {
            return Err(BeginError::Busy);
        }
        self.begin_request(request, active_cpus, returners, local_cpu)
    }

    fn begin_request(
        &mut self,
        request: Request,
        active_cpus: u64,
        returners: u64,
        local_cpu: u8,
    ) -> Result<Start, BeginError> {
        if let Some(pending) = self.operation {
            if pending != request {
                return Err(BeginError::Busy);
            }
            return self
                .spaces
                .resume(request)
                .map(Start::Resume)
                .ok_or(BeginError::Busy);
        }
        let sequence = self
            .spaces
            .begin(request, active_cpus, returners, local_cpu)?;
        self.operation = Some(request);
        Ok(Start::New(sequence))
    }

    pub fn begin_exit(&mut self, owner: crate::process::Identity) -> bool {
        if let Some(existing) = self.exit_owner {
            return existing == owner;
        }
        if self.operation.is_some() {
            return false;
        }
        self.exit_owner = Some(owner);
        true
    }

    pub fn begin_exit_request(
        &mut self,
        request: Request,
        active_cpus: u64,
        returners: u64,
        local_cpu: u8,
    ) -> Result<Start, BeginError> {
        self.begin_request(request, active_cpus, returners, local_cpu)
    }

    pub fn finish_exit(&mut self) {
        assert!(self.operation.is_none());
        self.exit_owner = None;
    }

    pub fn finish(&mut self, request: Request) -> Option<Completion> {
        let completion = self.spaces.finish(request)?;
        if completion == Completion::Complete {
            self.operation = None;
        }
        Some(completion)
    }
}

impl Default for Runtime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "runtime_memory_tests.rs"]
mod tests;
