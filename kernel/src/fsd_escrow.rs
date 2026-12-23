//! Bounded FSD escrow ownership. Scheduler adapters must validate syscall
//! authority and perform the physical commit; identifier bytes alone grant none.

use crate::object::PipeId;

pub const ACCOUNTS: usize = 6;
pub const LEASES: usize = 48;
pub const LEASES_PER_ACCOUNT: usize = 8;
pub const RESERVATION_TICKS: u64 = 5000;

pub trait Endpoint {
    fn pipe_id(&self) -> PipeId;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IssuerIdentity {
    pub process: u64,
    pub issue: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootConstructorRef {
    pub process: u64,
    pub issue: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountRef {
    pub slot: u8,
    pub issue: u64,
    pub root: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReservationRef {
    pub slot: u8,
    pub issue: u64,
}
impl ReservationRef {
    /// Wire syntax only. Decoding never grants authority or proves liveness.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != crate::syscall::FSD_RESERVATION_BYTES {
            return Err(Error::Invalid);
        }
        let slot = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let issue = u64::from_le_bytes(bytes[8..].try_into().unwrap());
        if slot >= LEASES as u64 || issue == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            slot: slot as u8,
            issue,
        })
    }
    pub fn to_bytes(self) -> [u8; crate::syscall::FSD_RESERVATION_BYTES] {
        let mut bytes = [0; crate::syscall::FSD_RESERVATION_BYTES];
        bytes[..8].copy_from_slice(&u64::from(self.slot).to_le_bytes());
        bytes[8..].copy_from_slice(&self.issue.to_le_bytes());
        bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Local,
    Remote,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceRef {
    Root(RootConstructorRef, Origin),
    Lease(ReservationRef),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetIdentity {
    pub constructor: u64,
    pub process: u64,
    pub token: u64,
    pub account: AccountRef,
}
impl TargetIdentity {
    pub fn to_bytes(self) -> [u8; crate::syscall::FSD_TARGET_BYTES] {
        let words = [
            self.constructor,
            self.process,
            self.token,
            u64::from(self.account.slot),
            self.account.issue,
            self.account.root,
        ];
        let mut bytes = [0; crate::syscall::FSD_TARGET_BYTES];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelReason {
    Requested,
    Expired,
    TargetAborted,
    ConstructorGone,
    SourceFenced,
    AccountClosed,
    IssuerClosed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Preparing,
    Ready,
    Committed,
    Cancelled(CancelReason),
    Retired,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Stale,
    Scope,
    Conflict,
    IssuerClosing,
    SourceFenced,
    AccountClosing,
    AccountCapacity,
    LeaseCapacity,
    ClockExhausted,
    IssueExhausted,
    InvalidPair,
    Allocation,
    State,
    NotReady,
    NotPreparing,
    Expired,
    CommitRefused,
    RetirementPending,
    EffectsUnresolved,
    ClosureUnknown,
}
#[derive(Clone, Copy)]
struct First {
    reference: ReservationRef,
    source: SourceRef,
    serial: u64,
    digest: [u8; 32],
}
/// Kept in the actual Created stage, including after a row tombstone is reused.
/// The scheduler derives identity from the checked Slot/process/account state.
/// Copy snapshots own no resources and never replace validation of that Slot.
#[derive(Clone, Copy)]
pub struct ConstructionReservation {
    identity: TargetIdentity,
    first: Option<First>,
}
impl ConstructionReservation {
    pub const fn new(identity: TargetIdentity) -> Self {
        Self {
            identity,
            first: None,
        }
    }
    pub fn target(&self) -> TargetIdentity {
        self.identity
    }
    pub fn reference(&self) -> Option<ReservationRef> {
        self.first.map(|first| first.reference)
    }
}
#[derive(Clone, Copy)]
struct Issuer {
    identity: IssuerIdentity,
    closing: bool,
}
#[derive(Clone, Copy)]
struct Root {
    reference: RootConstructorRef,
    live: bool,
}
#[derive(Clone, Copy)]
struct Account {
    constructor: RootConstructorRef,
    reference: AccountRef,
    origin: Origin,
    closing: bool,
}
#[derive(Clone, Copy)]
struct Metadata {
    issuer: IssuerIdentity,
    target: TargetIdentity,
    source: SourceRef,
    serial: u64,
    digest: [u8; 32],
    deadline: u64,
    pipes: Option<[PipeId; 2]>,
    finish_digest: Option<[u8; 32]>,
}
struct Row<R> {
    issue: u64,
    metadata: Option<Metadata>,
    phase: Phase,
    pair: Option<[R; 2]>,
    ever_committed: bool,
    fenced: bool,
    consumer: Option<ConsumerStamp>,
}
/// Observation metadata from a successful publication, with no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsumerStamp {
    pub pid: u64,
    pub incarnation: u64,
    pub bound_root: Option<(u64, u64)>,
    pub slot: usize,
}

#[derive(Clone, Copy)]
pub struct AccountingLease {
    pub reference: ReservationRef,
    pub consumer: ConsumerStamp,
    pub account: AccountRef,
    pub source_fenced: bool,
    pub issuer: IssuerIdentity,
    pub source: SourceRef,
    pub constructor_pid: u64,
}

impl<R> Row<R> {
    const fn empty() -> Self {
        Self {
            issue: 0,
            metadata: None,
            phase: Phase::Retired,
            pair: None,
            ever_committed: false,
            fenced: true,
            consumer: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    pub reference: ReservationRef,
    pub issuer: IssuerIdentity,
    pub target: TargetIdentity,
    pub source: SourceRef,
    pub serial: u64,
    pub digest: [u8; 32],
    pub deadline: u64,
    pub pipes: Option<[PipeId; 2]>,
    pub finish_digest: Option<[u8; 32]>,
    pub phase: Phase,
    pub ever_committed: bool,
    pub fenced: bool,
}
impl View {
    /// Explicit version1 wire words; native Rust layout is never exported.
    pub fn status_bytes(
        self,
        physical_objects: u64,
        process_settled: bool,
        process_state: u64,
        server_present: bool,
    ) -> [u8; crate::syscall::FSD_STATUS_BYTES] {
        let mut words = [0u64; 32];
        words[..10].copy_from_slice(&[
            u64::from(self.reference.slot),
            self.reference.issue,
            self.target.constructor,
            self.target.process,
            self.target.token,
            u64::from(self.target.account.slot),
            self.target.account.issue,
            self.target.account.root,
            self.issuer.process,
            self.issuer.issue,
        ]);
        words[10..14].copy_from_slice(&match self.source {
            SourceRef::Root(root, origin) => [
                0,
                root.process,
                root.issue,
                match origin {
                    Origin::Local => 0,
                    Origin::Remote => 1,
                },
            ],
            SourceRef::Lease(reference) => [1, u64::from(reference.slot), reference.issue, 0],
        });
        let (phase, cancel) = match self.phase {
            Phase::Preparing => (0, 0),
            Phase::Ready => (1, 0),
            Phase::Committed => (2, 0),
            Phase::Retired => (4, 0),
            Phase::Cancelled(reason) => (
                3,
                match reason {
                    CancelReason::Requested => 1,
                    CancelReason::Expired => 2,
                    CancelReason::TargetAborted => 3,
                    CancelReason::ConstructorGone => 4,
                    CancelReason::SourceFenced => 5,
                    CancelReason::AccountClosed => 6,
                    CancelReason::IssuerClosed => 7,
                },
            ),
        };
        words[14..24].copy_from_slice(&[
            self.serial,
            self.deadline,
            phase,
            cancel,
            self.ever_committed as u64,
            self.fenced as u64,
            physical_objects,
            process_settled as u64,
            process_state,
            (server_present as u64) | ((self.finish_digest.is_some() as u64) << 1),
        ]);
        for (word, chunk) in words[24..28]
            .iter_mut()
            .zip(self.digest.as_chunks::<8>().0.iter())
        {
            *word = u64::from_le_bytes(*chunk);
        }
        if let Some(digest) = self.finish_digest {
            for (word, chunk) in words[28..].iter_mut().zip(digest.as_chunks::<8>().0.iter()) {
                *word = u64::from_le_bytes(*chunk);
            }
        }
        let mut bytes = [0; crate::syscall::FSD_STATUS_BYTES];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
    pub fn preparation_bytes(self, fresh: bool) -> [u8; crate::syscall::FSD_PREPARED_BYTES] {
        let phase = match self.phase {
            Phase::Preparing => 0,
            Phase::Ready => 1,
            Phase::Committed => 2,
            Phase::Cancelled(_) => 3,
            Phase::Retired => 4,
        };
        let words = [
            u64::from(self.reference.slot),
            self.reference.issue,
            self.deadline,
            phase | ((fresh as u64) << 63),
        ];
        let mut bytes = [0; crate::syscall::FSD_PREPARED_BYTES];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }
}
/// FSD-specific fixed metadata, driven by existing kernel lifecycle turns.
/// Bootstrap calls require init authority in the syscall adapter. Pair callbacks
/// must be finite/non-reentrant and never retain a ProcessTable borrow across
/// endpoint release, which can wake pipe waiters.
pub struct EscrowTable<R> {
    issuer: Option<Issuer>,
    root: Option<Root>,
    accounts: [Option<Account>; ACCOUNTS],
    rows: [Row<R>; LEASES],
    next_issue: u64,
}
impl<R: Endpoint> EscrowTable<R> {
    pub const fn new() -> Self {
        Self {
            issuer: None,
            root: None,
            accounts: [None; ACCOUNTS],
            rows: [const { Row::empty() }; LEASES],
            next_issue: 1,
        }
    }
    fn issue(&mut self) -> Result<u64, Error> {
        let next = self
            .next_issue
            .checked_add(1)
            .ok_or(Error::IssueExhausted)?;
        let issue = self.next_issue;
        self.next_issue = next;
        Ok(issue)
    }
    fn issuer(&self, identity: IssuerIdentity, closing_allowed: bool) -> Result<(), Error> {
        let current = self.issuer.ok_or(Error::Stale)?;
        if current.identity != identity {
            return Err(Error::Stale);
        }
        if current.closing && !closing_allowed {
            return Err(Error::IssuerClosing);
        }
        Ok(())
    }
    /// Called only after resolving the issuer capability in its owning process.
    pub fn validate_issuer(&self, identity: IssuerIdentity) -> Result<(), Error> {
        self.issuer(identity, false)
    }
    /// Metadata only; the adapter still validates the actual init/issuer caller.
    pub fn current_issuer(&self) -> Result<IssuerIdentity, Error> {
        let identity = self.issuer.ok_or(Error::Stale)?.identity;
        self.issuer(identity, false)?;
        Ok(identity)
    }
    /// Registration identity, including a fenced role; this grants no authority.
    pub fn is_registered_constructor(&self, process: u64) -> bool {
        self.root
            .is_some_and(|root| root.reference.process == process)
    }
    pub fn validate_live_account(&self, reference: AccountRef) -> Result<(), Error> {
        self.current_issuer()?;
        if self.account(reference)?.closing {
            return Err(Error::AccountClosing);
        }
        Ok(())
    }
    pub fn current_constructor(&self) -> Result<RootConstructorRef, Error> {
        self.current_issuer()?;
        let root = self.root.ok_or(Error::Stale)?;
        if !root.live {
            return Err(Error::SourceFenced);
        }
        Ok(root.reference)
    }
    fn root(&self, reference: RootConstructorRef) -> Result<Root, Error> {
        let root = self.root.ok_or(Error::Stale)?;
        if root.reference != reference {
            return Err(Error::Stale);
        }
        Ok(root)
    }
    fn account(&self, reference: AccountRef) -> Result<Account, Error> {
        let account = self
            .accounts
            .get(reference.slot as usize)
            .copied()
            .flatten()
            .ok_or(Error::Stale)?;
        if account.reference != reference {
            return Err(Error::Stale);
        }
        Ok(account)
    }
    fn row(&self, reference: ReservationRef) -> Result<&Row<R>, Error> {
        let row = self.rows.get(reference.slot as usize).ok_or(Error::Stale)?;
        if row.issue != reference.issue || row.metadata.is_none() {
            return Err(Error::Stale);
        }
        Ok(row)
    }
    fn view(&self, reference: ReservationRef) -> Result<View, Error> {
        let row = self.row(reference)?;
        let m = row.metadata.ok_or(Error::State)?;
        // fsd cannot decode a pre-commit row that is fenced; every fence of
        // one cancels it in the same step (diag-231 H1a).
        debug_assert!(
            !(matches!(row.phase, Phase::Preparing | Phase::Ready) && row.fenced),
            "escrow row is {:?} and fenced",
            row.phase
        );
        Ok(View {
            reference,
            issuer: m.issuer,
            target: m.target,
            source: m.source,
            serial: m.serial,
            digest: m.digest,
            deadline: m.deadline,
            pipes: m.pipes,
            finish_digest: m.finish_digest,
            phase: row.phase,
            ever_committed: row.ever_committed,
            fenced: row.fenced,
        })
    }
    pub fn enroll_issuer(&mut self, process: u64) -> Result<IssuerIdentity, Error> {
        self.enroll_issuer_with_install(process, |_| Ok(()))
    }
    /// Install the exact child-local authority before publishing its identity.
    /// The adapter must validate init, the owned child and its program first.
    /// On error the installer must leave no capability behind. Issued generations
    /// remain consumed even if installation refuses, so stale values cannot recur.
    pub fn enroll_issuer_with_install(
        &mut self,
        process: u64,
        install: impl FnOnce(IssuerIdentity) -> Result<(), Error>,
    ) -> Result<IssuerIdentity, Error> {
        if process == 0 {
            return Err(Error::Invalid);
        }
        if let Some(issuer) = self.issuer {
            if !issuer.closing {
                return Err(Error::Conflict);
            }
            if self.accounts.iter().any(Option::is_some)
                || self
                    .rows
                    .iter()
                    .any(|row| row.metadata.is_some() && row.phase != Phase::Retired)
            {
                return Err(Error::RetirementPending);
            }
        }
        let identity = IssuerIdentity {
            process,
            issue: self.issue()?,
        };
        install(identity)?;
        self.issuer = Some(Issuer {
            identity,
            closing: false,
        });
        self.root = None;
        Ok(identity)
    }
    pub fn enroll_constructor(
        &mut self,
        issuer: IssuerIdentity,
        process: u64,
    ) -> Result<RootConstructorRef, Error> {
        self.issuer(issuer, false)?;
        if process == 0 {
            return Err(Error::Invalid);
        }
        if let Some(root) = self.root
            && root.live
        {
            return if root.reference.process == process {
                Ok(root.reference)
            } else {
                Err(Error::Conflict)
            };
        }
        let reference = RootConstructorRef {
            process,
            issue: self.issue()?,
        };
        self.root = Some(Root {
            reference,
            live: true,
        });
        Ok(reference)
    }
    /// Called after the actual Created root record is charged. PID alone is
    /// not the association: unclaim may reuse it while old copies still close.
    /// Read-only admission check. It does not reserve a slot or process credit;
    /// actual association is still made only after the Created record exists.
    pub fn check_account_capacity(
        &self,
        constructor: RootConstructorRef,
        origin: Origin,
    ) -> Result<(), Error> {
        if self.current_constructor()? != constructor {
            return Err(Error::Scope);
        }
        let range = match origin {
            Origin::Local => 0..2,
            Origin::Remote => 2..6,
        };
        if self.accounts[range].iter().any(Option::is_none) {
            Ok(())
        } else {
            Err(Error::AccountCapacity)
        }
    }
    pub fn associate_account(
        &mut self,
        root: RootConstructorRef,
        origin: Origin,
        process: u64,
    ) -> Result<AccountRef, Error> {
        self.associate_account_with_stamp(root, origin, process, |_| Ok(()))
    }
    /// Stamp the actual Created root before publishing the association.
    /// A refusing adapter must leave its process record unchanged.
    pub fn associate_account_with_stamp(
        &mut self,
        root: RootConstructorRef,
        origin: Origin,
        process: u64,
        stamp: impl FnOnce(AccountRef) -> Result<(), Error>,
    ) -> Result<AccountRef, Error> {
        let issuer = self.issuer.ok_or(Error::Stale)?;
        self.issuer(issuer.identity, false)?;
        if !self.root(root)?.live {
            return Err(Error::SourceFenced);
        }
        if process == 0 || process == root.process {
            return Err(Error::Invalid);
        }
        let range = match origin {
            Origin::Local => 0..2,
            Origin::Remote => 2..6,
        };
        let slot = range
            .into_iter()
            .find(|&i| self.accounts[i].is_none())
            .ok_or(Error::AccountCapacity)?;
        let reference = AccountRef {
            slot: slot as u8,
            issue: self.issue()?,
            root: process,
        };
        stamp(reference)?;
        self.accounts[slot] = Some(Account {
            constructor: root,
            reference,
            origin,
            closing: false,
        });
        Ok(reference)
    }
    /// Validate a retained association against its exact constructor issue.
    pub fn validate_account(
        &self,
        constructor: RootConstructorRef,
        origin: Origin,
        reference: AccountRef,
    ) -> Result<(), Error> {
        if self.current_constructor()? != constructor {
            return Err(Error::Scope);
        }
        let account = self.account(reference)?;
        if account.closing {
            return Err(Error::AccountClosing);
        }
        if account.constructor != constructor || account.origin != origin {
            return Err(Error::Scope);
        }
        Ok(())
    }
    pub fn release_account(
        &mut self,
        account: AccountRef,
        records_and_pipes_gone: impl FnOnce() -> bool,
    ) -> Result<(), Error> {
        self.account(account)?;
        if self.lease_count(account) != 0 || !records_and_pipes_gone() {
            return Err(Error::RetirementPending);
        }
        self.accounts[account.slot as usize] = None;
        Ok(())
    }
    /// Existing kernel/FSD turns may retire closed associations only after
    /// every lease has retired and actual process/pipe consumers are gone.
    /// This callback must only inspect state: no waits, mutation or reentry.
    pub fn retire_closed_accounts(
        &mut self,
        mut consumers_gone: impl FnMut(AccountRef) -> bool,
    ) -> usize {
        let mut retired = 0;
        for slot in 0..ACCOUNTS {
            let Some(account) = self.accounts[slot] else {
                continue;
            };
            if account.closing
                && self
                    .release_account(account.reference, || consumers_gone(account.reference))
                    .is_ok()
            {
                retired += 1;
            }
        }
        retired
    }
    /// Logical state only; this is not CPU departure or frame reclamation.
    pub fn has_live_state(&self) -> bool {
        self.issuer.is_some_and(|issuer| !issuer.closing)
            || self.root.is_some_and(|root| root.live)
            || self.accounts.iter().any(Option::is_some)
            || self
                .rows
                .iter()
                .any(|row| row.metadata.is_some() && row.phase != Phase::Retired)
    }
    pub fn lease_count(&self, account: AccountRef) -> usize {
        self.rows
            .iter()
            .filter(|row| {
                row.phase != Phase::Retired
                    && row.metadata.is_some_and(|m| m.target.account == account)
            })
            .count()
    }
    fn source(
        &self,
        source: SourceRef,
        target: TargetIdentity,
        issuer: IssuerIdentity,
    ) -> Result<(), Error> {
        let account = self.account(target.account)?;
        if account.closing {
            return Err(Error::AccountClosing);
        }
        match source {
            SourceRef::Root(root, origin) => {
                if !self.root(root)?.live {
                    return Err(Error::SourceFenced);
                }
                if account.constructor != root
                    || root.process != target.constructor
                    || account.origin != origin
                    || target.account.root != target.process
                {
                    return Err(Error::Scope);
                }
            }
            SourceRef::Lease(reference) => {
                let row = self.row(reference)?;
                let m = row.metadata.ok_or(Error::State)?;
                if row.phase != Phase::Committed || row.fenced {
                    return Err(Error::SourceFenced);
                }
                if m.issuer != issuer
                    || m.target.process != target.constructor
                    || m.target.account != target.account
                {
                    return Err(Error::Scope);
                }
            }
        }
        Ok(())
    }
    /// Root origin is derived from the real Created account, never from an
    /// issuer-supplied LOCAL/REMOTE choice. Descendant targets cannot use it.
    pub fn root_preparation_source(&self, target: TargetIdentity) -> Result<SourceRef, Error> {
        let constructor = self.current_constructor()?;
        let account = self.account(target.account)?;
        if account.closing {
            return Err(Error::AccountClosing);
        }
        if constructor.process != target.constructor
            || account.constructor != constructor
            || target.account.root != target.process
        {
            return Err(Error::Scope);
        }
        Ok(SourceRef::Root(constructor, account.origin))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        issuer: IssuerIdentity,
        source: SourceRef,
        construction: &mut ConstructionReservation,
        serial: u64,
        digest: [u8; 32],
        now: u64,
    ) -> Result<ReservationRef, Error> {
        self.issuer(issuer, true)?;
        let target = construction.identity;
        if construction.first.is_none()
            && let Some((slot, row)) = self
                .rows
                .iter()
                .enumerate()
                .find(|(_, row)| row.metadata.is_some_and(|m| m.target == target))
        {
            let metadata = row.metadata.ok_or(Error::State)?;
            if metadata.issuer != issuer
                || metadata.source != source
                || metadata.serial != serial
                || metadata.digest != digest
            {
                return Err(Error::Conflict);
            }
            construction.first = Some(First {
                reference: ReservationRef {
                    slot: slot as u8,
                    issue: row.issue,
                },
                source,
                serial,
                digest,
            });
        }
        if let Some(first) = construction.first {
            if first.source != source || first.serial != serial || first.digest != digest {
                return Err(Error::Conflict);
            }
            let row = self.row(first.reference)?;
            let m = row.metadata.ok_or(Error::State)?;
            if m.target != target
                || m.issuer != issuer
                || m.source != source
                || m.serial != serial
                || m.digest != digest
            {
                return Err(Error::Scope);
            }
            if matches!(row.phase, Phase::Preparing | Phase::Ready) && now >= m.deadline {
                self.cancel_row(first.reference.slot as usize, CancelReason::Expired)?;
            }
            return Ok(first.reference);
        }
        self.issuer(issuer, false)?;
        if target.process == 0
            || target.constructor == 0
            || target.token == 0
            || target.process == target.constructor
        {
            return Err(Error::Invalid);
        }
        self.source(source, target, issuer)?;
        if self.lease_count(target.account) >= LEASES_PER_ACCOUNT {
            return Err(Error::LeaseCapacity);
        }
        let slot = self
            .rows
            .iter()
            .position(|row| row.metadata.is_none() || row.phase == Phase::Retired)
            .ok_or(Error::LeaseCapacity)?;
        let deadline = now
            .checked_add(RESERVATION_TICKS)
            .ok_or(Error::ClockExhausted)?;
        let reference = ReservationRef {
            slot: slot as u8,
            issue: self.issue()?,
        };
        self.rows[slot] = Row {
            issue: reference.issue,
            metadata: Some(Metadata {
                issuer,
                target,
                source,
                serial,
                digest,
                deadline,
                pipes: None,
                finish_digest: None,
            }),
            phase: Phase::Preparing,
            pair: None,
            ever_committed: false,
            fenced: false,
            consumer: None,
        };
        construction.first = Some(First {
            reference,
            source,
            serial,
            digest,
        });
        Ok(reference)
    }
    /// Recover the first accepted request before consulting its possibly retired
    /// Created slot. This query never allocates, extends a deadline or revives a
    /// cancelled row. A missing record still requires a real loaded Slot.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_preparation(
        &mut self,
        issuer: IssuerIdentity,
        constructor: u64,
        token: u64,
        source: SourceRef,
        serial: u64,
        digest: [u8; 32],
        now: u64,
    ) -> Result<Option<View>, Error> {
        self.issuer(issuer, true)?;
        let Some((slot, row)) = self.rows.iter().enumerate().find(|(_, row)| {
            row.metadata
                .is_some_and(|m| m.target.constructor == constructor && m.target.token == token)
        }) else {
            return Ok(None);
        };
        let metadata = row.metadata.ok_or(Error::State)?;
        if metadata.issuer != issuer {
            return Err(Error::Scope);
        }
        if metadata.source != source || metadata.serial != serial || metadata.digest != digest {
            return Err(Error::Conflict);
        }
        let reference = ReservationRef {
            slot: slot as u8,
            issue: row.issue,
        };
        if matches!(row.phase, Phase::Preparing | Phase::Ready) && now >= metadata.deadline {
            self.cancel_row(slot, CancelReason::Expired)?;
        }
        self.view(reference).map(Some)
    }
    /// Allocation may only add physical transports to a live PREPARING row.
    /// The adapter separately revalidates its actual full-LOAD staging owner.
    pub fn preparing(
        &mut self,
        issuer: IssuerIdentity,
        reference: ReservationRef,
        now: u64,
    ) -> Result<View, Error> {
        self.issuer(issuer, false)?;
        let view = self.view(reference)?;
        if view.issuer != issuer {
            return Err(Error::Scope);
        }
        match view.phase {
            Phase::Preparing => {}
            Phase::Cancelled(CancelReason::Expired) => return Err(Error::Expired),
            _ => return Err(Error::NotPreparing),
        }
        if now >= view.deadline {
            self.cancel_row(reference.slot as usize, CancelReason::Expired)?;
            return Err(Error::Expired);
        }
        self.source(view.source, view.target, issuer)?;
        Ok(view)
    }
    /// Accepted preparation already owns its original row and deadline. Only
    /// the authenticated issuer may finish it; a retry never moves twice.
    #[allow(clippy::too_many_arguments)]
    pub fn finish(
        &mut self,
        issuer: IssuerIdentity,
        reference: ReservationRef,
        target: TargetIdentity,
        finish_digest: [u8; 32],
        now: u64,
        move_pair: impl FnOnce() -> Result<[R; 2], Error>,
    ) -> Result<(), Error> {
        self.issuer(issuer, true)?;
        let view = self.view(reference)?;
        if view.issuer != issuer || view.target != target {
            return Err(Error::Scope);
        }
        if view
            .finish_digest
            .is_some_and(|recorded| recorded != finish_digest)
        {
            return Err(Error::Conflict);
        }
        if matches!(view.phase, Phase::Preparing | Phase::Ready) && now >= view.deadline {
            self.cancel_row(reference.slot as usize, CancelReason::Expired)?;
            return Err(Error::Expired);
        }
        match view.phase {
            Phase::Ready | Phase::Committed => return Ok(()),
            Phase::Cancelled(CancelReason::Expired) => return Err(Error::Expired),
            Phase::Preparing => {}
            _ => return Err(Error::NotPreparing),
        }
        self.issuer(issuer, false)?;
        self.source(view.source, view.target, issuer)?;
        let pair = move_pair()?;
        let pipes = [pair[0].pipe_id(), pair[1].pipe_id()];
        if pipes[0] == pipes[1] {
            return Err(Error::InvalidPair);
        }
        let row = &mut self.rows[reference.slot as usize];
        let metadata = row.metadata.as_mut().ok_or(Error::State)?;
        metadata.pipes = Some(pipes);
        metadata.finish_digest = Some(finish_digest);
        row.pair = Some(pair);
        row.phase = Phase::Ready;
        Ok(())
    }
    /// Convenience for older ready-state unit schedules only. Runtime
    /// producers must obtain their PREPARING charge before creating effects.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create(
        &mut self,
        issuer: IssuerIdentity,
        source: SourceRef,
        construction: &mut ConstructionReservation,
        serial: u64,
        digest: [u8; 32],
        now: u64,
        move_pair: impl FnOnce() -> Result<[R; 2], Error>,
    ) -> Result<ReservationRef, Error> {
        let reference = self.prepare(issuer, source, construction, serial, digest, now)?;
        if self.view(reference)?.phase == Phase::Preparing {
            self.finish(
                issuer,
                reference,
                construction.target(),
                [0; 32],
                now,
                move_pair,
            )?;
        }
        Ok(reference)
    }
    pub fn commit(
        &mut self,
        issuer: IssuerIdentity,
        construction: &ConstructionReservation,
        reference: ReservationRef,
        now: u64,
        install_and_publish: impl FnOnce([R; 2]) -> Result<(), [R; 2]>,
    ) -> Result<(), Error> {
        self.issuer(issuer, false)?;
        if construction.reference() != Some(reference) {
            return Err(Error::Scope);
        }
        let view = self.view(reference)?;
        if view.issuer != issuer || view.target != construction.identity {
            return Err(Error::Scope);
        }
        match view.phase {
            Phase::Ready => {}
            Phase::Cancelled(CancelReason::Expired) => return Err(Error::Expired),
            _ => return Err(Error::NotReady),
        }
        if now >= view.deadline {
            self.cancel_row(reference.slot as usize, CancelReason::Expired)?;
            return Err(Error::Expired);
        }
        self.source(view.source, view.target, issuer)?;
        let pair = self.rows[reference.slot as usize]
            .pair
            .take()
            .ok_or(Error::State)?;
        match install_and_publish(pair) {
            Ok(()) => {
                self.rows[reference.slot as usize].ever_committed = true;
                self.rows[reference.slot as usize].phase = Phase::Committed;
                Ok(())
            }
            Err(pair) => {
                self.rows[reference.slot as usize].pair = Some(pair);
                Err(Error::CommitRefused)
            }
        }
    }
    /// The kernel adapter calls this in the same serialized turn as successful
    /// redemption, with identity captured during the actual child publication.
    pub fn record_consumer(&mut self, reference: ReservationRef, consumer: ConsumerStamp) {
        let row = &mut self.rows[reference.slot as usize];
        assert_eq!(row.issue, reference.issue);
        assert_eq!(row.phase, Phase::Committed);
        assert_eq!(row.metadata.unwrap().target.process, consumer.pid);
        assert_ne!(consumer.incarnation, 0);
        assert!(row.consumer.is_none());
        row.consumer = Some(consumer);
    }

    pub fn accounting_lease(&self, slot: usize) -> Option<AccountingLease> {
        let row = self.rows.get(slot)?;
        if row.phase != Phase::Committed {
            return None;
        }
        let metadata = row.metadata?;
        Some(AccountingLease {
            reference: ReservationRef {
                slot: slot as u8,
                issue: row.issue,
            },
            consumer: row.consumer?,
            account: metadata.target.account,
            source_fenced: row.fenced,
            issuer: metadata.issuer,
            source: metadata.source,
            constructor_pid: metadata.target.constructor,
        })
    }

    pub fn status(
        &self,
        constructor: u64,
        token: u64,
        reference: ReservationRef,
    ) -> Result<View, Error> {
        let view = self.view(reference)?;
        if view.target.constructor != constructor || view.target.token != token {
            return Err(Error::Scope);
        }
        Ok(view)
    }
    pub fn status_for_issuer(
        &self,
        issuer: IssuerIdentity,
        slot: usize,
    ) -> Result<Option<View>, Error> {
        self.issuer(issuer, true)?;
        let row = self.rows.get(slot).ok_or(Error::Invalid)?;
        if !row.metadata.is_some_and(|m| m.issuer == issuer) {
            return Ok(None);
        }
        self.view(ReservationRef {
            slot: slot as u8,
            issue: row.issue,
        })
        .map(Some)
    }
    /// One bounded observation may expire only this issuer-owned row. Root
    /// effect charges and physical closure obligations remain independent.
    pub fn observe(
        &mut self,
        issuer: IssuerIdentity,
        slot: usize,
        now: u64,
    ) -> Result<Option<View>, Error> {
        let Some(view) = self.status_for_issuer(issuer, slot)? else {
            return Ok(None);
        };
        if matches!(view.phase, Phase::Preparing | Phase::Ready) && now >= view.deadline {
            self.cancel_row(slot, CancelReason::Expired)?;
        }
        self.status_for_issuer(issuer, slot)
    }
    fn cancel_row(&mut self, slot: usize, reason: CancelReason) -> Result<bool, Error> {
        let row = &mut self.rows[slot];
        if !matches!(row.phase, Phase::Preparing | Phase::Ready) {
            return Ok(false);
        }
        let pair = row.pair.take();
        row.phase = Phase::Cancelled(reason);
        row.fenced = true;
        drop(pair);
        Ok(true)
    }
    pub fn cancel(
        &mut self,
        constructor: u64,
        token: u64,
        reference: ReservationRef,
    ) -> Result<Phase, Error> {
        self.status(constructor, token, reference)?;
        self.cancel_row(reference.slot as usize, CancelReason::Requested)?;
        Ok(self.rows[reference.slot as usize].phase)
    }
    pub fn cancel_target(&mut self, target: TargetIdentity) -> Result<usize, Error> {
        let mut count = 0;
        for slot in 0..LEASES {
            if self.rows[slot].metadata.is_some_and(|m| m.target == target) {
                count += self.cancel_row(slot, CancelReason::TargetAborted)? as usize;
            }
        }
        Ok(count)
    }
    pub fn cancel_constructor(&mut self, constructor: u64) -> Result<usize, Error> {
        if let Some(root) = self.root.as_mut()
            && root.reference.process == constructor
        {
            root.live = false;
        }
        let mut count = 0;
        for slot in 0..LEASES {
            if self.rows[slot]
                .metadata
                .is_some_and(|m| m.target.process == constructor)
            {
                // A target that ends before commit can never be published:
                // cancel it, so no row is ever Preparing/Ready and fenced.
                if self.cancel_row(slot, CancelReason::TargetAborted)? {
                    count += 1;
                } else {
                    self.rows[slot].fenced = true;
                }
            }
        }
        for slot in 0..LEASES {
            if self.rows[slot]
                .metadata
                .is_some_and(|m| m.target.constructor == constructor)
            {
                count += self.cancel_row(slot, CancelReason::ConstructorGone)? as usize;
            }
        }
        Ok(count)
    }
    pub fn close_account(&mut self, account: AccountRef) -> Result<usize, Error> {
        self.account(account)?;
        self.accounts[account.slot as usize]
            .as_mut()
            .ok_or(Error::State)?
            .closing = true;
        let mut count = 0;
        for slot in 0..LEASES {
            if self.rows[slot]
                .metadata
                .is_some_and(|m| m.target.account == account)
            {
                self.rows[slot].fenced = true;
                count += self.cancel_row(slot, CancelReason::AccountClosed)? as usize;
            }
        }
        Ok(count)
    }
    pub fn fence_source(
        &mut self,
        issuer: IssuerIdentity,
        source: SourceRef,
    ) -> Result<usize, Error> {
        self.issuer(issuer, true)?;
        match source {
            SourceRef::Root(reference, _) => {
                self.root(reference)?;
                self.root.as_mut().ok_or(Error::State)?.live = false;
            }
            SourceRef::Lease(reference) => {
                let row = self.row(reference)?;
                if row.metadata.ok_or(Error::State)?.issuer != issuer {
                    return Err(Error::Scope);
                }
                if !matches!(row.phase, Phase::Committed | Phase::Retired) {
                    return Err(Error::SourceFenced);
                }
                self.rows[reference.slot as usize].fenced = true;
            }
        }
        let mut count = 0;
        for slot in 0..LEASES {
            let matches = self.rows[slot]
                .metadata
                .is_some_and(|m| match (m.source, source) {
                    (SourceRef::Root(a, _), SourceRef::Root(b, _)) => a == b,
                    (a, b) => a == b,
                });
            if matches {
                count += self.cancel_row(slot, CancelReason::SourceFenced)? as usize;
            }
        }
        Ok(count)
    }
    /// Kernel-only lifecycle hook. PID and account come from the actual
    /// process record under the BKL, never from a service frame.
    pub fn fence_process(
        &mut self,
        process: u64,
        account: Option<AccountRef>,
    ) -> Result<usize, Error> {
        let mut count = 0;
        if let Some(issuer) = self.issuer
            && issuer.identity.process == process
        {
            count += self.close_issuer(issuer.identity)?;
        }
        count += self.cancel_constructor(process)?;
        if let Some(account) = account
            && account.root == process
        {
            count += self.close_account(account)?;
        }
        Ok(count)
    }
    pub fn close_issuer(&mut self, issuer: IssuerIdentity) -> Result<usize, Error> {
        self.issuer(issuer, true)?;
        self.issuer.as_mut().ok_or(Error::State)?.closing = true;
        if let Some(root) = self.root.as_mut() {
            root.live = false;
        }
        let mut count = 0;
        for slot in 0..LEASES {
            if self.rows[slot].metadata.is_some_and(|m| m.issuer == issuer) {
                self.rows[slot].fenced = true;
                count += self.cancel_row(slot, CancelReason::IssuerClosed)? as usize;
            }
        }
        Ok(count)
    }
    pub fn expire(&mut self, now: u64) -> Result<usize, Error> {
        let mut count = 0;
        for slot in 0..LEASES {
            if self.rows[slot].metadata.is_some_and(|m| now >= m.deadline) {
                count += self.cancel_row(slot, CancelReason::Expired)? as usize;
            }
        }
        Ok(count)
    }
    pub fn retire(
        &mut self,
        issuer: IssuerIdentity,
        reference: ReservationRef,
        effects_settled: bool,
        mut objects_gone: impl FnMut(View) -> Result<bool, ()>,
    ) -> Result<(), Error> {
        self.issuer(issuer, true)?;
        let view = self.view(reference)?;
        if view.issuer != issuer {
            return Err(Error::Scope);
        }
        if view.phase == Phase::Retired {
            return Ok(());
        }
        if matches!(view.phase, Phase::Preparing | Phase::Ready)
            || (view.phase == Phase::Committed && !view.fenced)
        {
            return Err(Error::RetirementPending);
        }
        // Physical closure is observed by full account/reservation identity,
        // independently of whether the row ever recorded endpoint metadata.
        if !objects_gone(view).map_err(|_| Error::ClosureUnknown)? {
            return Err(Error::RetirementPending);
        }
        let never_had_child_effects =
            matches!(view.phase, Phase::Cancelled(_)) && matches!(view.source, SourceRef::Lease(_));
        if !effects_settled && !never_had_child_effects {
            return Err(Error::EffectsUnresolved);
        }
        if self.rows[reference.slot as usize].pair.is_some() {
            return Err(Error::State);
        }
        self.rows[reference.slot as usize].phase = Phase::Retired;
        Ok(())
    }
    /// Kernel-only issuer-loss cleanup, restricted to never-redeemed child
    /// reserves. Committed/root effects still need the existing recovery owner.
    pub fn retire_cancelled_after_issuer_loss(
        &mut self,
        reference: ReservationRef,
        objects_gone: impl FnMut(View) -> Result<bool, ()>,
    ) -> Result<(), Error> {
        let view = self.view(reference)?;
        self.issuer(view.issuer, true)?;
        if !self.issuer.ok_or(Error::Stale)?.closing {
            return Err(Error::IssuerClosing);
        }
        if !matches!(view.phase, Phase::Cancelled(_)) || !matches!(view.source, SourceRef::Lease(_))
        {
            return Err(Error::EffectsUnresolved);
        }
        self.retire(view.issuer, reference, false, objects_gone)
    }
}
impl<R: Endpoint> Default for EscrowTable<R> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
// For the process-table composition test in `crate::fsd_escrow_process_tests`.
#[cfg(test)]
pub(crate) use tests::{End, close_servers, pair, target};
