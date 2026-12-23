//! Process accounting under the process table and frame allocator lock.
use crate::handle::HandleError;
use crate::process::{Identity, Process, ProcessState, ProcessTable, StopState};
use absd_abi::status::{self as abi, UNKNOWN_CPU};
use absd_abi::syscall::ERROR_TIMEOUT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CpuTime {
    total: u64,
    since: Option<u64>,
}

impl CpuTime {
    pub const ZERO: Self = Self {
        total: 0,
        since: None,
    };

    pub fn dispatch(&mut self, now: u64) {
        debug_assert!(self.since.is_none());
        self.since = Some(now);
    }

    pub fn depart(&mut self, now: u64) {
        self.total = self.read(now, true);
        self.since = None;
    }

    pub fn read(&self, now: u64, claimed: bool) -> u64 {
        match self.since {
            Some(start) => now
                .checked_sub(start)
                .map_or(UNKNOWN_CPU, |delta| self.total.saturating_add(delta)),
            None if claimed => UNKNOWN_CPU,
            None => self.total,
        }
    }
}

pub fn system_scope(caller: &Process, handle: u64) -> Result<bool, HandleError> {
    if handle == 0 {
        return Ok(false);
    }
    crate::kernel_log::authorize_reader_for(&caller.handles, handle, false)?;
    Ok(true)
}

pub fn own_row(caller: &Process, row: &Process) -> bool {
    match caller.bound_root() {
        Some(root) => row.bound_root() == Some(root),
        None => caller.identity() == row.identity(),
    }
}

pub fn visible(caller: &Process, row: &Process, system: bool) -> bool {
    row.state != ProcessState::Empty && row.published() && (system || own_row(caller, row))
}

/// The identity and scope of an obligation stored by its existing owner.
/// The slot is only a hint for checking whether the consumer is still active.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Consumer {
    pub identity: Identity,
    pub account: Option<Identity>,
    slot: usize,
}

impl Consumer {
    pub const fn capture(process: &Process, slot: usize) -> Self {
        Self {
            identity: process.identity(),
            account: process.bound_root(),
            slot,
        }
    }

    pub fn active(self, table: &ProcessTable) -> bool {
        let row = &table.entries[self.slot];
        row.identity() == self.identity
            && row.published()
            && !row.is_retiring()
            && row.end_outcome().is_none()
    }
}

impl From<crate::fsd_escrow::ConsumerStamp> for Consumer {
    fn from(stamp: crate::fsd_escrow::ConsumerStamp) -> Self {
        Self {
            identity: Identity {
                pid: stamp.pid,
                incarnation: stamp.incarnation,
            },
            account: stamp
                .bound_root
                .map(|(pid, incarnation)| Identity { pid, incarnation }),
            slot: stamp.slot,
        }
    }
}

impl From<Consumer> for crate::fsd_escrow::ConsumerStamp {
    fn from(consumer: Consumer) -> Self {
        Self {
            pid: consumer.identity.pid,
            incarnation: consumer.identity.incarnation,
            bound_root: consumer.account.map(|id| (id.pid, id.incarnation)),
            slot: consumer.slot,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    All,
    Exact { boot: [u8; 16], incarnation: u64 },
}

impl Selection {
    pub fn decode(bytes: &[u8; abi::ACCOUNTING_REQUEST_BYTES]) -> Option<Self> {
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if !matches!(word(0), abi::ACCOUNTING_V2 | abi::ACCOUNTING_V3) {
            return None;
        }
        let incarnation = word(8);
        let boot = bytes[16..].try_into().unwrap();
        match incarnation {
            0 if boot == [0; 16] => Some(Self::All),
            0 => None,
            _ => Some(Self::Exact { boot, incarnation }),
        }
    }

    pub const fn incarnation(self) -> u64 {
        match self {
            Self::All => 0,
            Self::Exact { incarnation, .. } => incarnation,
        }
    }

    pub fn check_boot(self, boot: Option<[u8; 16]>) -> Result<(), i64> {
        match (self, boot) {
            (Self::All, _) => Ok(()),
            (Self::Exact { .. }, None) => Err(absd_abi::syscall::ERROR_NOT_IMPLEMENTED),
            (Self::Exact { boot: expected, .. }, Some(actual)) if expected == actual => Ok(()),
            _ => Err(absd_abi::syscall::ERROR_STALE),
        }
    }

    pub fn includes(self, consumer: Consumer, caller: &Process, system: bool) -> bool {
        (self == Self::All || self.incarnation() == consumer.identity.incarnation)
            && (system
                || match caller.bound_root() {
                    Some(root) => consumer.account == Some(root),
                    None => consumer.identity == caller.identity(),
                })
    }

    pub fn includes_process(
        self,
        row: &Process,
        slot: usize,
        caller: &Process,
        system: bool,
    ) -> bool {
        row.state != ProcessState::Empty
            && row.published()
            && self.includes(Consumer::capture(row, slot), caller, system)
    }
}

const PERIOD: u64 = 1000;
const MAX_GAP: u64 = 1500;
const SCALE: u64 = 1 << 20;
// (1 - exp(-1 / tau)) times SCALE, rounded, for tau = 60/300/900 s.
const COEFFICIENTS: [u64; 3] = [17331, 3489, 1164];

pub struct Load {
    last: Option<u64>,
    measured: bool,
    averages: [u64; 3],
}

impl Load {
    pub const EMPTY: Self = Self {
        last: None,
        measured: false,
        averages: [0; 3],
    };

    pub fn sample(&mut self, now: u64, runnable: impl FnOnce() -> u64) {
        let elapsed = self.last.and_then(|last| now.checked_sub(last));
        match elapsed {
            Some(delta) if delta < PERIOD => return,
            Some(delta) if delta <= MAX_GAP => {
                let demand = runnable() * SCALE;
                for (avg, coefficient) in self.averages.iter_mut().zip(COEFFICIENTS) {
                    *avg =
                        (*avg * (SCALE - coefficient) + demand * coefficient + SCALE / 2) / SCALE;
                }
                self.measured = true;
            }
            _ => *self = Self::EMPTY,
        }
        self.last = Some(now);
    }

    pub fn read(&self, now: u64) -> Option<[u64; 3]> {
        let age = now.checked_sub(self.last?)?;
        (self.measured && age <= MAX_GAP).then(|| {
            self.averages
                .map(|value| (value * 1000 + SCALE / 2) / SCALE)
        })
    }
}

pub fn runnable(table: &ProcessTable) -> u64 {
    table
        .entries
        .iter()
        .filter(|p| {
            p.is_runnable()
                || (p.state == ProcessState::Running
                    && p.stop == StopState::Active
                    && p.cpu_owner.is_some())
        })
        .count() as u64
}

pub fn init_reader(caller: &Process, handle: u64) -> Result<(), HandleError> {
    if !system_scope(caller, handle)? {
        return Err(HandleError::Rights);
    }
    Ok(())
}

pub fn init_publisher(process: &Process) -> bool {
    crate::kernel_log::root_init_role(process.pid, process.parent, process.program)
}

#[derive(Clone, Copy)]
pub struct Publication {
    init: Identity,
    pub tick: u64,
    report: abi::InitReport,
    pub children: [Option<Identity>; abi::SERVICE_COUNT],
}

fn service_child(table: &ProcessTable, init: Identity, pid: u64) -> Option<Identity> {
    let process = &table.entries[table.slot_of(pid)?];
    (process.parent == init.pid
        && process.published()
        && !process.is_retiring()
        && process.end_outcome().is_none())
    .then(|| process.identity())
}

impl Publication {
    pub fn capture(
        table: &ProcessTable,
        init: Identity,
        tick: u64,
        report: abi::InitReport,
    ) -> Self {
        let children = report.map(|row| service_child(table, init, row.pid));
        Self {
            init,
            tick,
            report,
            children,
        }
    }

    pub fn current(self, table: &ProcessTable, tick: u64) -> Result<abi::InitReport, i64> {
        if tick
            .checked_sub(self.tick)
            .is_none_or(|age| age > abi::INIT_MAX_AGE_TICKS)
        {
            return Err(ERROR_TIMEOUT);
        }
        let init = table
            .slot_of(self.init.pid)
            .map(|slot| &table.entries[slot]);
        if init.is_none_or(|p| {
            p.identity() != self.init || p.is_retiring() || p.end_outcome().is_some()
        }) {
            return Err(ERROR_TIMEOUT);
        }
        let mut report = self.report;
        for (row, identity) in report.iter_mut().zip(self.children) {
            if row.pid != 0
                && (identity.is_none() || service_child(table, self.init, row.pid) != identity)
            {
                *row = abi::Service::UNKNOWN;
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{Object, RIGHT_READ, RIGHT_WRITE};
    use crate::process::KERNEL_PARENT;

    #[test]
    fn grant_refusals_apply_to_both_system_queries() {
        let mut caller = Process::EMPTY;
        let console = caller.handles.insert(Object::Console, RIGHT_WRITE).unwrap();
        let unrelated = caller.handles.insert(Object::Console, RIGHT_READ).unwrap();
        let reduced = caller.handles.insert(Object::Diagnostics, 0).unwrap();
        let revoked = caller
            .handles
            .insert(Object::Diagnostics, RIGHT_READ)
            .unwrap();
        caller.handles.close(revoked).unwrap();
        let grant = caller
            .handles
            .insert(Object::Diagnostics, RIGHT_READ)
            .unwrap();
        assert_eq!(system_scope(&caller, 0), Ok(false));
        assert_eq!(init_reader(&caller, 0), Err(HandleError::Rights));
        for (handle, expected) in [
            (console, HandleError::Rights),
            (unrelated, HandleError::Rights),
            (reduced, HandleError::Rights),
            (revoked, HandleError::Invalid),
        ] {
            assert_eq!(system_scope(&caller, handle), Err(expected));
            assert_eq!(init_reader(&caller, handle), Err(expected));
        }
        assert_eq!(system_scope(&caller, grant), Ok(true));
        assert_eq!(init_reader(&caller, grant), Ok(()));
    }

    #[test]
    fn account_filter_checks_incarnation_and_published_custody() {
        let mut table = ProcessTable::boxed_for_test();
        let caller_slot = table.claim(KERNEL_PARENT, 0).unwrap();
        let caller_pid = table.entries[caller_slot].pid;
        let other_slot = table.claim(caller_pid, 0).unwrap();
        let [caller, other, ..] = &mut table.entries;
        assert_eq!(other_slot, 1);
        caller.state = ProcessState::Running;
        other.state = ProcessState::Runnable;
        assert!(visible(caller, caller, false));
        assert!(
            !visible(caller, other, false),
            "unbound parentage is irrelevant"
        );
        caller.bound_account = caller_pid;
        caller.bound_incarnation = caller.incarnation;
        other.bound_account = caller_pid;
        other.bound_incarnation = caller.incarnation + 1;
        assert!(!visible(caller, other, false));
        assert!(visible(caller, other, true));
        other.bound_incarnation = caller.incarnation;
        assert!(visible(caller, other, false));
        other.state = ProcessState::Exited;
        assert!(visible(caller, other, false));
        other.state = ProcessState::Created;
        assert!(!visible(caller, other, true));
    }

    #[test]
    fn v3_selection_hides_foreign_and_recycled_identity() {
        let mut table = ProcessTable::boxed_for_test();
        let caller = table.claim(KERNEL_PARENT, 0).unwrap();
        let slot = table.claim(KERNEL_PARENT, 0).unwrap();
        let old = table.entries[slot].identity();
        table.entries[slot].state = ProcessState::Runnable;
        let boot = [3; 16];
        let mut bytes = [0; abi::ACCOUNTING_REQUEST_BYTES];
        bytes[..8].copy_from_slice(&abi::ACCOUNTING_V3.to_le_bytes());
        bytes[8..16].copy_from_slice(&old.incarnation.to_le_bytes());
        bytes[16..].copy_from_slice(&boot);
        let selection = Selection::decode(&bytes).unwrap();
        assert_eq!(selection.check_boot(Some(boot)), Ok(()));
        let includes = |table: &ProcessTable, system| {
            selection.includes_process(&table.entries[slot], slot, &table.entries[caller], system)
        };
        assert!(!includes(&table, false));
        assert!(includes(&table, true));
        let retained = Consumer::capture(&table.entries[slot], slot);
        table.entries[slot].state = ProcessState::Exited;
        table.release(slot);
        table.reuse_pid_for_test(old.pid);
        assert_eq!(table.claim(KERNEL_PARENT, 0).unwrap(), slot);
        table.entries[slot].state = ProcessState::Runnable;
        assert_eq!(table.entries[slot].pid, old.pid);
        assert!(!includes(&table, true));
        assert!(selection.includes(retained, &table.entries[caller], true));
        assert!(!selection.includes(retained, &table.entries[caller], false));
    }

    #[test]
    fn adoption_changes_current_parent_and_preserves_creation_actor() {
        use crate::process::{CreationKind, CreationRight, SpawnBinding};
        let mut table = ProcessTable::boxed_for_test();
        let init = table.claim(KERNEL_PARENT, 0).unwrap();
        table.entries[init].state = ProcessState::Runnable;
        let creator = table.claim(KERNEL_PARENT, 0).unwrap();
        let identity = table.entries[creator].identity();
        table.entries[creator].state = ProcessState::Runnable;
        let right = CreationRight::for_caller(&table, creator, CreationKind::Legacy);
        let child = table
            .claim_created(right, 0, u64::MAX - 1, SpawnBinding::Inherit)
            .unwrap();
        assert_eq!(
            table.entries[child].parent_incarnation,
            identity.incarnation
        );
        table.entries[creator].state = ProcessState::Exited;
        assert_eq!(table.reparent_children_to_live_init(identity.pid), Some(1));
        assert_eq!(
            table.entries[child].parent_incarnation,
            table.entries[init].incarnation
        );
        assert_eq!(
            table.entries[child].creation_origin.unwrap().creator,
            Some(identity)
        );
    }

    #[test]
    fn counter_freezes_on_departure_and_reused_slot_starts_clean() {
        let mut table = ProcessTable::boxed_for_test();
        let slot = table.claim(KERNEL_PARENT, 0).unwrap();
        let process = &mut table.entries[slot];
        let identity = process.identity();
        process.state = ProcessState::Runnable;
        let first = process.claim_cpu(0);
        process.cpu_time.dispatch(100);
        assert_eq!(process.cpu_time.read(106, true), 6);
        process.cpu_time.depart(109);
        process.depart_cpu(first);
        assert_eq!(process.cpu_time.read(333, false), 9);
        process.state = ProcessState::Runnable;
        let second = process.claim_cpu(1);
        process.cpu_time.dispatch(400);
        assert_eq!(process.cpu_time.read(399, true), UNKNOWN_CPU);
        process.cpu_time.depart(405);
        process.depart_cpu(second);
        process.state = ProcessState::Exited;
        assert_eq!(process.cpu_time.read(700, false), 14);
        table.release(slot);
        table.reuse_pid_for_test(identity.pid);
        let replacement = table.claim(KERNEL_PARENT, 0).unwrap();
        assert_eq!(replacement, slot);
        assert_ne!(table.entries[slot].identity(), identity);
        assert_eq!(table.entries[slot].cpu_time.read(701, false), 0);
    }

    #[test]
    fn load_reports_measured_zero_and_recovers_after_a_gap() {
        let mut load = Load::EMPTY;
        load.sample(50, || panic!("first pass cannot sample"));
        load.sample(1049, || panic!("early pass cannot sample"));
        assert_eq!(load.read(1049), None);
        load.sample(1050, || 0);
        assert_eq!(load.read(1050), Some([0, 0, 0]));
        load.sample(2050, || 2);
        assert_eq!(load.read(2050), Some([33, 7, 2]));
        assert_eq!(load.read(3551), None);
        load.sample(3551, || panic!("missing history"));
        assert_eq!(load.read(3551), None);
        load.sample(4551, || 1);
        assert_eq!(load.read(4551), Some([17, 3, 1]));
    }

    #[test]
    fn init_custody_rejects_stale_and_successor_identities() {
        let mut table = ProcessTable::boxed_for_test();
        let init_slot = table
            .claim(KERNEL_PARENT, crate::program::INIT as usize)
            .unwrap();
        let init = table.entries[init_slot].identity();
        table.entries[init_slot].state = ProcessState::Runnable;
        let service_slot = table
            .claim(init.pid, crate::program::INIT as usize)
            .unwrap();
        let child = table.entries[service_slot].identity();
        table.entries[service_slot].state = ProcessState::Runnable;
        assert!(init_publisher(&table.entries[init_slot]));
        assert!(!init_publisher(&table.entries[service_slot]));
        let running = abi::Service {
            state: abi::RUNNING,
            pid: child.pid,
            generation: 0,
        };
        let report = [running, abi::Service::UNKNOWN, abi::Service::UNKNOWN];
        let view = Publication::capture(&table, init, 10, report);
        assert_eq!(view.current(&table, 11), Ok(report));
        assert_eq!(view.current(&table, 1011), Err(ERROR_TIMEOUT));

        table.entries[service_slot].state = ProcessState::Exited;
        assert_eq!(view.current(&table, 12).unwrap()[0], abi::Service::UNKNOWN);
        table.release(service_slot);
        table.reuse_pid_for_test(child.pid);
        let next = table.claim(init.pid, 0).unwrap();
        table.entries[next].state = ProcessState::Runnable;
        assert_eq!(view.current(&table, 13).unwrap()[0], abi::Service::UNKNOWN);
        let successor = Publication::capture(&table, init, 14, report);
        assert_eq!(successor.current(&table, 14), Ok(report));
        table.entries[init_slot].state = ProcessState::Exited;
        assert_eq!(successor.current(&table, 15), Err(ERROR_TIMEOUT));
    }
}
