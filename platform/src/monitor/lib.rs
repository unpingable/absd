//! Read-only process monitor model. Targets carry provider identities, and
//! the model has no dependency on a terminal or a particular presentation.
use absd_runtime::observation::{self as obs, word};
use absd_runtime::{FrameStats, ResourceCensus};

#[path = "view.rs"]
mod view;
pub use obs::item::{
    Authority, CreationGrant, EscrowSource, Exclusion, Finding, ItemPayer, Question,
};
pub use view::*;

#[allow(dead_code)]
#[path = "../process_rows.rs"]
mod process_rows;

pub use obs::{Incarnation, Memory, Payer, ServiceTopic};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resource {
    ChargedFrames,
    FsdEscrow(u64),
    UserDevice(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pressure {
    Frames,
    Handles,
    Pipes,
    Devices,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Target {
    Process(Incarnation),
    Resource(Incarnation, Resource),
    Service(ServiceTopic, Option<Incarnation>),
    Pressure(Option<[u8; 16]>, Pressure),
}

impl Target {
    pub fn incarnation(self) -> Option<Incarnation> {
        match self {
            Self::Process(id) | Self::Resource(id, _) | Self::Service(_, Some(id)) => Some(id),
            Self::Service(_, None) | Self::Pressure(..) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Unknown,
    Productive,
    Reservation,
    Unsettled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocker {
    None,
    ReturnFrames,
    RetireEscrow,
    RemoveMappings,
    QuiesceDevice,
    SuccessorRefused,
    Unknown,
}

impl Class {
    pub fn recorded(value: u64) -> Self {
        match value {
            1 => Class::Productive,
            2 => Class::Reservation,
            3 => Class::Unsettled,
            _ => Class::Unknown,
        }
    }
}

impl Blocker {
    pub fn recorded(value: u64) -> Self {
        match value {
            0 => Blocker::None,
            1 => Blocker::ReturnFrames,
            2 => Blocker::RetireEscrow,
            3 => Blocker::RemoveMappings,
            4 => Blocker::QuiesceDevice,
            5 => Blocker::SuccessorRefused,
            _ => Blocker::Unknown,
        }
    }
}

pub type Account = (u64, u64);

#[derive(Clone, Debug)]
pub struct Process {
    pub id: Option<Incarnation>,
    pub pid: u64,
    pub parent_pid_hint: u64,
    pub parent: Option<Incarnation>,
    pub personality: Option<u64>,
    pub authority: RecordedAuthority,
    pub slot: u64,
    pub name: String,
    pub label: Option<String>,
    pub account: Option<Account>,
    pub state: &'static str,
    pub wait: &'static str,
    pub exited: bool,
    pub memory: Memory,
    pub handles: u64,
    pub cpu_ticks: Option<u64>,
    /// Tenths of one logical CPU's capacity.
    pub cpu_tenths: Option<u64>,
    pub service: Option<ServiceTopic>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyPayer {
    Process,
    Provider(Payer),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordedAuthority {
    Absent,
    Edge(Authority),
    Unreadable,
}

impl RecordedAuthority {
    fn decode(row: &[u8; obs::ACCOUNTING_V3_BYTES]) -> Self {
        match obs::item::recorded_authority(row) {
            Some(edge) => Self::Edge(edge),
            None if word(row, 1) == 1 && (37..=45).all(|i| word(row, i) == 0) => Self::Absent,
            None => Self::Unreadable,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Holding {
    pub id: Option<Incarnation>,
    pub pid: u64,
    pub resource: Resource,
    pub payer: CustodyPayer,
    pub class: Class,
    pub blocker: Blocker,
    pub account: Option<Account>,
    pub charged_bytes: Option<u64>,
    pub authority: RecordedAuthority,
}

#[derive(Clone, Debug)]
pub struct Accounting {
    pub boot: Option<[u8; 16]>,
    pub tick: u64,
    pub uptime_seconds: Option<u64>,
    pub exact: Option<Incarnation>,
    pub load_milli: Option<[u64; 3]>,
    pub system: bool,
    pub processes: Vec<Process>,
    pub holdings: Vec<Holding>,
}

impl Accounting {
    /// Decode measured data after the runtime validates the complete wire span.
    pub fn from_snapshot(
        snapshot: &obs::Snapshot<'_, { obs::ACCOUNTING_V3_BYTES }>,
        system: bool,
        exact: Option<Incarnation>,
    ) -> Result<Self, String> {
        let id = |number| snapshot.boot.map(|boot| Incarnation { boot, number });
        let mut processes = Vec::new();
        let mut holdings = Vec::new();
        for record in snapshot.processes() {
            let row =
                process_rows::row_of(record[..obs::BYTES].try_into().unwrap(), word(record, 3))
                    .ok_or_else(|| "malformed process display metadata".to_string())?;
            let key = id(word(record, 20));
            let account = row.bound_root.flatten();
            let memory = snapshot.memory(record);
            let class = Class::recorded(word(record, 28));
            let blocker = Blocker::recorded(word(record, 29));
            if memory.charged.is_some_and(|bytes| bytes > 0) || class == Class::Unsettled {
                holdings.push(Holding {
                    id: key,
                    pid: row.pid,
                    resource: Resource::ChargedFrames,
                    payer: CustodyPayer::Process,
                    class,
                    blocker,
                    account,
                    charged_bytes: memory.charged,
                    authority: RecordedAuthority::Absent,
                });
            }
            let ticks = word(record, 23);
            let metadata = snapshot.process_metadata(record).expect("process row");
            processes.push(Process {
                id: key,
                pid: row.pid,
                parent_pid_hint: row.ppid,
                parent: metadata.parent_incarnation.and_then(id),
                personality: metadata.personality,
                authority: RecordedAuthority::decode(record),
                slot: row.slot,
                name: row.image,
                label: row.declared,
                account,
                state: row.state,
                wait: row.wait,
                exited: matches!(word(record, 7), 5..=7),
                memory,
                handles: row.handles,
                cpu_ticks: (ticks != u64::MAX && snapshot.clock.is_some()).then_some(ticks),
                cpu_tenths: None,
                service: snapshot.service_topic(record),
            });
        }
        let records = snapshot
            .rows
            .iter()
            .filter(|row| matches!(word(row, 1), 8 | 9));
        for (record, row) in records.zip(snapshot.obligations()) {
            let class = Class::recorded(word(record, 28));
            let blocker = Blocker::recorded(word(record, 29));
            holdings.push(Holding {
                id: id(row.incarnation),
                pid: row.pid,
                resource: match row.payer {
                    Payer::FsdAccount { .. } => Resource::FsdEscrow(row.issue),
                    Payer::KernelDevice => Resource::UserDevice(row.issue),
                },
                payer: CustodyPayer::Provider(row.payer),
                class,
                blocker,
                account: row.bound_root,
                charged_bytes: snapshot.memory(record).charged,
                authority: RecordedAuthority::decode(record),
            });
        }
        Ok(Self {
            boot: snapshot.boot,
            tick: snapshot.tick,
            uptime_seconds: snapshot.clock.and_then(|(hz, divisor)| {
                u64::try_from(u128::from(snapshot.tick) * u128::from(divisor) / u128::from(hz)).ok()
            }),
            exact,
            load_milli: snapshot.load_milli,
            system,
            processes,
            holdings,
        })
    }

    pub fn process(&self, id: Incarnation) -> Option<&Process> {
        self.processes.iter().find(|p| p.id == Some(id))
    }

    pub fn holding(&self, id: Incarnation, resource: Resource) -> Option<&Holding> {
        self.holdings
            .iter()
            .find(|h| h.id == Some(id) && h.resource == resource)
    }

    pub fn holds_after_departure(&self, holding: &Holding) -> bool {
        holding.class == Class::Unsettled
            && holding.id.is_some_and(|id| match self.process(id) {
                Some(p) => p.exited || p.state == "terminating",
                None => true,
            })
    }

    fn measure_cpu(&mut self, previous: &Self) {
        let Some(elapsed) = self.tick.checked_sub(previous.tick).filter(|n| *n > 0) else {
            return;
        };
        if self.boot.is_none() || self.boot != previous.boot || self.system != previous.system {
            return;
        }
        for row in &mut self.processes {
            let old = row.id.and_then(|id| previous.process(id));
            if let Some(delta) = row
                .cpu_ticks
                .zip(old.and_then(|p| p.cpu_ticks))
                .and_then(|(new, old)| new.checked_sub(old))
                .filter(|delta| *delta <= elapsed)
            {
                row.cpu_tenths = Some((u128::from(delta) * 1000 / u128::from(elapsed)) as u64);
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Service {
    pub topic: ServiceTopic,
    pub id: Option<Incarnation>,
    pub report: obs::ServiceCustody,
}

#[derive(Debug)]
pub struct Services {
    pub reported_tick: u64,
    pub sampled_tick: u64,
    pub rows: [Service; 3],
}

impl From<obs::InitStatus> for Services {
    fn from(status: obs::InitStatus) -> Self {
        let service = |topic, report: obs::ServiceCustody| Service {
            topic,
            id: (report.incarnation != 0).then_some(Incarnation {
                boot: status.boot,
                number: report.incarnation,
            }),
            report,
        };
        Self {
            reported_tick: status.reported_tick,
            sampled_tick: status.sampled_tick,
            rows: [
                service(ServiceTopic::Sshd, status.sshd),
                service(ServiceTopic::Fsd, status.fsd),
                service(ServiceTopic::Logd, status.logd),
            ],
        }
    }
}

pub struct Reader {
    handle: u64,
    buffer: Vec<[u8; obs::ACCOUNTING_V3_BYTES]>,
}

impl Reader {
    pub fn new(handle: u64) -> Self {
        Self {
            handle,
            buffer: vec![[0; obs::ACCOUNTING_V3_BYTES]; obs::MAX_ACCOUNTING_ROWS + 1],
        }
    }

    pub fn accounting(&mut self, id: Option<Incarnation>) -> Result<Accounting, String> {
        obs::accounting_snapshot_v3_for_monitor(self.handle, id, &mut self.buffer)
            .map_err(|code| format!("Accounting unavailable. {}", read_reason(code)))
            .and_then(|snapshot| Accounting::from_snapshot(&snapshot, self.handle != 0, id))
    }

    pub fn sample(&mut self, model: &mut Model) {
        model.observe(self.accounting(None));
        model.services = obs::init_status(self.handle).map(Services::from);
        if model.system_scope() {
            model.frames = absd_runtime::frame_stats();
            model.census = absd_runtime::resource_census();
        } else {
            model.frames = Err(-1);
            model.census = Err(-1);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    Observed,
    Exited,
    CoveredAbsent,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub target: Target,
    pub label: String,
    pub presence: Presence,
    exit_observed: bool,
}

impl Selection {
    pub fn exit_observed(&self) -> bool {
        self.exit_observed
    }
}

pub struct Model {
    pub accounting: Result<Accounting, String>,
    pub services: Result<Services, i64>,
    pub frames: Result<FrameStats, i64>,
    pub census: Result<ResourceCensus, i64>,
    pub selection: Option<Selection>,
    holder_scope: Option<([u8; 16], bool)>,
    holder_names: std::collections::BTreeMap<u64, (u64, String)>,
}

impl Default for Model {
    fn default() -> Self {
        Self {
            accounting: Err("waiting for accounting sample".into()),
            services: Err(obs::UNSUPPORTED),
            frames: Err(obs::UNSUPPORTED),
            census: Err(obs::UNSUPPORTED),
            selection: None,
            holder_scope: None,
            holder_names: Default::default(),
        }
    }
}

impl Model {
    pub fn select(&mut self, target: Target, label: String) {
        self.selection = Some(Selection {
            target,
            label,
            presence: Presence::Unknown,
            exit_observed: false,
        });
        self.update_selection();
    }

    pub fn restore_selection(&mut self, selection: Selection) {
        self.selection = Some(selection);
        self.update_selection();
    }

    pub fn observe(&mut self, mut sample: Result<Accounting, String>) {
        if let (Ok(next), Ok(previous)) = (&mut sample, &self.accounting) {
            next.measure_cpu(previous);
        }
        if let Ok(next) = &sample {
            self.observe_holder_names(next);
        }
        self.accounting = sample;
        self.update_selection();
    }

    fn observe_holder_names(&mut self, sample: &Accounting) {
        let scope = sample.boot.map(|boot| (boot, sample.system));
        if self.holder_scope != scope {
            self.holder_names.clear();
            self.holder_scope = scope;
        }
        let Some((boot, _)) = scope else { return };
        // An exact read cannot establish which other incarnations remain visible.
        if sample.exact.is_some() {
            return;
        }
        let visible: std::collections::BTreeSet<_> = sample
            .processes
            .iter()
            .filter_map(|p| p.id)
            .chain(sample.holdings.iter().filter_map(|h| h.id))
            .filter(|id| id.boot == boot)
            .map(|id| id.number)
            .collect();
        self.holder_names
            .retain(|number, _| visible.contains(number));
        for process in &sample.processes {
            if let Some(id) = process.id.filter(|id| id.boot == boot) {
                self.holder_names
                    .insert(id.number, (process.pid, process.name().into()));
            }
        }
    }

    pub fn holder_name(&self, holding: &Holding) -> Option<(&str, u64)> {
        let id = holding.id?;
        let sample = self.accounting.as_ref().ok()?;
        if sample.boot != Some(id.boot) {
            return None;
        }
        if let Some(process) = sample.process(id) {
            return (process.pid == holding.pid).then(|| (process.name(), process.pid));
        }
        let (pid, name) = self.holder_names.get(&id.number)?;
        (self.holder_scope == Some((id.boot, sample.system)) && *pid == holding.pid)
            .then_some((name.as_str(), *pid))
    }

    fn update_selection(&mut self) {
        let Some(selection) = &mut self.selection else {
            return;
        };
        let Some(id) = selection.target.incarnation() else {
            return;
        };
        let Ok(snapshot) = &self.accounting else {
            selection.presence = Presence::Unknown;
            return;
        };
        if snapshot.boot != Some(id.boot) {
            selection.presence = Presence::Unknown;
            return;
        }
        let process = snapshot.process(id);
        if snapshot.exact.is_some_and(|exact| exact != id) {
            selection.presence = Presence::Unknown;
            return;
        }
        let exiting = process.is_some_and(|p| p.exited)
            || process.is_none()
                && snapshot
                    .holdings
                    .iter()
                    .any(|h| h.id == Some(id) && snapshot.holds_after_departure(h));
        selection.exit_observed |= exiting;
        let present = match selection.target {
            Target::Resource(_, resource) => snapshot.holding(id, resource).is_some(),
            _ => process.is_some(),
        };
        selection.presence = if exiting || selection.exit_observed {
            Presence::Exited
        } else if present {
            Presence::Observed
        } else {
            Presence::CoveredAbsent
        };
    }

    pub fn ask(&self, provider: &impl ItemQueries, action: Question) -> Option<Answer> {
        let target = self.selection.as_ref()?.target;
        if target.incarnation().is_none() && !matches!(target, Target::Pressure(Some(_), _)) {
            return Some(Answer::Unavailable("no boot and incarnation for this item"));
        }
        Some(provider.query(action, target))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Answer {
    Unavailable(&'static str),
    Exact(obs::item::Answer),
}

/// Providers receive the selected occurrence, including its resource issue.
pub trait ItemQueries {
    fn query(&self, question: Question, target: Target) -> Answer;
}

pub struct ExactQueries {
    handle: u64,
    buffer: std::cell::RefCell<Vec<[u8; obs::ACCOUNTING_V3_BYTES]>>,
}

impl ExactQueries {
    pub fn new(handle: u64) -> Self {
        Self {
            handle,
            buffer: std::cell::RefCell::new(vec![
                [0; obs::ACCOUNTING_V3_BYTES];
                obs::item::ITEM_BUFFER_ROWS
            ]),
        }
    }
}

impl ItemQueries for ExactQueries {
    fn query(&self, question: Question, target: Target) -> Answer {
        use obs::item::{ItemKey, ItemKind};
        let Some(incarnation) = target.incarnation() else {
            return Answer::Unavailable("This indicator has no exact item source.");
        };
        let kind = match target {
            Target::Resource(_, Resource::ChargedFrames) => ItemKind::ChargedFrames,
            Target::Resource(_, Resource::FsdEscrow(issue)) => ItemKind::FsdEscrow(issue),
            Target::Resource(_, Resource::UserDevice(issue)) => ItemKind::UserDevice(issue),
            _ => ItemKind::Process,
        };
        let key = ItemKey { incarnation, kind };
        match obs::item::query(self.handle, key, question, &mut self.buffer.borrow_mut()) {
            Ok(answer) => Answer::Exact(answer),
            Err(code) => Answer::Unavailable(read_reason(code)),
        }
    }
}

pub fn read_reason(code: i64) -> &'static str {
    match code {
        -1 => "Requires Diagnostics READ.",
        -9 => "The Diagnostics grant is no longer valid.",
        -14 => "The kernel could not return the observation.",
        -22 => "The kernel or reader rejected the observation format.",
        obs::UNSUPPORTED => "The kernel does not provide this observation.",
        -116 => "The selected item belongs to another boot.",
        _ => "The observation could not be read.",
    }
}

pub const SESSION_FILTER_GAP: &str = "the kernel does not report session identity";
