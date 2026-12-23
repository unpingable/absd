//! Terminal-independent view selection and ordering.
use crate::*;
use std::cmp::Ordering;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum View {
    Custody,
    Processes,
    Services,
    Pressure,
    Resources,
    Authority,
}

impl View {
    pub const ALL: [Self; 6] = [
        Self::Custody,
        Self::Processes,
        Self::Services,
        Self::Pressure,
        Self::Resources,
        Self::Authority,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Custody => "Custody",
            Self::Processes => "Processes",
            Self::Services => "Services",
            Self::Pressure => "Pressure",
            Self::Resources => "Resources",
            Self::Authority => "Authority",
        }
    }
}

impl Pressure {
    pub const ALL: [Self; 4] = [Self::Frames, Self::Handles, Self::Pipes, Self::Devices];

    pub fn name(self) -> &'static str {
        match self {
            Self::Frames => "Physical frames",
            Self::Handles => "Handles",
            Self::Pipes => "Pipes / FSD escrow",
            Self::Devices => "Device backing / DMA",
        }
    }

    pub fn covers(self, resource: Resource) -> bool {
        matches!(
            (self, resource),
            (Self::Frames, Resource::ChargedFrames)
                | (Self::Pipes, Resource::FsdEscrow(_))
                | (Self::Devices, Resource::UserDevice(_))
        )
    }
}

impl Process {
    pub fn name(&self) -> &str {
        self.service
            .map(service_name)
            .or(self.label.as_deref())
            .unwrap_or(&self.name)
    }
}

pub fn service_name(topic: ServiceTopic) -> &'static str {
    match topic {
        ServiceTopic::Sshd => absd_fsd::journal::WORKER_NAME,
        ServiceTopic::Fsd => "fsd",
        ServiceTopic::Logd => "logd",
    }
}

impl Resource {
    pub fn name(self) -> &'static str {
        match self {
            Self::ChargedFrames => "Charged frames",
            Self::FsdEscrow(_) => "FSD escrow",
            Self::UserDevice(_) => "User device",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessColumn {
    Pid,
    Cpu,
    State,
    Resident,
    Charged,
    Shared,
    Allocated,
    Account,
    Personality,
}

impl ProcessColumn {
    pub const ALL: [Self; 9] = [
        Self::Pid,
        Self::Cpu,
        Self::State,
        Self::Resident,
        Self::Charged,
        Self::Shared,
        Self::Allocated,
        Self::Account,
        Self::Personality,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    fn compare(self, a: &Process, b: &Process, descending: bool) -> Ordering {
        fn known<T: Ord>(a: Option<T>, b: Option<T>, descending: bool) -> Ordering {
            match (a, b) {
                (Some(a), Some(b)) if descending => b.cmp(&a),
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                _ => Ordering::Equal,
            }
        }
        match self {
            Self::Pid => known(Some(a.pid), Some(b.pid), descending),
            Self::Cpu => known(a.cpu_tenths, b.cpu_tenths, descending),
            Self::State => known(Some(a.state), Some(b.state), descending),
            Self::Resident => known(a.memory.resident, b.memory.resident, descending),
            Self::Charged => known(a.memory.charged, b.memory.charged, descending),
            Self::Shared => known(a.memory.shared, b.memory.shared, descending),
            Self::Allocated => known(a.memory.allocated, b.memory.allocated, descending),
            Self::Account => known(a.account, b.account, descending),
            Self::Personality => known(a.personality, b.personality, descending),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProcessView {
    pub columns: [bool; ProcessColumn::ALL.len()],
    pub sort: ProcessColumn,
    pub descending: bool,
    pub tree: bool,
    pub account: Option<([u8; 16], Account)>,
    pub personality: Option<u64>,
    pub search: String,
}

impl Default for ProcessView {
    fn default() -> Self {
        Self {
            columns: [true, true, true, true, true, false, false, true, false],
            sort: ProcessColumn::Cpu,
            descending: true,
            tree: false,
            account: None,
            personality: None,
            search: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessRow<'a> {
    pub process: &'a Process,
    pub depth: usize,
    pub parent_hint: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum ViewRow<'a> {
    Process(ProcessRow<'a>),
    Holding(&'a Holding),
    Service(&'a Service),
    Pressure(Option<[u8; 16]>, Pressure),
}

impl ViewRow<'_> {
    pub fn target(self) -> Option<Target> {
        match self {
            Self::Process(row) => row.process.id.map(Target::Process),
            Self::Holding(h) => h.id.map(|id| Target::Resource(id, h.resource)),
            Self::Service(s) => Some(Target::Service(s.topic, s.id)),
            Self::Pressure(boot, kind) => Some(Target::Pressure(boot, kind)),
        }
    }

    pub fn label(self) -> String {
        match self {
            Self::Process(row) => row.process.name().into(),
            Self::Holding(h) => h.resource.name().into(),
            Self::Service(s) => service_name(s.topic).into(),
            Self::Pressure(_, kind) => kind.name().into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Move {
    Up,
    Down,
    PageUp(usize),
    PageDown(usize),
    First,
    Last,
}

impl Model {
    pub fn system_scope(&self) -> bool {
        self.accounting.as_ref().is_ok_and(|a| a.system)
    }

    pub fn custody(&self) -> impl Iterator<Item = &Holding> {
        self.accounting
            .iter()
            .flat_map(|a| a.holdings.iter().filter(|h| a.holds_after_departure(h)))
    }

    pub fn accounts(&self) -> BTreeSet<([u8; 16], Account)> {
        self.accounting
            .iter()
            .flat_map(|a| a.processes.iter().filter_map(|p| a.boot.zip(p.account)))
            .collect()
    }

    pub fn personalities(&self) -> BTreeSet<u64> {
        self.accounting
            .iter()
            .flat_map(|a| a.processes.iter().filter_map(|p| p.personality))
            .collect()
    }

    pub fn rows(
        &self,
        view: View,
        resource: Option<Pressure>,
        settings: &ProcessView,
    ) -> Vec<ViewRow<'_>> {
        let accounting = self.accounting.as_ref().ok();
        match (view, resource) {
            (View::Custody, _) => self.custody().map(ViewRow::Holding).collect(),
            (View::Processes, _) => accounting.map_or_else(Vec::new, |a| a.process_rows(settings)),
            (View::Services, _) => self
                .services
                .iter()
                .flat_map(|s| s.rows.iter().map(ViewRow::Service))
                .collect(),
            (View::Pressure, None) => Pressure::ALL
                .into_iter()
                .map(|kind| ViewRow::Pressure(accounting.and_then(|a| a.boot), kind))
                .collect(),
            (View::Resources, None) => accounting
                .iter()
                .flat_map(|a| a.holdings.iter().map(ViewRow::Holding))
                .collect(),
            (View::Pressure | View::Resources, Some(Pressure::Handles)) => accounting
                .iter()
                .flat_map(|a| a.processes.iter().filter(|p| p.handles > 0))
                .map(|process| {
                    ViewRow::Process(ProcessRow {
                        process,
                        depth: 0,
                        parent_hint: false,
                    })
                })
                .collect(),
            (View::Pressure | View::Resources, Some(kind)) => accounting
                .iter()
                .flat_map(|a| a.holdings.iter().filter(move |h| kind.covers(h.resource)))
                .map(ViewRow::Holding)
                .collect(),
            (View::Authority, _) => accounting
                .iter()
                .flat_map(|a| {
                    let processes = a
                        .processes
                        .iter()
                        .filter(|p| p.authority != RecordedAuthority::Absent)
                        .map(|process| {
                            ViewRow::Process(ProcessRow {
                                process,
                                depth: 0,
                                parent_hint: false,
                            })
                        });
                    let holdings = a
                        .holdings
                        .iter()
                        .filter(|h| h.authority != RecordedAuthority::Absent)
                        .map(ViewRow::Holding);
                    processes.chain(holdings)
                })
                .collect(),
        }
    }

    pub fn move_selection(
        &mut self,
        view: View,
        resource: Option<Pressure>,
        settings: &ProcessView,
        movement: Move,
    ) {
        let rows: Vec<_> = self
            .rows(view, resource, settings)
            .into_iter()
            .filter_map(|row| row.target().map(|target| (target, row.label())))
            .collect();
        let Some(last) = rows.len().checked_sub(1) else {
            return;
        };
        let current = self
            .selection
            .as_ref()
            .and_then(|s| rows.iter().position(|(target, _)| *target == s.target));
        let next = match movement {
            Move::Down => current.map_or(0, |i| (i + 1).min(last)),
            Move::Up => current.map_or(last, |i| i.saturating_sub(1)),
            Move::PageDown(page) => current.map_or(0, |i| (i + page).min(last)),
            Move::PageUp(page) => current.map_or(0, |i| i.saturating_sub(page)),
            Move::First => 0,
            Move::Last => last,
        };
        self.select(rows[next].0, rows[next].1.clone());
    }
}

impl Accounting {
    fn process_rows(&self, settings: &ProcessView) -> Vec<ViewRow<'_>> {
        let query = settings.search.to_ascii_lowercase();
        let mut rows: Vec<_> = self
            .processes
            .iter()
            .filter(|p| {
                settings
                    .account
                    .is_none_or(|filter| self.boot.zip(p.account) == Some(filter))
            })
            .filter(|p| {
                settings
                    .personality
                    .is_none_or(|filter| p.personality == Some(filter))
            })
            .filter(|p| {
                query.is_empty()
                    || p.name().to_ascii_lowercase().contains(&query)
                    || p.pid.to_string().contains(&query)
                    || p.id
                        .is_some_and(|id| id.number.to_string().contains(&query))
            })
            .collect();
        rows.sort_by(|a, b| {
            settings
                .sort
                .compare(a, b, settings.descending)
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| a.id.map(|id| id.number).cmp(&b.id.map(|id| id.number)))
        });
        if settings.tree {
            tree_order(&rows)
                .into_iter()
                .map(ViewRow::Process)
                .collect()
        } else {
            rows.into_iter()
                .map(|process| {
                    ViewRow::Process(ProcessRow {
                        process,
                        depth: 0,
                        parent_hint: false,
                    })
                })
                .collect()
        }
    }
}

fn tree_order<'a>(rows: &[&'a Process]) -> Vec<ProcessRow<'a>> {
    let mut children = vec![Vec::new(); rows.len()];
    let mut roots = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let hint = row.parent.is_none() && row.parent_pid_hint != 0;
        let parent = rows.iter().enumerate().position(|(i, p)| {
            i != index
                && match row.parent {
                    Some(id) => p.id == Some(id),
                    None => hint && p.pid == row.parent_pid_hint,
                }
        });
        match parent {
            Some(parent) => children[parent].push((index, hint)),
            None => roots.push((index, false)),
        }
    }
    let mut seen = vec![false; rows.len()];
    let mut result = Vec::with_capacity(rows.len());
    for (root, _) in roots.into_iter().chain((0..rows.len()).map(|i| (i, false))) {
        let mut todo = vec![(0, root, false)];
        while let Some((depth, index, parent_hint)) = todo.pop() {
            if !std::mem::replace(&mut seen[index], true) {
                result.push(ProcessRow {
                    process: rows[index],
                    depth,
                    parent_hint,
                });
                todo.extend(
                    children[index]
                        .iter()
                        .rev()
                        .map(|&(index, hint)| (depth + 1, index, hint)),
                );
            }
        }
    }
    result
}
