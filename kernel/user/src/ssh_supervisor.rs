//! One nonblocking decision per event. The initial child is free. Only
//! this table allocates replacement numbers and charges construction.
//! Only the paired served path may select replacement.
use absd_abi::{
    program::restart_budget::{Spec, Window, backoff},
    program::{SERVED_LIVENESS_GAP_TICKS, SERVED_LIVENESS_TICKS},
};

// Served closes admission at END, then allows 10 s grace and 5 s close.
// Keep init's independent upper bound even if the owner stalls.
const DRAIN: u64 = 15_000;
const START: u64 = 10_000;
const GRACE: u64 = 2_000;
const FORCE: u64 = 1_000;
const SETTLE: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Child {
    pub generation: u64,
    pub handle: u64,
    pub pid: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub enabled: bool,
    pub machine_end: bool,
    pub resources: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Tick,
    Spawned(Child),
    Failed(u64),
    InitReceived(Child),
    Ready(Child, u64),
    Beat(Child, u64),
    Reaped(Child),
    Settled(Child),
    Unadmitted(Child),
    Lost(Child),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Construct(u64),
    Stop(Child),
    Kill(Child),
    Fenced,
    Offline,
    UnconfirmedReap(Child),
    MissingSettlement(Child),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitingInit,
    Starting,
    Online,
    Stopping,
    Reaping,
    Settling,
    Held,
    Delaying,
    Dispatching,
    Offline,
    Unconfirmed,
}

pub struct Supervisor {
    phase: Phase,
    window: Window<3>,
    last: u64,
    child: Child,
    /// Init's exact wait has consumed `child`: it no longer has a PID.
    reaped: bool,
    replace: bool,
    selected: bool,
    deadline: u64,
    settlement: u64,
    drain_until: Option<u64>,
    observed: u64,
    version: u64,
    since: u64,
}

#[derive(Clone, Copy)]
pub struct Status {
    pub generation: u64,
    pub pid: u64,
    pub remaining: usize,
    pub deadline: u64,
    pub state: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Pending,
    Retry { ended: u64, attempt: usize },
    SpawnFailed,
    Available,
    Exhausted,
    Disabled,
    Unadmitted,
    Missing,
    MissingSeal,
    Reap,
}
impl Notice {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Pending => "cleanup_pending",
            Self::Retry { .. } => "settled",
            Self::SpawnFailed => "spawn_failed",
            Self::Available => "listener_confirmed",
            Self::Exhausted => "budget_exhausted",
            Self::Unadmitted => "successor_unconfirmed",
            Self::Disabled => "offline",
            Self::Missing | Self::MissingSeal => "settlement_held",
            Self::Reap => "ssh_reap_unconfirmed",
        }
    }
}
impl core::fmt::Display for Notice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self{
            Self::Pending=>f.write_str("SSH stopped. Remote session cleanup is pending."),
            Self::Retry{ended,attempt}=>{
                let plural=if ended==1{""}else{"s"};
                let seconds=backoff(attempt as u32)/1000;
                let unit=if seconds==1{"second"}else{"seconds"};
                write!(f,"SSH stopped unexpectedly. {ended} remote session{plural} ended. Retrying in {seconds} {unit} ({attempt} of 3).")
            }
            Self::SpawnFailed=>f.write_str("SSH transport could not start."),
            Self::Available=>f.write_str("SSH is available again. Reconnect to start a new session."),
            Self::Exhausted=>f.write_str("SSH is unavailable after 3 restart attempts. Local login and files remain available."),
            Self::Unadmitted=>f.write_str("SSH is offline. The file server did not confirm the new start. Local login and files remain available."),
            Self::Disabled=>f.write_str("SSH is offline. Check svc status sshd locally."),
            Self::MissingSeal=>f.write_str("SSH recovery stopped. The file server did not confirm release of the old sessions."),
            Self::Missing=>f.write_str("SSH recovery stopped. Release of the old sessions was not confirmed."),
            Self::Reap=>f.write_str("SSH recovery stopped. Init could not confirm the old transport exited."),
        }
    }
}

impl Supervisor {
    pub fn status(&self) -> Status {
        Status {
            generation: self.last,
            pid: if self.last == self.child.generation && !self.reaped {
                self.child.pid
            } else {
                0
            },
            remaining: 3 - self.window.used(),
            deadline: match self.phase {
                Phase::Settling => self.settlement,
                Phase::Starting | Phase::Delaying | Phase::Stopping | Phase::Reaping => {
                    self.deadline
                }
                _ => 0,
            },
            state: match self.phase {
                Phase::Online => "running",
                Phase::Delaying => "backoff",
                Phase::Offline => "offline",
                Phase::Held => "held",
                Phase::Unconfirmed => "unconfirmed",
                Phase::Stopping | Phase::Reaping | Phase::Settling => "cleanup",
                _ => "starting",
            },
        }
    }
    /// The control identity a service request names: the current
    /// generation and its transport's PID, reaped or not. Display uses
    /// [`Self::status`], which drops the PID once the transport is reaped.
    pub fn identity(&self) -> (u64, u64) {
        let pid = if self.last == self.child.generation {
            self.child.pid
        } else {
            0
        };
        (self.last, pid)
    }
    pub fn repair(&mut self, now: u64, generation: u64) -> bool {
        if !self.selected
            || self.phase != Phase::Offline
            || generation != self.last
            || self.last == u64::MAX
            || self.window.observe(now) != now
            || self.window.full()
        {
            return false;
        }
        self.replace = true;
        self.phase = Phase::Delaying;
        self.deadline = now;
        true
    }
    pub fn due(&self, now: u64) -> bool {
        self.phase == Phase::Delaying && now >= self.deadline
    }

    pub fn initial(now: u64, child: Child) -> Self {
        Self {
            phase: Phase::AwaitingInit,
            window: Window::new(Spec {
                limit: 3,
                period: 600_000,
            }),
            last: child.generation,
            child,
            reaped: false,
            replace: false,
            selected: false,
            deadline: 0,
            observed: now,
            version: 0,
            since: now,
            settlement: 0,
            drain_until: None,
        }
    }
    pub fn select(&mut self, enabled: bool) {
        self.selected = enabled;
        self.replace = enabled;
    }
    pub fn online(&self) -> bool {
        self.phase == Phase::Online
    }
    pub fn retiring(&self) -> bool {
        matches!(
            self.phase,
            Phase::Stopping | Phase::Reaping | Phase::Settling | Phase::Held | Phase::Unconfirmed
        )
    }
    pub fn awaiting_reap(&self) -> bool {
        matches!(
            self.phase,
            Phase::AwaitingInit
                | Phase::Starting
                | Phase::Online
                | Phase::Stopping
                | Phase::Reaping
        )
    }
    pub fn settling(&self) -> bool {
        matches!(self.phase, Phase::Settling | Phase::Held)
    }
    fn offline(&mut self) -> Action {
        self.phase = Phase::Offline;
        Action::Offline
    }
    fn schedule(&mut self, now: u64) -> Action {
        if !self.replace || self.window.full() || self.last == u64::MAX {
            return self.offline();
        }
        let Some(at) = now.checked_add(backoff(self.window.used() as u32 + 1)) else {
            return self.offline();
        };
        self.phase = Phase::Delaying;
        self.deadline = at;
        Action::None
    }
    fn stop(&mut self, now: u64) -> Action {
        self.phase = Phase::Stopping;
        self.deadline = now.saturating_add(GRACE);
        self.settlement = now.saturating_add(SETTLE);
        Action::Stop(self.child)
    }
    pub fn step(&mut self, sample: u64, policy: Policy, event: Event) -> Action {
        let now = self.window.observe(sample).max(self.observed);
        if !policy.enabled || policy.machine_end {
            self.replace = false;
        }
        // END bars replacement immediately. The existing channel still
        // carries the shutdown reply. Never delay a loss or explicit stop.
        if policy.machine_end && self.online() {
            self.drain_until.get_or_insert(now.saturating_add(DRAIN));
        }
        let cancelled = !policy.enabled
            || (policy.machine_end && !self.online())
            || self.drain_until.is_some_and(|deadline| now >= deadline);
        match self.phase {
            Phase::Offline | Phase::Unconfirmed => return Action::None,
            Phase::Delaying => {
                if !self.replace {
                    return self.offline();
                }
                if sample < now || now < self.deadline {
                    return Action::None;
                }
                if !policy.resources || self.window.full() {
                    return self.offline();
                }
                let Some(g) = self.last.checked_add(1) else {
                    return self.offline();
                };
                let Some(deadline) = now.checked_add(START) else {
                    return self.offline();
                };
                self.last = g;
                self.phase = Phase::Dispatching;
                self.deadline = deadline;
                self.window.charge(now);
                return Action::Construct(g);
            }
            Phase::Dispatching => match event {
                Event::Failed(g) if g == self.last => return self.schedule(now),
                Event::Spawned(c) if c.generation == self.last && c.handle != 0 && c.pid != 0 => {
                    self.child = c;
                    self.reaped = false;
                    self.phase = Phase::AwaitingInit;
                    if now >= self.deadline || !self.replace {
                        return self.stop(now);
                    }
                    return Action::None;
                }
                _ => return Action::None,
            },
            Phase::Settling | Phase::Held => {
                // Exact wait is in hand. An unopened successor has no
                // settlement deadline, even if this poll was delayed.
                if event == Event::Unadmitted(self.child) {
                    return self.offline();
                }
                if event == Event::Settled(self.child) {
                    return self.schedule(now);
                }
                if self.phase == Phase::Settling && now >= self.settlement {
                    self.phase = Phase::Held;
                    return Action::MissingSettlement(self.child);
                }
                return Action::None;
            }
            _ => {}
        }
        if event == Event::Reaped(self.child) {
            self.reaped = true;
            if matches!(
                self.phase,
                Phase::AwaitingInit | Phase::Starting | Phase::Online
            ) {
                self.settlement = now.saturating_add(SETTLE);
            }
            self.phase = if self.selected || self.replace {
                Phase::Settling
            } else {
                Phase::Offline
            };
            return Action::Fenced;
        }
        match self.phase {
            Phase::Reaping if now >= self.deadline => {
                self.phase = Phase::Unconfirmed;
                Action::UnconfirmedReap(self.child)
            }
            Phase::Stopping if now >= self.deadline => {
                self.phase = Phase::Reaping;
                self.deadline = now.saturating_add(FORCE);
                Action::Kill(self.child)
            }
            Phase::AwaitingInit | Phase::Starting | Phase::Online
                if cancelled || event == Event::Lost(self.child) =>
            {
                self.stop(now)
            }
            Phase::AwaitingInit | Phase::Starting => {
                // Only the complete Init receipt starts this clock. A slow
                // owner can spend any number of ticks before handing it off.
                if self.phase == Phase::Starting {
                    // A failed cell read is not an observation.
                    if !matches!(event, Event::InitReceived(c) | Event::Ready(c, _) if c == self.child)
                    {
                        return Action::None;
                    }
                    let elapsed = now - self.observed;
                    if elapsed > SERVED_LIVENESS_GAP_TICKS {
                        // Omit just the blind interval. Preserve time already
                        // charged, including across repeated gaps.
                        self.deadline = self.deadline.saturating_add(elapsed);
                    }
                    self.observed = now;
                    if now >= self.deadline {
                        return self.stop(now);
                    }
                } else if event == Event::InitReceived(self.child) {
                    self.phase = Phase::Starting;
                    self.observed = now;
                    self.deadline = now.saturating_add(START);
                }
                // The first successful observation can already see Ready.
                if let Event::Ready(c, v) = event
                    && c == self.child
                    && v != 0
                {
                    self.phase = Phase::Online;
                    self.version = v;
                    self.observed = now;
                    self.since = now;
                }
                Action::None
            }
            Phase::Online => {
                if let Event::Beat(c, v) = event
                    && c == self.child
                    && sample >= now
                {
                    if v != self.version || now - self.observed > SERVED_LIVENESS_GAP_TICKS {
                        self.since = now;
                        self.version = v;
                    }
                    self.observed = now;
                    if now - self.since >= SERVED_LIVENESS_TICKS {
                        return self.stop(now);
                    }
                }
                Action::None
            }
            _ => Action::None,
        }
    }
}
/// Only the stable owner can attest route withdrawal, process waits and
/// the final FSD receipt. None of those messages substitutes for wait-any.
#[derive(Default)]
pub struct Join {
    pub count: Option<u64>,
    sealed: bool,
    processes: bool,
    routed: bool,
    lost: bool,
    pub unadmitted: bool,
}
impl Join {
    pub fn missing_notice(&self) -> Notice {
        if self.count.is_some() && !self.sealed {
            Notice::MissingSeal
        } else {
            Notice::Missing
        }
    }

    pub fn report(&mut self, kind: u8, data: &[u8]) {
        use crate::ssh_bridge::*;
        match kind {
            UNADMITTED if !self.routed && !self.lost => {
                self.unadmitted = true;
                self.lost = true;
            }
            ROUTED if !self.lost => self.routed = true,
            FENCED if self.count.is_none() => {
                self.lost = true;
                self.count = data.try_into().ok().map(u64::from_le_bytes);
            }
            SEALED if self.count.is_some() => self.sealed = true,
            PROCESSES if self.count.is_some() => self.processes = true,
            _ => {}
        }
    }
    pub fn event(&self, s: &Supervisor, live: bool, cell: Option<(u64, u64)>) -> Event {
        let c = s.child;
        if s.awaiting_reap() && !live {
            return Event::Reaped(c);
        }
        if s.settling() && self.unadmitted {
            return Event::Unadmitted(c);
        }
        if s.settling() && self.count.is_some() && self.sealed && self.processes {
            return Event::Settled(c);
        }
        if self.lost {
            return Event::Lost(c);
        }
        match cell {
            Some((v, value)) if value > 1 && value != u64::MAX && self.routed => {
                if s.online() {
                    Event::Beat(c, v)
                } else {
                    Event::Ready(c, v)
                }
            }
            Some((_, 1..)) => Event::InitReceived(c),
            _ => Event::Tick,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const OK: Policy = Policy {
        enabled: true,
        machine_end: false,
        resources: true,
    };
    fn child(g: u64) -> Child {
        Child {
            generation: g,
            handle: 11,
            pid: g + 20,
        }
    }
    fn table() -> Supervisor {
        let mut s = Supervisor::initial(0, child(1));
        s.replace = true;
        s
    }
    fn loss(s: &mut Supervisor, now: u64, g: u64) {
        assert_eq!(s.step(now, OK, Event::Reaped(child(g))), Action::Fenced);
        s.step(now, OK, Event::Settled(child(g)));
    }
    #[test]
    fn three_dispatches_only_even_when_start_fails_or_dies_before_ready() {
        let mut s = table();
        loss(&mut s, 0, 1);
        for (at, g) in [(1000, 2), (3000, 3), (7000, 4)] {
            assert_eq!(s.step(at - 1, OK, Event::Tick), Action::None);
            assert_eq!(s.step(at, OK, Event::Tick), Action::Construct(g));
            assert_eq!(s.window.used(), (g - 1) as usize);
            if g == 2 {
                s.step(at, OK, Event::Failed(g));
            } else {
                s.step(at, OK, Event::Spawned(child(g)));
                if g == 4 {
                    s.step(at, OK, Event::Ready(child(g), 1));
                }
                loss(&mut s, at, g);
            }
        }
        assert_eq!(s.window.used(), 3);
        assert_eq!(s.phase, Phase::Offline);
        assert_eq!(s.step(9999999, OK, Event::Tick), Action::None);
    }
    #[test]
    fn clock_regression_and_expiry_cannot_shorten_scheduled_delay() {
        let mut s = table();
        loss(&mut s, 0, 1);
        s.step(1000, OK, Event::Tick);
        s.step(1001, OK, Event::Spawned(child(2)));
        s.step(1002, OK, Event::Ready(child(2), 3));
        loss(&mut s, 600999, 2);
        assert_eq!(s.window.used(), 1);
        assert_eq!(s.step(601000, OK, Event::Tick), Action::None);
        assert_eq!(s.window.used(), 0);
        assert_eq!(s.step(1, OK, Event::Tick), Action::None);
        assert_eq!(s.step(602998, OK, Event::Tick), Action::None);
        assert_eq!(s.step(602999, OK, Event::Tick), Action::Construct(3));
        s.step(603000, OK, Event::Failed(3));
        s.step(604000, OK, Event::Tick);
        s.step(605000, OK, Event::Tick);
        assert_eq!(s.window.used(), 2);
        s.step(1202999, OK, Event::Tick);
        assert_eq!(s.window.used(), 1);
    }
    #[test]
    fn startup_stop_reap_and_settlement_are_absolute_and_exact() {
        let mut s = table();
        let c = child(1);
        for t in (0..10000).step_by(100) {
            assert_eq!(s.step(t, OK, Event::InitReceived(c)), Action::None);
        }
        assert_eq!(s.step(10000, OK, Event::Ready(c, 10)), Action::Stop(c));
        assert_eq!(
            s.step(11999, OK, Event::Reaped(Child { handle: 12, ..c })),
            Action::None
        );
        assert_eq!(s.step(12000, OK, Event::Beat(c, 12)), Action::Kill(c));
        assert_eq!(
            s.step(13000, OK, Event::Reaped(child(2))),
            Action::UnconfirmedReap(c)
        );
        assert_eq!(s.step(13001, OK, Event::Reaped(c)), Action::None);
        let mut s = table();
        for t in (1..=10001).step_by(100) {
            s.step(t, OK, Event::InitReceived(c));
        }
        s.step(12001, OK, Event::Tick);
        s.step(12500, OK, Event::Reaped(c));
        s.step(40000, OK, Event::Settled(child(2)));
        assert_eq!(s.step(40001, OK, Event::Tick), Action::MissingSettlement(c));
        assert_eq!(
            (s.status().state, s.status().pid, s.status().deadline),
            ("held", 0, 0)
        );
        assert!(s.retiring() && s.settling());
        assert_eq!(s.step(45000, OK, Event::Settled(child(2))), Action::None);
        assert_eq!(s.status().state, "held");
        assert_eq!(s.step(50000, OK, Event::Settled(c)), Action::None);
        assert_eq!(s.phase, Phase::Delaying);
    }
    #[test]
    fn a_late_pass_accepts_the_exact_reap_it_already_holds() {
        // Init observes once per supervision pass, and a pass can be slow.
        // The exact wait is the fact; the deadline bounds its absence only.
        let c = child(1);
        let mut s = table();
        s.step(0, OK, Event::Ready(c, 2));
        assert_eq!(s.step(1, OK, Event::Lost(c)), Action::Stop(c));
        assert_eq!(s.step(2_001, OK, Event::Tick), Action::Kill(c));
        assert_eq!(s.step(4_708, OK, Event::Reaped(c)), Action::Fenced);
        assert!(s.settling());
    }
    #[test]
    fn a_late_pass_accepts_the_settlement_it_already_holds() {
        let c = child(1);
        let mut s = table();
        s.step(0, OK, Event::Ready(c, 2));
        s.step(1, OK, Event::Lost(c));
        s.step(2_001, OK, Event::Tick);
        assert_eq!(s.step(4_708, OK, Event::Reaped(c)), Action::Fenced);
        assert_eq!(s.step(34_709, OK, Event::Settled(c)), Action::None);
        assert_eq!(s.phase, Phase::Delaying);
    }
    #[test]
    fn shutdown_allows_only_the_online_transport_to_drain() {
        let c = child(1);
        let halt = Policy {
            machine_end: true,
            ..OK
        };
        for event in [Event::Tick, Event::Lost(c), Event::Reaped(c)] {
            let mut s = table();
            s.step(1, OK, Event::Ready(c, 2));
            assert_eq!(s.step(2, halt, Event::Tick), Action::None);
            assert!(!s.replace);
            match event {
                Event::Tick => {
                    assert_eq!(s.step(15_001, halt, Event::Beat(c, 3)), Action::None);
                    assert_eq!(s.step(15_002, halt, Event::Tick), Action::Stop(c));
                }
                Event::Lost(_) => assert_eq!(s.step(3, halt, event), Action::Stop(c)),
                _ => {
                    assert_eq!(s.step(3, halt, event), Action::Fenced);
                    assert!(!s.due(30_000));
                }
            }
        }
        let mut s = table();
        assert_eq!(s.step(1, halt, Event::Ready(c, 2)), Action::Stop(c));
        let mut s = table();
        assert_eq!(s.step(1, OK, Event::InitReceived(c)), Action::None);
        assert_eq!(s.step(2, halt, Event::Ready(c, 2)), Action::Stop(c));
        let mut s = table();
        s.step(1, OK, Event::Ready(c, 2));
        assert_eq!(
            s.step(
                2,
                Policy {
                    enabled: false,
                    ..halt
                },
                Event::Tick
            ),
            Action::Stop(c)
        );
    }
    #[test]
    fn dispatch_rechecks_resources_and_latches_disable_and_halt() {
        for policy in [
            Policy {
                enabled: false,
                ..OK
            },
            Policy {
                machine_end: true,
                ..OK
            },
            Policy {
                resources: false,
                ..OK
            },
            Policy {
                enabled: false,
                machine_end: true,
                ..OK
            },
        ] {
            let mut s = table();
            loss(&mut s, 0, 1);
            assert_eq!(s.step(1000, policy, Event::Tick), Action::Offline);
            assert_eq!(s.step(5000, OK, Event::Tick), Action::None);
            assert_eq!(s.window.used(), 0);
        }
        let mut s = table();
        loss(&mut s, 0, 1);
        s.step(1000, OK, Event::Tick);
        let stop = Policy {
            machine_end: true,
            ..OK
        };
        assert_eq!(
            s.step(1001, stop, Event::Spawned(child(2))),
            Action::Stop(child(2))
        );
        loss(&mut s, 1002, 2);
        assert_eq!(s.phase, Phase::Offline);
    }
    #[test]
    fn gap_rebaselines_without_renewing_start_and_production_never_replaces() {
        let c = child(1);
        let mut s = Supervisor::initial(0, c);
        s.step(1, OK, Event::Ready(c, 4));
        for t in (100000..160000).step_by(2000) {
            assert_eq!(s.step(t, OK, Event::Beat(c, 4)), Action::None);
        }
        assert_eq!(s.step(160000, OK, Event::Beat(c, 4)), Action::Stop(c));
        s.step(160001, OK, Event::Reaped(c));
        assert_eq!(s.phase, Phase::Offline);
        assert_eq!(s.step(2000000, OK, Event::Tick), Action::None);
        assert_eq!(s.window.used(), 0);
        // A gap during setup excludes only the missed observations.
        for ready in [true, false] {
            let mut s = Supervisor::initial(0, c);
            for t in [0, 2000, 4000, 6000, 8000] {
                assert_eq!(s.step(t, OK, Event::InitReceived(c)), Action::None);
            }
            let event = if ready {
                Event::Ready(c, 2)
            } else {
                Event::InitReceived(c)
            };
            assert_eq!(s.step(50_000, OK, event), Action::None);
            if ready {
                assert_eq!(s.phase, Phase::Online);
            } else {
                assert_eq!(s.step(51_999, OK, event), Action::None);
                assert_eq!(s.step(52_000, OK, event), Action::Stop(c));
            }
        }
        let mut s = table();
        s.last = u64::MAX;
        loss(&mut s, 1, 1);
        assert_eq!(s.phase, Phase::Offline);
    }
    #[test]
    fn delayed_owner_init_still_reaches_online() {
        let c = child(1);
        let mut s = Supervisor::initial(0, c);
        // Owner is still bringing up the NIC and writing the readiness fact.
        for t in (0..=15_000).step_by(100) {
            assert_eq!(s.step(t, OK, Event::Tick), Action::None, "tick {t}");
        }
        assert_eq!(s.step(15_050, OK, Event::InitReceived(c)), Action::None);
        assert_eq!(s.phase, Phase::Starting);
        assert_eq!(s.step(15_100, OK, Event::Ready(c, 2)), Action::None);
        assert_eq!(s.phase, Phase::Online);
    }

    #[test]
    fn first_ready_at_tick_10500() {
        let c = child(1);
        let mut s = Supervisor::initial(0, c);
        assert_eq!(s.step(10_000, OK, Event::Tick), Action::None);
        assert_eq!(s.step(10_500, OK, Event::Ready(c, 2)), Action::None);
        assert_eq!(s.phase, Phase::Online);
    }

    #[test]
    fn exact_join_survives_reuse_and_local_work_runs_through_delays() {
        use crate::ssh_bridge::*;
        let mut s = table();
        let mut t = 0;
        // Exercise continuing host I/O on one open description. Unlink
        // it first so a hidden reopen cannot satisfy the offset checks.
        use std::io::{Read, Seek, Write};
        let path = std::env::temp_dir().join(std::format!("absd-local-{}", std::process::id()));
        let mut local = std::fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        for g in 1..=4 {
            let c = child(g);
            let mut j = Join::default();
            s.step(t, OK, j.event(&s, true, Some((2, 2))));
            assert!(!s.online());
            j.report(ROUTED, &[]);
            s.step(t, OK, j.event(&s, true, None));
            assert!(!s.online());
            s.step(t, OK, j.event(&s, true, Some((3, 3))));
            assert!(s.online());
            j.report(SEALED, &[]);
            j.report(FENCED, &2u64.to_le_bytes());
            j.report(PROCESSES, &[]);
            assert_eq!(s.step(t, OK, j.event(&s, true, None)), Action::Stop(c));
            assert_eq!(s.step(t, OK, j.event(&s, false, None)), Action::Fenced);
            s.step(t, OK, j.event(&s, false, None));
            assert!(s.settling());
            j.report(SEALED, &[]);
            s.step(t, OK, j.event(&s, false, None));
            if g == 4 {
                break;
            }
            for _ in 0..backoff(g as u32) {
                assert_eq!(s.step(t, OK, Event::Tick), Action::None);
                local.write_all(&[g as u8]).unwrap();
                t += 1;
            }
            assert_eq!(local.stream_position().unwrap(), t);
            assert_eq!(s.step(t, OK, Event::Tick), Action::Construct(g + 1));
            s.step(t, OK, Event::Spawned(child(g + 1)));
        }
        local.rewind().unwrap();
        for g in 1..=3 {
            let mut bytes = std::vec![0; backoff(g) as usize];
            local.read_exact(&mut bytes).unwrap();
            assert!(bytes.iter().all(|&b| b == g as u8));
        }
        assert_eq!(local.stream_position().unwrap(), 7000);
        assert_eq!(s.phase, Phase::Offline);
    }
    #[test]
    fn custody_is_distinct_from_exhaustion() {
        use crate::ssh_bridge::*;
        let c = child(1);
        for missing in [FENCED, SEALED, PROCESSES] {
            let mut s = table();
            let mut j = Join::default();
            s.step(0, OK, j.event(&s, false, None));
            for k in [FENCED, SEALED, PROCESSES] {
                if k != missing {
                    j.report(k, &0u64.to_le_bytes())
                }
            }
            s.step(1, OK, j.event(&s, false, None));
            assert!(s.settling());
            let deadline = j.event(&s, false, None);
            let expected = if missing == FENCED {
                Event::Tick
            } else {
                Event::Lost(c)
            };
            assert!(deadline == expected);
            assert_eq!(s.step(30000, OK, deadline), Action::MissingSettlement(c));
            assert_eq!(j.missing_notice().reason(), "settlement_held");
            assert_eq!(s.status().state, "held");
            j.report(missing, &0u64.to_le_bytes());
            if missing == FENCED {
                j.report(SEALED, &[]);
                j.report(PROCESSES, &[]);
            }
            let settled = j.event(&s, false, None);
            assert!(settled == Event::Settled(c));
            assert_eq!(s.step(30001, OK, settled), Action::None);
            assert_eq!(s.status().state, "backoff");
        }
        let mut s = table();
        let mut j = Join::default();
        s.step(0, OK, j.event(&s, false, None));
        let deadline = j.event(&s, false, None);
        assert!(deadline == Event::Tick);
        assert_eq!(s.step(30000, OK, deadline), Action::MissingSettlement(c));
        j.report(UNADMITTED, &[]);
        let unadmitted = j.event(&s, false, None);
        assert!(unadmitted == Event::Unadmitted(c));
        assert_eq!(s.step(30001, OK, unadmitted), Action::Offline);
        let mut s = table();
        let mut j = Join::default();
        j.report(FENCED, &0u64.to_le_bytes());
        j.report(SEALED, &[]);
        j.report(PROCESSES, &[]);
        assert_eq!(s.step(0, OK, j.event(&s, true, None)), Action::Stop(c));
        assert_eq!(s.step(2000, OK, j.event(&s, true, None)), Action::Kill(c));
        assert_eq!(
            s.step(3000, OK, j.event(&s, true, None)),
            Action::UnconfirmedReap(c)
        );
    }

    /// `svc status` never reports the PID of a transport init has reaped.
    #[test]
    fn status_reports_no_pid_once_the_transport_is_reaped() {
        let mut s = Supervisor::initial(0, child(1));
        assert_eq!(s.status().pid, child(1).pid);
        s.step(1, OK, Event::Reaped(child(1)));
        assert_eq!((s.status().state, s.status().pid), ("offline", 0));
        s.select(true);
        assert!(s.repair(1, 1));
        let Action::Construct(g) = s.step(1, OK, Event::Tick) else {
            panic!()
        };
        s.step(2, OK, Event::Spawned(child(g)));
        assert_eq!(s.status().pid, child(g).pid);
        s.step(3, OK, Event::Reaped(child(g)));
        assert_eq!(s.status().pid, 0);
    }
    #[test]
    fn local_repair_needs_current_offline_generation_and_aged_credit() {
        let mut s = Supervisor::initial(0, child(1));
        s.select(true);
        assert!(!s.repair(0, 1));
        loss(&mut s, 0, 1);
        for at in [1000, 3000, 7000] {
            let Action::Construct(g) = s.step(at, OK, Event::Tick) else {
                panic!()
            };
            s.step(at, OK, Event::Failed(g));
        }
        assert_eq!(s.status().state, "offline");
        assert!(!s.repair(600999, 4));
        assert!(!s.repair(601000, 1));
        assert!(s.repair(601000, 4));
        assert!(!s.repair(601000, 4));
        assert_eq!(s.step(601000, OK, Event::Tick), Action::Construct(5));
        s.step(601001, OK, Event::Spawned(child(5)));
        let off = Policy {
            enabled: false,
            ..OK
        };
        s.step(601002, off, Event::Tick);
        s.step(601003, off, Event::Reaped(child(5)));
        assert!(s.settling());
        s.step(601004, off, Event::Settled(child(5)));
        assert_eq!(s.status().state, "offline");
    }
    #[test]
    fn pending_and_custody_never_claim_ended_sessions_or_machine_disposition() {
        use core::fmt::Write;
        for n in [
            Notice::Pending,
            Notice::Reap,
            Notice::Missing,
            Notice::Exhausted,
        ] {
            let mut text = crate::LineBuffer::new();
            write!(text, "{n}").unwrap();
            let line = core::str::from_utf8(text.as_bytes()).unwrap();
            assert!(
                !line.contains("ended")
                    && !line.contains("reset")
                    && !line.contains("available again")
            );
        }
        assert_ne!(Notice::Reap.reason(), Notice::Missing.reason());
        let mut text = crate::LineBuffer::new();
        write!(
            text,
            "{}",
            Notice::Retry {
                ended: 2,
                attempt: 1
            }
        )
        .unwrap();
        assert_eq!(
            text.as_bytes(),
            b"SSH stopped unexpectedly. 2 remote sessions ended. Retrying in 1 second (1 of 3)."
        );
    }
}
