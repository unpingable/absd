//! Init's direct child, never a constructor. Only init's single reap loop
//! mutates these words. No child-supplied value selects a process handle.
use super::*;
use absd_user::broker::{TRANSPORT_ROLES, startup_record, transport_selected, transport_start};
use absd_user::ssh_bridge::*;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
static INBOX: AtomicU64 = AtomicU64::new(0);
static OUTBOX: AtomicU64 = AtomicU64::new(0);
static COMMANDS: AtomicU64 = AtomicU64::new(0);
static EVENTS: AtomicU64 = AtomicU64::new(0);
static UNKNOWN: AtomicU64 = AtomicU64::new(0);
static OUTPUT: AtomicU64 = AtomicU64::new(0);
static HANDLE: AtomicU64 = AtomicU64::new(0);
static PID: AtomicU64 = AtomicU64::new(0);
static CELL: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "fault-qualification")]
static INJECTED: AtomicU64 = AtomicU64::new(0);
pub fn pid() -> u64 {
    PID.load(Relaxed)
}

// One wait on worker stdout still paces the supervision loop. Do not
// charge another tick per unrelated empty log pipe on every relay pass.
// EOF, queued data and failed observations take the original read path.
pub fn skip_empty(handle: u64) -> bool {
    handle != 0
        && pid() != 0
        && Pipe::from_raw(handle)
            .info()
            .is_ok_and(|i| i.available == 0 && i.writers != 0)
}

// A level-triggered wake on an already buffered or closed pipe could
// spin under backpressure. Only subscribe to new arrivals on idle pipes.
pub fn idle_inputs() -> Option<[u64; 2]> {
    let inputs = [INBOX.load(Relaxed), EVENTS.load(Relaxed)];
    inputs.into_iter().all(skip_empty).then_some(inputs)
}

struct Ends([u64; 9]);
impl Drop for Ends {
    fn drop(&mut self) {
        for h in self.0 {
            if h != 0 {
                let _ = close(h);
            }
        }
    }
}
pub struct Owner(pub u64, pub u64);
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = close(self.0);
        let _ = close(self.1);
    }
}
pub fn start(console: Console) -> Result<Option<Owner>, &'static str> {
    if !transport_selected(
        fsd_boot() && worker_nic() != 0,
        matches!(option_env!("ABSD_TRANSPORT_PRESENT"), Some("1")),
        EXTERNAL_READER_PRESENT,
    ) {
        return Ok(None);
    }
    match connect(console) {
        Ok(pair) => Ok(Some(pair)),
        Err(_) if UNKNOWN.load(Relaxed) != 0 => Err("ssh_reap_unconfirmed"),
        Err(reason) => {
            let mut line = LineBuffer::new();
            let _ = writeln!(line, "SSH TRANSPORT OFFLINE {reason}");
            let _ = external_line(console, &line);
            Ok(None)
        }
    }
}
pub(super) fn connect(console: Console) -> Result<Owner, &'static str> {
    let mut ends = Ends([0; 9]);
    (ends.0[0], ends.0[1]) = split_pipe(console)?;
    (ends.0[2], ends.0[3]) = split_pipe(console)?;
    construct(console, 1)?;
    let [inbox, commands, events, outbox, ..] = ends.0;
    INBOX.store(inbox, Relaxed);
    OUTBOX.store(outbox, Relaxed);
    ends.0.fill(0);
    Ok(Owner(commands, events))
}
fn construct(console: Console, generation: u64) -> Result<(), &'static str> {
    let mut ends = Ends([0; 9]);
    for i in [0, 2, 4, 6] {
        (ends.0[i], ends.0[i + 1]) = split_pipe(console)?;
    }
    ends.0[8] = Cell::create(0).map_err(|_| "progress cell")?.raw();
    let [sr, sw, cr, cw, er, ew, _, sink, cell] = ends.0;
    let mut record = [0; 32];
    let n = startup_record(&mut record, &TRANSPORT_ROLES, &[0, 0]).ok_or("startup record")?;
    Pipe::from_raw(sw)
        .write_all(&record[..n])
        .map_err(|_| "startup pipe")?;
    Pipe::from_raw(cw)
        .write_all(&generation.to_le_bytes())
        .map_err(|_| "generation delivery")?;
    // Keep diagnostics separate from the worker's readiness stream.
    let (program, copies) = transport_start(sr, cr, ew, cell, sink);
    let frames = frame_budget(option_env!("ABSD_TRANSPORT_FRAMES"), 9434);
    let child = if served() {
        spawn_served_reserved(console, "ssh-transport", frames, program, &copies)
    } else {
        spawn_many_copy(program, &copies)
    }
    .map_err(|_| "spawn refused")?;
    HANDLE.store(child.raw(), Relaxed);
    let Ok(identity) = info(Some(child)) else {
        let _ = kill(child);
        // Without a PID we cannot recognize a later wait-any. Never
        // act on this numeric handle after wait-any might consume it.
        if wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS).is_err() {
            UNKNOWN.store(1, Relaxed);
        }
        HANDLE.store(0, Relaxed);
        return Err("identity unavailable");
    };
    PID.store(identity.pid, Relaxed);
    COMMANDS.store(cw, Relaxed);
    EVENTS.store(er, Relaxed);
    CELL.store(cell, Relaxed);
    OUTPUT.store(ends.0[6], Relaxed);
    for i in [3, 4, 6, 8] {
        ends.0[i] = 0;
    }
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "SSH TRANSPORT START pid={}", identity.pid);
    let _ = external_line(console, &line);
    Ok(())
}
// One bounded transfer per poll. After exact wait the sole writer is
// gone, so drain the remaining pipe contents before forgetting the PID.
fn output(console: Console) -> bool {
    let h = OUTPUT.load(Relaxed);
    if h == 0 {
        return false;
    }
    let mut bytes = [0; 256];
    if let Ok(n) = Pipe::from_raw(h).read_timeout(&mut bytes, 1)
        && n != 0
    {
        service_record(console, pid(), 1, 2, &bytes[..n]);
        return true;
    }
    false
}
fn release(console: Console) {
    retire(&COMMANDS);
    retire(&EVENTS);
    while output(console) {}
    let reader = OUTPUT.swap(0, Relaxed);
    if reader != 0 {
        let _ = close(reader);
    }
    HANDLE.store(0, Relaxed);
    PID.store(0, Relaxed);
    #[cfg(feature = "fault-qualification")]
    INJECTED.store(0, Relaxed);
    let cell = CELL.swap(0, Relaxed);
    if cell != 0 {
        let _ = close(cell);
    }
}
// A successful wait-any consumes the kernel child handle. Never translate
// its status into a worker request, including statuses 0 and 98.
pub fn reaped(
    console: Console,
    observed: u64,
    #[cfg(feature = "fault-qualification")] outcome: Outcome,
) -> bool {
    if observed == 0 || pid() != observed || HANDLE.load(Relaxed) == 0 {
        return false;
    }
    #[cfg(feature = "fault-qualification")]
    if INJECTED.load(Relaxed) == observed {
        let mut line = LineBuffer::new();
        let killed = u8::from(matches!(outcome, Outcome::Killed));
        let _ = writeln!(
            line,
            "SSH TRANSPORT INJECTION REAP pid={observed} killed={killed}"
        );
        let _ = external_line(console, &line);
    }
    release(console);
    // Watch reports the reap after reading any queued policy withdrawal.
    true
}
fn retire(slot: &AtomicU64) {
    let h = slot.swap(0, Relaxed);
    if h != 0 {
        let _ = close(h);
    }
}
pub fn finish(console: Console) -> Result<(), &'static str> {
    retire(&INBOX);
    retire(&OUTBOX);
    if UNKNOWN.load(Relaxed) != 0 {
        return Err("ssh_reap_unconfirmed");
    }
    let h = HANDLE.load(Relaxed);
    if h != 0 {
        let child = Child::from_raw(h);
        let _ = kill(child);
        wait_timeout(Some(child), SERVED_RECOVERY_STOP_TICKS)
            .map_err(|_| "ssh_reap_unconfirmed")?;
        release(console);
    }
    Ok(())
}

use absd_user::ssh_supervisor::{Action, Child as Identity, Event, Policy, Supervisor};

use absd_user::ssh_supervisor::Join;

// Only the stable owner has the outer endpoints. The child sees just
// STP bytes in new pipes. A bounded relay avoids handle transfer into a
// running process and discards any tail after wait-any.
fn pipe(slot: &AtomicU64) -> Pipe {
    Pipe::from_raw(slot.load(Relaxed))
}
fn send(tag: Tag, kind: u8, data: &[u8]) -> bool {
    let out = pipe(&OUTBOX);
    out.info()
        .is_ok_and(|i| i.space >= SIZE as u64 && i.readers != 0)
        && out.write_timeout(&tag.encode(kind, data), 1) == Ok(SIZE)
}

use absd_user::ssh_supervisor::{Notice, Status};

#[derive(Clone, Copy)]
struct Record {
    tick: u64,
    status: Status,
    notice: Notice,
    request: Option<service_control::Request>,
    ended: Option<u64>,
}
impl core::fmt::Display for Record {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = self.status;
        write!(
            f,
            "tick={} service=sshd generation={} pid={} reason={} remaining={} deadline={}",
            self.tick,
            s.generation,
            s.pid,
            self.notice.reason(),
            s.remaining,
            s.deadline
        )?;
        if let Some(n) = self.ended {
            write!(f, " ended={n}")?
        }
        if let Some(r) = self.request {
            write!(f, " id={} action={}", r.id, r.action.word())?;
            match r.action {
                service_control::Action::Start if self.notice == Notice::Available => write!(
                    f,
                    " transition=started replaces={} listener=yes",
                    r.generation
                )?,
                service_control::Action::Stop | service_control::Action::Kill
                    if self.ended.is_some() =>
                {
                    f.write_str(" transition=stopped reaped=yes settlement=complete")?
                }
                _ => f.write_str(" transition=outcome-unknown")?,
            }
        }
        Ok(())
    }
}

pub struct Watch {
    request: Option<service_control::Request>,
    history: [Option<Record>; 8],
    next: usize,
    query: u64,
    checking: Option<u64>,
    admitted: bool,
    pending: bool,
    policy: Supervisor,
    child: Identity,
    join: Join,
    offer: bool,
    sent_data: bool,
    published: bool,
    active: bool,
    closed: bool,
    enabled: bool,
    // Only a first-offer withdrawal or an accepted local stop is quiet.
    disabled_by_request: bool,
    ending: bool,
}
/// Test-only: the injection gates [`Watch::hold_for_tests`] can shut.
#[cfg(all(test, feature = "fault-qualification"))]
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub enum Gate {
    Offline,
    Disabled,
    Ending,
    Closed,
    Pending,
}
fn current(generation: u64) -> Identity {
    Identity {
        generation,
        handle: HANDLE.load(Relaxed),
        pid: pid(),
    }
}
impl Watch {
    pub fn describe(&self, history: bool, out: &mut dyn Write) {
        if history {
            if let Ok(id) = absd_user::boot_id() {
                let _ = write!(out, "boot=");
                for b in id {
                    let _ = write!(out, "{b:02x}");
                }
                let _ = writeln!(out);
            }
            for i in 0..self.history.len() {
                if let Some(entry) = self.history[(self.next + i) % self.history.len()] {
                    let _ = writeln!(out, "{entry}");
                }
            }
        } else {
            let s = self.policy.status();
            let state = if s.state == "running" && !self.active {
                "starting"
            } else {
                s.state
            };
            let _ = writeln!(
                out,
                "service=sshd state={state} generation={} pid={} remaining={} deadline={} enabled={} control=local",
                s.generation, s.pid, s.remaining, s.deadline, self.enabled
            );
        }
    }
    pub fn change(&mut self, r: &service_control::Request) -> Result<(), service_control::Reason> {
        use service_control::{Action as Op, Reason};
        let (generation, pid) = self.policy.identity();
        if r.generation != generation || (r.pid != 0 && r.pid != pid) {
            return Err(Reason::Stale);
        }
        let s = self.policy.status();
        if self.ending || self.policy.retiring() {
            return Err(Reason::CustodyUnknown);
        }
        if self.request.is_some() && r.action != Op::Stop {
            return Err(Reason::RestartPending);
        }
        match r.action {
            Op::Start => {
                if s.state != "offline" {
                    return Err(Reason::AlreadyRunning);
                }
                if !self.policy.repair(time(), r.generation) {
                    return Err(Reason::WindowFull);
                }
                self.enabled = true;
                self.disabled_by_request = false;
            }
            Op::Stop if s.state != "offline" => self.disable(),
            Op::Kill if self.policy.awaiting_reap() && current(r.generation) == self.child => {
                kill(Child::from_raw(self.child.handle)).map_err(|_| Reason::CustodyUnknown)?;
            }
            _ => return Err(Reason::NotRunning),
        }
        self.request = Some(*r);
        Ok(())
    }
    // Qualification alone may induce an unexpected exit. Normal supervision
    // still owns close, reap, settlement and the restart decision.
    #[cfg(feature = "fault-qualification")]
    pub fn inject_transport_fault(&self, console: Console) {
        let child = self.child;
        if !self.active
            || !self.policy.online()
            || !self.enabled
            || self.ending
            || self.closed
            || self.request.is_some()
            || current(child.generation) != child
            || INJECTED.load(Relaxed) != 0
            || kill(Child::from_raw(child.handle)).is_err()
        {
            let _ = external_line(console, &line_of("SSH TRANSPORT INJECTION REFUSED"));
            return;
        }
        INJECTED.store(child.pid, Relaxed);
        let mut line = LineBuffer::new();
        let _ = writeln!(
            line,
            "SSH TRANSPORT INJECTION REQUESTED generation={} pid={}",
            child.generation, child.pid
        );
        let _ = external_line(console, &line);
    }

    /// Test-only: shut exactly one injection gate and leave every other
    /// gate as it is, so each refusal condition is observed alone.
    #[cfg(all(test, feature = "fault-qualification"))]
    #[allow(dead_code)]
    pub fn hold_for_tests(&mut self, gate: Gate) {
        match gate {
            // A policy that is not online yet is not retiring either.
            Gate::Offline => self.policy = Supervisor::initial(time(), self.child),
            Gate::Disabled => self.enabled = false,
            Gate::Ending => self.ending = true,
            Gate::Closed => self.closed = true,
            Gate::Pending => {
                self.request = Some(service_control::Request {
                    id: 1,
                    action: service_control::Action::Start,
                    service: 1,
                    session: 0,
                    generation: self.child.generation,
                    pid: self.child.pid,
                })
            }
        }
    }

    fn disable(&mut self) {
        self.enabled = false;
        self.disabled_by_request = true;
    }

    fn announce(&mut self, console: Console, notice: Notice, complete: bool) {
        let request = if complete { self.request.take() } else { None };
        let entry = Record {
            tick: time(),
            status: self.policy.status(),
            notice,
            request,
            ended: if matches!(
                notice,
                Notice::Pending | Notice::Missing | Notice::MissingSeal | Notice::Reap
            ) {
                None
            } else {
                self.join.count
            },
        };
        self.history[self.next] = Some(entry);
        self.next = (self.next + 1) % self.history.len();
        let mut line = LineBuffer::new();
        let _ = write!(line, "{entry}");
        service_record(console, getpid(), 1, 3, line.as_bytes());
        if self.disabled_by_request && matches!(notice, Notice::Pending | Notice::Disabled) {
            return;
        }
        let mut text = LineBuffer::new();
        let _ = write!(text, "{notice}");
        let _ = send(self.tag(), NOTICE, text.as_bytes());
        let _ = writeln!(text);
        let _ = external_line(console, &text);
    }

    pub fn new() -> Option<Self> {
        let child = current(1);
        if child.pid == 0 || child.handle == 0 || CELL.load(Relaxed) == 0 {
            return None;
        }
        let mut policy = Supervisor::initial(time(), child);
        policy.select(served());
        Some(Self {
            request: None,
            history: [None; 8],
            next: 0,
            query: 0,
            checking: None,
            admitted: false,
            pending: false,
            policy,
            child,
            join: Join::default(),
            offer: true,
            sent_data: false,
            published: false,
            active: false,
            closed: false,
            enabled: true,
            disabled_by_request: false,
            ending: false,
        })
    }
    fn tag(&self) -> Tag {
        Tag {
            generation: self.child.generation,
            pid: self.child.pid,
            handle: self.child.handle,
            issuer: unsafe { FSD_SERVER_PID },
        }
    }
    fn relay(&mut self, console: Console) {
        let tag = self.tag();
        if self.offer {
            self.offer = !send(tag, OFFER, &[]);
            if self.offer {
                return;
            }
        }
        let live = pid() != 0 && !self.policy.retiring() && !self.closed;
        let commands = pipe(&COMMANDS);
        let inbox = pipe(&INBOX);
        for _ in 0..4 {
            if !inbox.info().is_ok_and(|i| i.available >= SIZE as u64) {
                break;
            }
            if live
                && commands
                    .info()
                    .is_ok_and(|i| i.readers != 0 && i.space < BODY as u64)
            {
                break;
            }
            let mut b = [0; SIZE];
            if inbox.read_timeout(&mut b, 1) != Ok(SIZE) {
                break;
            }
            let Some((from, kind, body)) = Tag::decode(&b) else {
                continue;
            };
            if from != tag {
                continue;
            }
            match kind {
                DATA if live && !self.join.unadmitted => {
                    self.sent_data = true;
                    if commands.write_timeout(body, 1) != Ok(body.len()) {
                        break;
                    }
                }
                ADMIT if self.checking.is_some() && body == self.query.to_le_bytes() => {
                    self.admitted = true
                }
                ACTIVE
                    if self.published && live && !self.active && self.enabled && !self.ending =>
                {
                    self.active = true;
                    if self.child.generation > 1 {
                        // The active local terminal omits worker diagnostics.
                        // This exact PUBLISH confirmation is init's own evidence.
                        let mut line = LineBuffer::new();
                        let _ = writeln!(
                            line,
                            "SSH TRANSPORT LISTENING generation={} pid={}",
                            self.child.generation, self.child.pid
                        );
                        let _ = external_line(console, &line);
                        self.announce(console, Notice::Available, true);
                    }
                }
                // The worker also sends DISABLE for a failed repair CHECK
                // or a refused successor OFFER. Construction clears pending,
                // so only the initial offer can be an ordinary policy stop.
                DISABLE
                    if self.child.generation == 1
                        && self.checking.is_none()
                        && !self.pending
                        && !self.published =>
                {
                    self.disable()
                }
                DISABLE => self.enabled = false,
                END => self.ending = true,
                // The full relay tag has already been checked. Only a
                // successor refused before Init can have an empty attempt.
                UNADMITTED => {
                    if self.child.generation > 1 && !self.sent_data && !self.join.unadmitted {
                        self.join.report(kind, body);
                        if self.join.unadmitted {
                            self.enabled = false;
                        }
                    }
                }
                _ => self.join.report(kind, body),
            }
        }
        if !live {
            return;
        }
        let events = pipe(&EVENTS);
        for _ in 0..4 {
            // Do not let a final burst of data consume the slot needed
            // to tell the managed terminal about a crash.
            if !pipe(&OUTBOX)
                .info()
                .is_ok_and(|i| i.space >= 2 * SIZE as u64)
            {
                break;
            }
            if !events
                .info()
                .is_ok_and(|i| i.available != 0 && i.writers != 0)
            {
                break;
            }
            let mut bytes = [0; BODY];
            let Ok(n) = events.read_timeout(&mut bytes, 1) else {
                break;
            };
            if n == 0 || !send(tag, DATA, &bytes[..n]) {
                break;
            }
        }
    }
    pub fn poll(&mut self, mut console: Console) -> Result<(), &'static str> {
        if UNKNOWN.load(Relaxed) != 0 {
            return Err("ssh_reap_unconfirmed");
        }
        self.relay(console);
        if pipe(&OUTPUT).info().is_ok_and(|i| i.available != 0) {
            output(console);
        }
        let child = self.child;
        let cell = Cell::from_raw(CELL.load(Relaxed));
        let live = current(child.generation) == child;
        let sample = live.then(|| cell.read().ok()).flatten();
        let event = self.join.event(&self.policy, live, sample);
        if matches!(event, Event::Reaped(_)) && !self.disabled_by_request {
            let _ = console.write_str("SSH TRANSPORT OFFLINE reaped\n");
        }
        let policy = Policy {
            enabled: self.enabled,
            machine_end: self.ending,
            resources: served()
                && unsafe { FSD_SERVER_HANDLE != 0 && SERVED_WORKER_HANDLE != 0 }
                && pipe(&OUTBOX).info().is_ok_and(|i| i.readers == 1)
                && pipe(&INBOX).info().is_ok_and(|i| i.writers == 1),
        };
        let now = time();
        // Ask again at dispatch, including after operator repair. No charge
        // and no spawn on a missing or stale policy response.
        if self.policy.due(now) && self.enabled && !self.ending && policy.resources {
            if self.checking.is_none() {
                self.admitted = false;
                // A full policy pipe is resource refusal too. Do not
                // suspend a due repair indefinitely waiting to send.
                if let Some(id) = self.query.checked_add(1)
                    && send(self.tag(), CHECK, &id.to_le_bytes())
                {
                    self.query = id;
                    self.checking = Some(now.saturating_add(10_000));
                    return Ok(());
                }
            }
            if self.checking.is_some_and(|at| now < at) {
                if !self.admitted {
                    return Ok(());
                }
            } else {
                self.enabled = false;
            }
        }
        let policy = Policy {
            enabled: self.enabled,
            ..policy
        };
        let mut action = self.policy.step(now, policy, event);
        if !self.policy.due(now) {
            self.checking = None;
        }
        if matches!(action, Action::Fenced | Action::Stop(_))
            && !self.pending
            && !self.join.unadmitted
        {
            self.pending = true;
            self.announce(console, Notice::Pending, false);
        }
        if matches!(event, Event::Settled(_)) && self.policy.status().state == "backoff" {
            let s = self.policy.status();
            self.announce(
                console,
                Notice::Retry {
                    ended: self.join.count.unwrap_or(0),
                    attempt: 4 - s.remaining,
                },
                true,
            );
        }
        if let Action::Construct(g) = action {
            match construct(console, g) {
                Ok(()) => {
                    self.child = current(g);
                    self.join = Join::default();
                    self.pending = false;
                    self.offer = true;
                    self.sent_data = false;
                    self.published = false;
                    self.active = false;
                    self.closed = false;
                    action = self.policy.step(time(), policy, Event::Spawned(self.child));
                }
                Err(_) if UNKNOWN.load(Relaxed) != 0 => return Err("ssh_reap_unconfirmed"),
                Err(reason) => {
                    let _ = writeln!(console, "SSH TRANSPORT SPAWN REFUSED {reason}");
                    action = self.policy.step(time(), policy, Event::Failed(g));
                    self.announce(console, Notice::SpawnFailed, true);
                }
            }
        }
        match action {
            Action::Stop(c) if c == current(c.generation) => {
                let progress = Cell::from_raw(CELL.load(Relaxed));
                if let Ok((v, _)) = progress.read() {
                    let _ = progress.transition(v, u64::MAX);
                }
                if !self.disabled_by_request {
                    let _ = console.write_str("SSH TRANSPORT STOP timeout or withdrawal\n");
                }
            }
            Action::Kill(c) if c == current(c.generation) => {
                let _ = kill(Child::from_raw(c.handle));
            }
            Action::Offline => {
                self.checking = None;
                let exhausted = self.enabled && self.policy.status().remaining == 0;
                self.announce(
                    console,
                    if matches!(event, Event::Unadmitted(_)) {
                        Notice::Unadmitted
                    } else if exhausted {
                        Notice::Exhausted
                    } else {
                        Notice::Disabled
                    },
                    true,
                );
            }
            Action::UnconfirmedReap(_) => {
                self.announce(console, Notice::Reap, true);
                return Err(Notice::Reap.reason());
            }
            Action::MissingSettlement(_) => {
                self.announce(console, self.join.missing_notice(), true);
            }
            _ => {}
        }
        if !self.offer && (!live || self.policy.retiring()) && !self.closed {
            self.closed = send(self.tag(), CLOSE, &[]);
        }
        if self.policy.online()
            && !self.published
            && live
            && sample.is_some_and(|(_, v)| v > 1 && v != u64::MAX)
        {
            self.published = send(self.tag(), PUBLISH, &[]);
        }
        Ok(())
    }
}
