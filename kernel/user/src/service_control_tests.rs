//! Host tests for init's operator service control (absd-coord #134):
//! `rustc --edition 2024 --test user/src/service_control_tests.rs`, run by
//! `make service-control-test` (and its mutants by
//! `scripts/test-service-control.py --mutants`). The fake host below drives
//! the real `logd_policy::Policy` exactly as init's glue does; only the
//! kernel effects (closing logd's input, killing the exact child, spawning a
//! replacement) are simulated.
#![allow(dead_code)]
#[path = "logd_policy.rs"]
mod logd_policy;
#[path = "../../abi/src/restart_budget.rs"]
#[allow(dead_code)]
mod restart_budget;
#[path = "service_control.rs"]
mod service_control;

use logd_policy::{Policy, State};
use service_control::*;

/// The logd child as init holds it: generation and pid, and whether its
/// input pipe is still open (graceful stop closes it).
#[derive(Clone, Copy, Debug)]
struct Child {
    generation: u64,
    pid: u64,
    input_open: bool,
    killed: bool,
}

struct Fake {
    now: u64,
    present: bool,
    policy: Policy,
    child: Option<Child>,
    /// A retained handle whose pid is unknown (logd_spawn's identity failure).
    unconfirmed: bool,
    quarantined: bool,
    generation: u64,
    next_pid: u64,
    kill_error: Option<i64>,
    adopted: Result<Vec<Adopted>, i64>,
    records: Vec<(u8, String)>,
    effects: Vec<&'static str>,
}

impl Fake {
    fn new() -> Self {
        let mut fake = Self {
            now: 1000,
            present: true,
            policy: Policy::new(),
            child: None,
            unconfirmed: false,
            quarantined: false,
            generation: 0,
            next_pid: 4,
            kill_error: None,
            adopted: Ok(Vec::new()),
            records: Vec::new(),
            effects: Vec::new(),
        };
        assert!(fake.policy.begin(fake.now));
        fake.spawn();
        fake
    }
    /// What `logd_spawn` does after a successful spawn.
    fn spawn(&mut self) {
        self.policy.spawned(self.now);
        self.generation += 1;
        self.child = Some(Child {
            generation: self.generation,
            pid: self.next_pid,
            input_open: true,
            killed: false,
        });
        self.next_pid += 1;
    }
    /// What `logd_step` does when no child is held.
    fn step(&mut self) {
        if self.child.is_none() && !self.unconfirmed && self.policy.begin(self.now) {
            self.spawn();
        }
    }
    /// The reap in `reap_adopted_orphans` plus `logd_ended`, then the hook.
    fn reap(&mut self, control: &mut Controller, end: End) {
        let child = self.child.take().expect("a live child to reap");
        let status = match end {
            End::Exited(status) => status,
            End::Faulted(vector) => -vector - 1000,
            End::Killed => -1,
        };
        self.policy.ended(self.now, status);
        control.ended(self, child.generation, child.pid, end);
    }
    fn lines(&self) -> Vec<&str> {
        self.records.iter().map(|(_, text)| text.as_str()).collect()
    }
    fn transitions(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|(_, text)| {
                text.split(' ')
                    .find_map(|word| word.strip_prefix("transition="))
                    .map(str::to_string)
            })
            .collect()
    }
}

impl Host for Fake {
    fn now(&self) -> u64 {
        self.now
    }
    fn logd(&self) -> Logd {
        let (child, pid, generation) = match (self.child, self.unconfirmed) {
            (Some(child), _) => (true, child.pid, child.generation),
            (None, true) => (true, 0, self.generation),
            (None, false) => (false, 0, self.generation),
        };
        logd_custody(
            self.present,
            self.policy.state,
            child,
            pid,
            generation,
            self.quarantined,
        )
    }
    fn essential_pid(&self, service: u8) -> Option<u64> {
        match service {
            SERVICE_SSHD => Some(3),
            SERVICE_FSD => Some(2),
            _ => None,
        }
    }
    fn crash_restarts(&self) -> u8 {
        self.policy.restarts
    }
    fn graceful(&mut self) -> Result<(), i64> {
        self.effects.push("close-input");
        let child = self.child.as_mut().ok_or(-9)?;
        child.input_open = false;
        assert!(self.policy.operator_stop());
        Ok(())
    }
    fn force(&mut self) -> Result<(), i64> {
        self.effects.push("kill");
        if let Some(code) = self.kill_error {
            return Err(code);
        }
        let child = self.child.as_mut().ok_or(-9)?;
        child.killed = true;
        assert!(self.policy.operator_stop());
        Ok(())
    }
    fn start(&mut self) -> Result<(), i64> {
        self.effects.push("start");
        if self.policy.operator_start(self.now) {
            Ok(())
        } else {
            Err(-1)
        }
    }
    fn record(&mut self, service: u8, text: &str) {
        assert!(text.len() <= 256, "a ring record is at most 256 bytes: {text}");
        self.records.push((service, text.to_string()));
    }
    fn adopted(&self, out: &mut [Adopted; MAX_PROCESSES]) -> Result<usize, i64> {
        let rows = self.adopted.as_ref().map_err(|code| *code)?;
        out[..rows.len()].copy_from_slice(rows);
        Ok(rows.len())
    }
}

fn request(id: u32, action: Action, service: u8, generation: u64, pid: u64) -> Request {
    Request {
        id,
        action,
        service,
        session: 2,
        generation,
        pid,
    }
}

fn ask(control: &mut Controller, host: &mut Fake, request: Request) -> (Verdict, String) {
    let mut text = Text::<MAX_REPLY_TEXT>::new();
    let (verdict, reason) = control.request(host, &request, &mut text);
    assert_eq!(verdict == Verdict::Refused, reason.is_some(), "a refusal names its reason");
    if let Some(reason) = reason {
        assert!(text.as_str().contains(&format!("reason={}", reason.word())), "{}", text.as_str());
    }
    (verdict, text.as_str().to_string())
}

// ---- wire ----

#[test]
fn request_and_reply_frames_round_trip_and_match_the_shared_golden() {
    let req = request(7, Action::Stop, SERVICE_LOGD, 3, 12);
    let bytes = req.encode();
    assert_eq!(bytes.len(), REQUEST_BYTES);
    assert_eq!(Request::decode(&bytes), Ok(req));
    let header = ReplyHeader {
        id: 7,
        verdict: Verdict::Dispatched,
        reason: None,
        length: 120,
    };
    assert_eq!(ReplyHeader::decode(&header.encode()), Ok(header));
    let golden = include_str!("../../tests/fixtures/service-control-v1.hex");
    let mut lines = golden.lines().filter(|line| !line.starts_with('#'));
    assert_eq!(lines.next(), Some(hex(&bytes).as_str()), "request golden");
    assert_eq!(lines.next(), Some(hex(&header.encode()).as_str()), "reply golden");
    let refused = ReplyHeader {
        id: 8,
        verdict: Verdict::Refused,
        reason: Some(Reason::Stale),
        length: 0,
    };
    assert_eq!(lines.next(), Some(hex(&refused.encode()).as_str()), "refusal golden");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn malformed_frames_are_refused_by_the_decoder() {
    let good = request(1, Action::Kill, SERVICE_LOGD, 1, 4).encode();
    let mut bad = good;
    bad[0] ^= 1;
    assert_eq!(Request::decode(&bad), Err(Reason::Malformed), "magic");
    let mut bad = good;
    bad[12] = 0;
    assert_eq!(Request::decode(&bad), Err(Reason::Malformed), "action zero");
    bad[12] = 6;
    assert_eq!(Request::decode(&bad), Err(Reason::Malformed), "action past start");
    let mut bad = good;
    bad[8..12].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(Request::decode(&bad), Err(Reason::Malformed), "id zero");
}

// ---- rule 3: incarnation-specific targets ----

#[test]
fn a_stale_stop_never_reaches_the_replacement() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    // Generation 1 crashes; the automatic replacement is generation 2.
    host.reap(&mut control, End::Faulted(14));
    host.now = host.policy.due;
    host.step();
    control.tick(&mut host);
    assert_eq!(host.child.unwrap().generation, 2);
    for action in [Action::Stop, Action::Kill] {
        let (verdict, text) = ask(
            &mut control,
            &mut host,
            request(9, action, SERVICE_LOGD, 1, 4),
        );
        assert_eq!(verdict, Verdict::Refused, "{action:?}");
        assert!(text.contains("reason=stale_incarnation"), "{text}");
    }
    let child = host.child.unwrap();
    assert!(child.input_open && !child.killed, "replacement untouched");
    assert!(host.effects.is_empty(), "{:?}", host.effects);
    assert_eq!(host.policy.state, State::Running);
}

#[test]
fn a_named_pid_must_match_too_and_generation_zero_names_nothing() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    let (verdict, text) = ask(&mut control, &mut host, request(3, Action::Stop, SERVICE_LOGD, 1, 99));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=stale_incarnation"), "{text}");
    let (verdict, text) = ask(&mut control, &mut host, request(4, Action::Stop, SERVICE_LOGD, 0, 0));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=no_incarnation"), "{text}");
    assert!(host.effects.is_empty());
    let (verdict, _) = ask(&mut control, &mut host, request(5, Action::Stop, SERVICE_LOGD, 1, 0));
    assert_eq!(verdict, Verdict::Dispatched, "pid zero means the generation alone");
}

#[test]
fn a_stale_or_duplicate_start_cannot_create_a_second_logger() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Exited(0));
    assert_eq!(host.policy.state, State::Held);
    let (verdict, _) = ask(&mut control, &mut host, request(2, Action::Start, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    // The same start again, before and after the replacement exists.
    let (verdict, text) = ask(&mut control, &mut host, request(3, Action::Start, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=restart_pending"), "{text}");
    host.step();
    control.tick(&mut host);
    let (verdict, text) = ask(&mut control, &mut host, request(4, Action::Start, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=already_running"), "{text}");
    let (verdict, text) = ask(&mut control, &mut host, request(5, Action::Start, SERVICE_LOGD, 7, 0));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=stale_incarnation"), "{text}");
    assert_eq!(host.generation, 2, "exactly one replacement");
    assert_eq!(host.effects, ["close-input", "start"]);
}

// ---- rule 2: no ambient authority ----

#[test]
fn essential_unknown_and_absent_services_are_refused_and_recorded() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    for (service, reason) in [
        (SERVICE_SSHD, "reason=local_only"),
        (SERVICE_FSD, "reason=essential_service"),
        (9, "reason=unknown_service"),
    ] {
        for action in [Action::Stop, Action::Kill, Action::Start] {
            let (verdict, text) = ask(&mut control, &mut host, request(1, action, service, 1, 3));
            assert_eq!(verdict, Verdict::Refused);
            assert!(text.contains(reason), "{text}");
        }
    }
    host.present = false;
    let (verdict, text) = ask(&mut control, &mut host, request(2, Action::Stop, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=not_present"), "{text}");
    assert!(host.effects.is_empty(), "{:?}", host.effects);
    assert!(host.transitions().iter().all(|t| matches!(t.as_str(), "requested" | "authorized" | "refused")));
}

#[test]
fn a_retained_unconfirmed_or_quarantined_identity_is_never_acted_on() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    host.child = None;
    host.unconfirmed = true;
    for action in [Action::Stop, Action::Kill, Action::Start] {
        let (verdict, text) = ask(&mut control, &mut host, request(1, action, SERVICE_LOGD, 1, 4));
        assert_eq!(verdict, Verdict::Refused);
        assert!(text.contains("reason=custody_unknown"), "{text}");
    }
    host.unconfirmed = false;
    host.quarantined = true;
    let (verdict, text) = ask(&mut control, &mut host, request(2, Action::Start, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=custody_unknown"), "{text}");
    assert!(host.effects.is_empty());
}

#[test]
fn a_retired_logger_is_not_revived_by_an_operator_start() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    host.policy.stop();
    host.reap(&mut control, End::Exited(0));
    let (verdict, text) = ask(&mut control, &mut host, request(1, Action::Start, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=retired"), "{text}");
    host.step();
    assert!(host.child.is_none());
}

// ---- rule 4: graceful and forced are distinct, with deadline escalation ----

#[test]
fn graceful_stop_closes_input_only_and_forced_kills_only() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    let (verdict, text) = ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    assert!(text.contains("transition=dispatched mode=graceful deadline_ticks=2000"), "{text}");
    assert_eq!(host.effects, ["close-input"]);
    assert!(!host.child.unwrap().killed);
    host.reap(&mut control, End::Exited(0));

    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    let (verdict, text) = ask(&mut control, &mut host, request(1, Action::Kill, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    assert!(text.contains("transition=dispatched mode=forced cause=operator"), "{text}");
    assert_eq!(host.effects, ["kill"]);
    assert!(host.child.unwrap().input_open, "forced does not pretend to be graceful");
}

#[test]
fn graceful_stop_escalates_to_a_forced_kill_only_at_the_deadline() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.now += GRACEFUL_TICKS - 1;
    control.tick(&mut host);
    assert_eq!(host.effects, ["close-input"], "no kill before the deadline");
    host.now += 1;
    control.tick(&mut host);
    assert_eq!(host.effects, ["close-input", "kill"]);
    control.tick(&mut host);
    assert_eq!(host.effects, ["close-input", "kill"], "escalation happens once");
    assert!(host.lines().iter().any(|l| l.contains("transition=dispatched mode=forced cause=deadline")));
    host.reap(&mut control, End::Killed);
    assert_eq!(
        host.transitions(),
        ["requested", "authorized", "dispatched", "dispatched", "killed"]
    );
}

#[test]
fn operator_kill_can_escalate_a_pending_graceful_stop_but_not_repeat() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    let (verdict, _) = ask(&mut control, &mut host, request(2, Action::Stop, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused, "second graceful");
    let (verdict, _) = ask(&mut control, &mut host, request(3, Action::Kill, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    let (verdict, text) = ask(&mut control, &mut host, request(4, Action::Kill, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=already_stopping"), "{text}");
    assert_eq!(host.effects, ["close-input", "kill"]);
    host.now += GRACEFUL_TICKS;
    control.tick(&mut host);
    assert_eq!(host.effects, ["close-input", "kill"], "no deadline kill after a forced one");
    host.reap(&mut control, End::Killed);
    let outcomes: Vec<&str> = host
        .lines()
        .into_iter()
        .filter(|l| l.contains("transition=killed"))
        .collect();
    assert_eq!(outcomes.len(), 2, "each request learns the outcome: {outcomes:?}");
    assert!(outcomes[0].contains("id=1 ") && outcomes[1].contains("id=3 "), "{outcomes:?}");
}

// ---- crash budget and auto-restart (owner rule via #134) ----

#[test]
fn operator_stop_and_kill_neither_charge_the_crash_budget_nor_auto_restart() {
    for (action, end) in [(Action::Stop, End::Exited(0)), (Action::Kill, End::Killed)] {
        let mut host = Fake::new();
        let mut control = Controller::new();
        control.tick(&mut host);
        ask(&mut control, &mut host, request(1, action, SERVICE_LOGD, 1, 4));
        host.reap(&mut control, end);
        assert_eq!(host.policy.state, State::Held, "{action:?}");
        for _ in 0..10 {
            host.now += 100_000;
            host.step();
            control.tick(&mut host);
        }
        assert!(host.child.is_none(), "an explicit stop survives retries");
        ask(&mut control, &mut host, request(2, Action::Start, SERVICE_LOGD, 1, 4));
        host.step();
        assert_eq!(host.policy.restarts, 0, "{action:?}");
        assert!(host.child.is_some());
    }
}

#[test]
fn an_operator_start_after_exhaustion_does_not_refund_the_budget() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    for _ in 0..4 {
        host.reap(&mut control, End::Exited(3));
        host.now = host.policy.due;
        host.step();
    }
    host.reap(&mut control, End::Exited(3));
    assert_eq!(host.policy.state, State::Exhausted);
    let last = host.generation;
    let (verdict, _) = ask(&mut control, &mut host, request(1, Action::Start, SERVICE_LOGD, last, 0));
    assert_eq!(verdict, Verdict::Dispatched);
    host.step();
    assert_eq!(host.policy.restarts, 4);
    host.reap(&mut control, End::Exited(3));
    assert_eq!(host.policy.state, State::Exhausted, "the next crash is still terminal");
}

// ---- rule 5: every transition observable, none collapsed ----

#[test]
fn the_acceptance_sequence_records_every_transition_in_order() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    // Stop the logger, inspect, restart it, verify recovery.
    let (_, dispatched) = ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.now += 50;
    control.tick(&mut host);
    host.reap(&mut control, End::Exited(0));
    let (_, status) = ask(&mut control, &mut host, request(2, Action::Status, SERVICE_LOGD, 0, 0));
    assert!(status.contains("service=logd state=stopped generation=1 pid=4 by=operator reaped=yes settlement=unknown"), "{status}");
    ask(&mut control, &mut host, request(3, Action::Start, SERVICE_LOGD, 1, 4));
    host.step();
    control.tick(&mut host);
    let (_, status) = ask(&mut control, &mut host, request(4, Action::Status, SERVICE_LOGD, 0, 0));
    assert!(status.contains("service=logd state=running generation=2 pid=5"), "{status}");
    assert_eq!(
        host.transitions(),
        [
            "requested", "authorized", "dispatched", "exited",
            "requested", "authorized", "dispatched", "started",
        ]
    );
    let lines: Vec<String> = host.lines().into_iter().map(String::from).collect();
    assert_eq!(
        lines[0],
        "service-control id=1 session=2 action=stop service=logd generation=1 pid=4 transition=requested"
    );
    // The default build's line is the one existing consumers read.
    #[cfg(not(feature = "no-ssh"))]
    assert_eq!(
        lines[1],
        "service-control id=1 session=2 action=stop service=logd generation=1 pid=4 transition=authorized via=sshd-session-channel"
    );
    #[cfg(feature = "no-ssh")]
    assert_eq!(
        lines[1],
        "service-control id=1 session=2 action=stop service=logd generation=1 pid=4 transition=authorized via=served-session-channel"
    );
    assert_eq!(lines[2], dispatched.trim_end());
    assert_eq!(
        lines[3],
        "service-control id=1 session=2 action=stop service=logd generation=1 pid=4 transition=exited status=0 reaped=yes settlement=unknown"
    );
    assert_eq!(
        lines[7],
        "service-control id=3 session=2 action=start service=logd generation=2 pid=5 transition=started replaces=1"
    );
    // Read-only questions are answered but never fill the ring.
    assert_eq!(lines.len(), 8);
    let (_, history) = ask(&mut control, &mut host, request(5, Action::History, SERVICE_LOGD, 0, 0));
    for line in &lines {
        assert!(history.contains(line), "history lacks {line}:\n{history}");
    }
    assert!(history.contains("service-lifecycle service=logd generation=1 pid=4 event=ended status=0 reaped=yes settlement=unknown"), "{history}");
    assert!(history.contains("service-lifecycle service=logd generation=2 pid=5 event=started"), "{history}");
}

#[test]
fn refused_and_outcome_unknown_are_distinct_from_success() {
    // A kill the kernel refuses: dispatched, then outcome-unknown, never killed.
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    host.kill_error = Some(-9);
    let (verdict, text) = ask(&mut control, &mut host, request(1, Action::Kill, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    assert!(text.contains("transition=outcome-unknown reason=kill_refused code=-9"), "{text}");
    assert_eq!(host.transitions(), ["requested", "authorized", "dispatched", "outcome-unknown"]);
    assert_eq!(host.policy.state, State::Running, "a refused kill changes no policy");

    // A kill that is never confirmed by a reap.
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Kill, SERVICE_LOGD, 1, 4));
    host.now += FORCED_REAP_TICKS;
    control.tick(&mut host);
    control.tick(&mut host);
    let unknown = host.transitions().iter().filter(|t| *t == "outcome-unknown").count();
    assert_eq!(unknown, 1, "reported once");
    // The real end, when it comes, is still recorded.
    host.reap(&mut control, End::Killed);
    assert_eq!(host.transitions().last().map(String::as_str), Some("killed"));

    // Custody lost while stopping: outcome-unknown, and the stop is closed.
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.quarantined = true;
    control.tick(&mut host);
    assert!(host.lines().last().unwrap().contains("transition=outcome-unknown reason=custody_lost"));
}

#[test]
fn the_outcome_is_what_the_reap_says_not_what_was_intended() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Kill, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Exited(0));
    assert!(host.lines().last().unwrap().ends_with("transition=exited status=0 reaped=yes settlement=unknown"));
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Faulted(13));
    assert!(host.lines().last().unwrap().ends_with("transition=exited fault=13 reaped=yes settlement=unknown"));
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Killed);
    assert!(host.lines().last().unwrap().ends_with("transition=killed reaped=yes settlement=unknown"));
}

#[test]
fn an_unrequested_crash_writes_history_but_no_control_transition() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    host.reap(&mut control, End::Exited(3));
    assert!(host.records.is_empty(), "lifecycle records stay init's existing ones");
    let (_, history) = ask(&mut control, &mut host, request(1, Action::History, SERVICE_LOGD, 0, 0));
    assert!(history.contains("event=ended status=3"), "{history}");
}

// ---- status and custody mapping ----

#[test]
fn fallback_status_names_only_the_selected_worker() {
    let mut text = String::new();
    Fake::new().ssh_status(false, &mut text);
    assert_eq!(text, format!("service={WORKER_NAME} state=absent control=local\n"));
    text.clear();
    Fake::new().ssh_status(true, &mut text);
    assert!(text.is_empty());
}

#[test]
fn status_names_every_service_and_the_current_incarnation() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    let (verdict, text) = ask(&mut control, &mut host, request(1, Action::Status, 0, 0, 0));
    assert_eq!(verdict, Verdict::Answered);
    #[cfg(not(feature = "no-ssh"))]
    assert_eq!(
        text,
        "service=sshd state=absent control=local\n\
         service=fsd state=running pid=2 control=essential\n\
         service=logd state=running generation=1 pid=4 crash_restarts=0 control=operator\n"
    );
    #[cfg(feature = "no-ssh")]
    assert_eq!(
        text,
        "service=served state=running pid=3 control=essential\n\
         service=fsd state=running pid=2 control=essential\n\
         service=logd state=running generation=1 pid=4 crash_restarts=0 control=operator\n"
    );
    ask(&mut control, &mut host, request(2, Action::Stop, SERVICE_LOGD, 1, 4));
    let (_, text) = ask(&mut control, &mut host, request(3, Action::Status, SERVICE_LOGD, 0, 0));
    assert_eq!(text, "service=logd state=stopping generation=1 pid=4 request=2 mode=graceful\n");
    let (verdict, text) = ask(&mut control, &mut host, request(4, Action::Status, 9, 0, 0));
    assert_eq!(verdict, Verdict::Refused);
    assert!(text.contains("reason=unknown_service"));
    assert_eq!(host.transitions().len(), 3, "status is not recorded");
}

#[test]
fn custody_maps_every_policy_state() {
    use logd_policy::State::*;
    assert_eq!(logd_custody(false, Running, true, 4, 1, false), Logd::NotPresent);
    assert_eq!(logd_custody(true, Running, true, 4, 1, false), Logd::Live { generation: 1, pid: 4 });
    assert_eq!(logd_custody(true, Stopping, true, 4, 1, false), Logd::Stopping { generation: 1, pid: 4 });
    assert_eq!(logd_custody(true, Running, true, 0, 1, false), Logd::Unconfirmed);
    assert_eq!(logd_custody(true, Running, true, 4, 1, true), Logd::Unconfirmed);
    assert_eq!(logd_custody(true, Held, false, 0, 1, true), Logd::Unconfirmed);
    assert_eq!(logd_custody(true, Stopped, true, 4, 1, false), Logd::Retired);
    for state in [Dormant, Starting, Backoff] {
        assert_eq!(logd_custody(true, state, false, 0, 1, false), Logd::Pending);
    }
    assert_eq!(logd_custody(true, Held, false, 0, 1, false), Logd::Held);
    assert_eq!(logd_custody(true, Exhausted, false, 0, 1, false), Logd::Exhausted);
    assert_eq!(logd_custody(true, Stopped, false, 0, 1, false), Logd::Retired);
    assert_eq!(logd_custody(true, Running, false, 0, 1, false), Logd::Unconfirmed);
}

#[test]
fn history_is_bounded_and_keeps_the_newest() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    for id in 1..=(HISTORY as u32 * 2) {
        ask(&mut control, &mut host, request(id, Action::Stop, SERVICE_FSD, 1, 2));
    }
    let (_, history) = ask(&mut control, &mut host, request(99, Action::History, SERVICE_FSD, 0, 0));
    assert_eq!(history.lines().count(), HISTORY);
    assert!(history.contains(&format!("id={} ", HISTORY as u32 * 2)));
    assert!(!history.contains("id=1 "));
}

#[test]
fn a_start_must_name_the_incarnation_the_operator_stopped() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Exited(0));
    for (generation, pid) in [(2, 0), (7, 4), (1, 9)] {
        let (verdict, text) = ask(
            &mut control,
            &mut host,
            request(2, Action::Start, SERVICE_LOGD, generation, pid),
        );
        assert_eq!(verdict, Verdict::Refused, "{generation}/{pid}");
        assert!(text.contains("reason=stale_incarnation"), "{text}");
    }
    assert_eq!(host.policy.state, State::Held);
    assert_eq!(host.effects, ["close-input"]);
}

#[test]
fn history_lists_oldest_first_after_wrapping() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    for id in 1..=(HISTORY as u32 + 5) {
        ask(&mut control, &mut host, request(id, Action::Stop, SERVICE_FSD, 1, 2));
    }
    let (_, history) = ask(&mut control, &mut host, request(99, Action::History, SERVICE_FSD, 0, 0));
    let ids: Vec<u32> = history
        .lines()
        .map(|line| {
            line.split(' ')
                .find_map(|w| w.strip_prefix("id="))
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "{history}");
    assert_eq!(*ids.last().unwrap(), HISTORY as u32 + 5);
}

// ---- custody of adopted descendants (owner, #134 with #230) ----

fn observation(pid: u64, parent: u64, program: u64, state: u64) -> [u8; OBSERVATION_BYTES] {
    let mut record = [0u8; OBSERVATION_BYTES];
    for (at, value) in [1, 1, 77, 9, pid, parent, program, state].into_iter().enumerate() {
        record[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    record
}

#[test]
fn only_live_unheld_children_of_init_count_as_adopted() {
    let held = [2, 3, 4];
    assert_eq!(
        adopted_row(&observation(9, 1, 41, 4), 1, &held),
        Some(Adopted { pid: 9, program: 41, state: 4 })
    );
    for state in [1, 2, 3, 8] {
        assert!(adopted_row(&observation(9, 1, 41, state), 1, &held).is_some(), "state {state}");
    }
    for state in [0, 5, 6, 7, 9] {
        assert_eq!(adopted_row(&observation(9, 1, 41, state), 1, &held), None, "state {state}");
    }
    assert_eq!(adopted_row(&observation(4, 1, 44, 3), 1, &held), None, "held: logd");
    assert_eq!(adopted_row(&observation(9, 5, 41, 3), 1, &held), None, "not init's child");
    assert_eq!(adopted_row(&observation(0, 1, 41, 3), 1, &held), None, "no pid");
    let mut other = observation(9, 1, 41, 3);
    other[8] = 2;
    assert_eq!(adopted_row(&other, 1, &held), None, "not a process record");
    other = observation(9, 1, 41, 3);
    other[0] = 2;
    assert_eq!(adopted_row(&other, 1, &held), None, "unknown version");
}

#[test]
fn an_adopted_process_is_reported_once_as_no_custody_never_as_success() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    host.adopted = Ok(vec![Adopted { pid: 9, program: 41, state: 4 }]);
    control.tick(&mut host);
    control.tick(&mut host);
    host.now += CUSTODY_SCAN_TICKS;
    control.tick(&mut host);
    assert_eq!(
        host.lines(),
        ["service-custody pid=9 parent=init program=41 state=waiting custody=reap-only supervisory=none reason=no_kill_handle"]
    );
    let (_, status) = ask(&mut control, &mut host, request(1, Action::Status, 0, 0, 0));
    assert!(
        status.ends_with("process pid=9 parent=init program=41 state=waiting custody=reap-only supervisory=none reason=no_kill_handle\n"),
        "{status}"
    );
    // It ends and is reaped; a later orphan reusing nothing is new.
    host.adopted = Ok(vec![]);
    host.now += CUSTODY_SCAN_TICKS;
    control.tick(&mut host);
    host.adopted = Ok(vec![Adopted { pid: 9, program: 41, state: 3 }, Adopted { pid: 11, program: 2, state: 8 }]);
    host.now += CUSTODY_SCAN_TICKS;
    control.tick(&mut host);
    assert_eq!(host.lines().len(), 3, "{:?}", host.lines());
    assert!(host.lines()[2].contains("pid=11") && host.lines()[2].contains("state=terminating"));
}

#[test]
fn an_unavailable_custody_observation_is_reported_as_unknown() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    host.adopted = Err(-1);
    control.tick(&mut host);
    host.now += CUSTODY_SCAN_TICKS;
    control.tick(&mut host);
    assert_eq!(host.lines(), ["service-custody scan=unavailable code=-1 custody=unknown"]);
    let (_, status) = ask(&mut control, &mut host, request(1, Action::Status, 0, 0, 0));
    assert!(status.ends_with("process custody=unknown reason=observation_unavailable code=-1\n"), "{status}");
}

// ---- review round 1 (Kimi k1/k2): findings as tests ----

#[test]
fn every_end_record_says_reaped_and_settlement_unknown() {
    for end in [End::Exited(0), End::Faulted(13), End::Killed] {
        let mut host = Fake::new();
        let mut control = Controller::new();
        control.tick(&mut host);
        ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
        host.reap(&mut control, end);
        let last = host.lines().last().unwrap().to_string();
        assert!(last.ends_with(" reaped=yes settlement=unknown"), "{last}");
        let (_, history) = ask(&mut control, &mut host, request(2, Action::History, SERVICE_LOGD, 0, 0));
        let ended: Vec<&str> = history.lines().filter(|l| l.contains("event=ended")).collect();
        assert_eq!(ended.len(), 1, "{history}");
        assert!(ended[0].ends_with(" reaped=yes settlement=unknown"), "{history}");
    }
}

#[test]
fn a_reap_of_a_generation_never_seen_live_is_not_reported_as_started() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Exited(0));
    ask(&mut control, &mut host, request(2, Action::Start, SERVICE_LOGD, 1, 4));
    // The replacement is created and reaped before any supervision pass observes it.
    host.step();
    host.reap(&mut control, End::Exited(3));
    let lines = host.lines();
    assert!(!lines.iter().any(|l| l.contains("transition=started")), "{lines:?}");
    let last = lines.last().unwrap();
    assert!(
        last.contains("id=2 ") && last.contains("transition=outcome-unknown reason=replacement_ended_unobserved"),
        "{last}"
    );
    let (_, history) = ask(&mut control, &mut host, request(3, Action::History, SERVICE_LOGD, 0, 0));
    assert!(!history.contains("generation=2 pid=5 event=started"), "{history}");
}

#[test]
fn a_start_that_never_produces_a_live_generation_resolves_to_outcome_unknown() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    ask(&mut control, &mut host, request(1, Action::Stop, SERVICE_LOGD, 1, 4));
    host.reap(&mut control, End::Exited(0));
    ask(&mut control, &mut host, request(2, Action::Start, SERVICE_LOGD, 1, 4));
    // No spawn ever succeeds.
    host.now += START_TICKS - 1;
    control.tick(&mut host);
    assert!(!host.lines().last().unwrap().contains("outcome-unknown"));
    host.now += 1;
    control.tick(&mut host);
    control.tick(&mut host);
    let unknown: Vec<&str> = host.lines().into_iter().filter(|l| l.contains("outcome-unknown")).collect();
    assert_eq!(unknown.len(), 1, "reported once");
    assert!(unknown[0].contains(&format!("id=2 ")) && unknown[0].contains(&format!("reason=no_replacement_within_ticks={START_TICKS}")), "{}", unknown[0]);
    // A replacement that appears later is a lifecycle fact, not this request's start.
    host.step();
    control.tick(&mut host);
    assert!(!host.lines().iter().any(|l| l.contains("transition=started")));
}

#[test]
fn refusals_never_record_authorized() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    control.tick(&mut host);
    for req in [
        request(1, Action::Stop, SERVICE_FSD, 1, 2),
        request(2, Action::Stop, 9, 1, 2),
        request(3, Action::Stop, SERVICE_LOGD, 0, 0),
        request(4, Action::Stop, SERVICE_LOGD, 7, 0),
        request(5, Action::Start, SERVICE_LOGD, 1, 4),
    ] {
        let (verdict, _) = ask(&mut control, &mut host, req);
        assert_eq!(verdict, Verdict::Refused);
    }
    assert_eq!(host.transitions().iter().filter(|t| *t == "authorized").count(), 0, "{:?}", host.lines());
    assert_eq!(host.transitions().iter().filter(|t| *t == "requested").count(), 5);
    let (verdict, _) = ask(&mut control, &mut host, request(6, Action::Stop, SERVICE_LOGD, 1, 4));
    assert_eq!(verdict, Verdict::Dispatched);
    let tail: Vec<String> = host.transitions().into_iter().rev().take(3).collect();
    assert_eq!(tail, ["dispatched", "authorized", "requested"]);
}

#[test]
fn a_malformed_frame_keeps_whatever_identity_it_carries() {
    let mut host = Fake::new();
    let mut control = Controller::new();
    let mut frame = request(41, Action::Stop, SERVICE_LOGD, 3, 12).encode();
    frame[12] = 9; // unknown action
    let mut text = Text::<MAX_REPLY_TEXT>::new();
    let (id, reason) = control.malformed(&mut host, &frame, &mut text);
    assert_eq!((id, reason), (41, Reason::Malformed));
    assert_eq!(
        host.lines(),
        ["service-control id=41 session=2 action=code9 service=logd generation=3 pid=12 transition=refused reason=malformed"]
    );
    assert_eq!(text.as_str(), format!("{}\n", host.lines()[0]));
    // No usable header at all: an explicit unknown form, never a silent one.
    let mut host = Fake::new();
    let mut garbage = [0xa5u8; REQUEST_BYTES];
    garbage[8..12].copy_from_slice(&7u32.to_le_bytes());
    let mut text = Text::<MAX_REPLY_TEXT>::new();
    let (id, _) = control.malformed(&mut host, &garbage, &mut text);
    assert_eq!(id, 0);
    assert_eq!(host.lines(), ["service-control id=unknown session=unknown transition=refused reason=malformed"]);
    // A zero id with a good magic is still unknown.
    let mut host = Fake::new();
    let mut zero = request(1, Action::Stop, SERVICE_LOGD, 3, 12).encode();
    zero[8..12].copy_from_slice(&0u32.to_le_bytes());
    let mut text = Text::<MAX_REPLY_TEXT>::new();
    assert_eq!(control.malformed(&mut host, &zero, &mut text).0, 0);
    assert!(host.lines()[0].starts_with("service-control id=unknown session=2 action=stop"), "{}", host.lines()[0]);
}

fn process_row(pid: u64, parent: u64, state: u64) -> [u8; OBSERVATION_BYTES] {
    observation(pid, parent, 7, state)
}

fn capacity(bound: u64) -> [u8; OBSERVATION_BYTES] {
    let mut record = [0u8; OBSERVATION_BYTES];
    for (at, value) in [1u64, 4, 0, bound].into_iter().enumerate() {
        record[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    record
}

#[test]
fn the_custody_scan_reads_the_whole_table_or_reports_unknown() {
    let table = |fail_at: Option<u64>, bound: u64| {
        move |query: u64, record: &mut [u8; OBSERVATION_BYTES]| -> i64 {
            if query == CAPACITY_QUERY {
                *record = capacity(bound);
                return 0;
            }
            if Some(query) == fail_at {
                return -14;
            }
            *record = match query {
                3 => process_row(9, 1, 4),
                5 => process_row(11, 1, 3),
                _ => [0; OBSERVATION_BYTES],
            };
            0
        }
    };
    let mut out = [Adopted { pid: 0, program: 0, state: 0 }; MAX_PROCESSES];
    assert_eq!(scan_adopted(table(None, 64), 1, &[], &mut out), Ok(2));
    assert_eq!((out[0].pid, out[1].pid), (9, 11));
    for at in [0, 4, 63] {
        assert_eq!(scan_adopted(table(Some(at), 64), 1, &[], &mut out), Err(-14), "error at {at}");
    }
    assert_eq!(scan_adopted(table(None, 65), 1, &[], &mut out), Err(-75), "a table larger than the scan");
    let bad_capacity = |query: u64, record: &mut [u8; OBSERVATION_BYTES]| -> i64 {
        if query == CAPACITY_QUERY {
            *record = [0; OBSERVATION_BYTES];
        }
        0
    };
    assert_eq!(scan_adopted(bad_capacity, 1, &[], &mut out), Err(-75));
    let refused_capacity = |_: u64, _: &mut [u8; OBSERVATION_BYTES]| -> i64 { -1 };
    assert_eq!(scan_adopted(refused_capacity, 1, &[], &mut out), Err(-1));
}

#[test]
fn a_reply_write_never_outlasts_its_deadline() {
    use core::cell::Cell;
    // Each successful write takes 50 ticks and moves one byte.
    let now = Cell::new(1000u64);
    let mut writes = 0;
    let delivered = write_bounded(
        &[&[1u8; 16][..], &[2u8; 16][..]],
        1000 + REPLY_TICKS,
        || now.get(),
        |bytes| {
            writes += 1;
            now.set(now.get() + 50);
            Ok(bytes.len().min(1))
        },
    );
    assert!(!delivered);
    assert!(now.get() <= 1000 + REPLY_TICKS + 50, "stopped at the deadline: {}", now.get());
    assert_eq!(writes, (REPLY_TICKS / 50) as usize);
    // Fast writes finish; timeouts retry until the deadline; errors stop at once.
    assert!(write_bounded(&[&[1u8; 300][..]], u64::MAX, || 0, |b| Ok(b.len().min(256))));
    let now = Cell::new(0u64);
    assert!(!write_bounded(&[&[1u8; 4][..]], 10, || now.get(), |_| {
        now.set(now.get() + 3);
        Err(TIMEOUT)
    }));
    assert!(!write_bounded(&[&[1u8; 4][..]], u64::MAX, || 0, |_| Err(-32)));
    assert!(!write_bounded(&[&[1u8; 4][..]], u64::MAX, || 0, |_| Ok(0)));
}

#[test]
fn local_repair_cannot_create_an_absent_transport(){
    let mut host=Fake::new();
    let mut control=Controller::new();
    let mut r=request(55,Action::Start,SERVICE_SSHD,1,3);
    r.session=0;
    let (_,line)=ask(&mut control,&mut host,r);
    assert!(line.contains("reason=not_present"));
    assert!(host.effects.is_empty());
}
