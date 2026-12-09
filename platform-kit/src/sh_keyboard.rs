//! Foreground admission uses producer stream provenance and the entire pipeline.
//! Input intent is a cooperation contract, never a claim to revoke read rights.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Streams {
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputRoute { ParentStdout, ParentStderr, Other }

pub fn terminal_output(streams: Streams, route: OutputRoute) -> bool {
    match route {
        OutputRoute::ParentStdout => streams.stdout,
        OutputRoute::ParentStderr => streams.stderr,
        OutputRoute::Other => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub terminal_input: bool,
    pub terminal_output: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent { Unknown, Unused, Data }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoTerminalOutput, TerminalData, CompetingInput, UnresolvedInput,
    IntentChanged, Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission { Ready, Pending, Refused(Refusal) }

struct Stage { route: Route, intent: Intent, live: bool }

pub struct Cohort { stages: Vec<Stage> }

impl Cohort {
    pub fn new(routes: Vec<Route>) -> Self {
        Self { stages: routes.into_iter().map(|route| Stage { route, intent: Intent::Unknown, live: true }).collect() }
    }

    pub fn declare(&mut self, stage: usize, intent: Intent) -> Result<(), Refusal> {
        let stage = self.stages.get_mut(stage).filter(|s| s.live).ok_or(Refusal::Ended)?;
        if intent == Intent::Unknown || (stage.intent != Intent::Unknown && stage.intent != intent) {
            return Err(Refusal::IntentChanged);
        }
        stage.intent = intent;
        Ok(())
    }

    pub fn ended(&mut self, stage: usize) {
        if let Some(stage) = self.stages.get_mut(stage) { stage.live = false; }
    }

    pub fn admission(&self, stage: usize, now: u64, deadline: u64) -> Admission {
        let Some(selected) = self.stages.get(stage).filter(|s| s.live) else {
            return Admission::Refused(Refusal::Ended);
        };
        if !selected.route.terminal_output {
            return Admission::Refused(Refusal::NoTerminalOutput);
        }
        if selected.route.terminal_input && selected.intent == Intent::Data {
            return Admission::Refused(Refusal::TerminalData);
        }
        let mut unresolved = false;
        for (index, other) in self.stages.iter().enumerate() {
            if !other.live || !other.route.terminal_input { continue; }
            match other.intent {
                Intent::Data if index != stage => return Admission::Refused(Refusal::CompetingInput),
                Intent::Unknown => unresolved = true,
                _ => {},
            }
        }
        if unresolved {
            if now >= deadline { Admission::Refused(Refusal::UnresolvedInput) }
            else { Admission::Pending }
        } else { Admission::Ready }
    }
}

/// Never returns zero or reuses an exhausted identity.
pub struct Counter { next: Option<u64> }
impl Default for Counter { fn default() -> Self { Self::new() } }
impl Counter {
    pub fn new() -> Self { Self { next: Some(1) } }
    pub fn take(&mut self) -> Option<u64> {
        let value = self.next?;
        self.next = value.checked_add(1);
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TERMINAL: Route = Route { terminal_input: true, terminal_output: true };
    const UPSTREAM: Route = Route { terminal_input: true, terminal_output: false };
    const PIPE_PAGER: Route = Route { terminal_input: false, terminal_output: true };

    #[test]
    fn inherited_unused_stdin_allows_file_backed_paging() {
        let mut cohort = Cohort::new(vec![TERMINAL]);
        assert_eq!(cohort.declare(0, Intent::Unused), Ok(()));
        assert_eq!(cohort.admission(0, 10, 100), Admission::Ready);
    }

    #[test]
    fn actual_terminal_data_cannot_be_consumed_as_keys() {
        let mut cohort = Cohort::new(vec![TERMINAL]);
        cohort.declare(0, Intent::Data).unwrap();
        assert_eq!(cohort.admission(0, 10, 100), Admission::Refused(Refusal::TerminalData));
    }

    #[test]
    fn declaration_after_acquire_settles_without_upstream_exit() {
        let mut cohort = Cohort::new(vec![UPSTREAM, PIPE_PAGER]);
        cohort.declare(1, Intent::Data).unwrap();
        assert_eq!(cohort.admission(1, 10, 100), Admission::Pending);
        cohort.declare(0, Intent::Unused).unwrap();
        assert_eq!(cohort.admission(1, 11, 100), Admission::Ready);
    }

    #[test]
    fn declaration_before_acquire_has_the_same_admission() {
        let mut cohort = Cohort::new(vec![UPSTREAM, PIPE_PAGER]);
        cohort.declare(0, Intent::Unused).unwrap();
        cohort.declare(1, Intent::Data).unwrap();
        assert_eq!(cohort.admission(1, 10, 100), Admission::Ready);
    }

    #[test]
    fn legacy_reader_timeout_is_a_known_refusal() {
        let mut cohort = Cohort::new(vec![UPSTREAM, PIPE_PAGER]);
        cohort.declare(1, Intent::Data).unwrap();
        assert_eq!(cohort.admission(1, 99, 100), Admission::Pending);
        assert_eq!(cohort.admission(1, 100, 100), Admission::Refused(Refusal::UnresolvedInput));
    }

    #[test]
    fn competing_data_reader_refuses_without_waiting_for_timeout() {
        let mut cohort = Cohort::new(vec![UPSTREAM, PIPE_PAGER]);
        cohort.declare(0, Intent::Data).unwrap();
        cohort.declare(1, Intent::Data).unwrap();
        assert_eq!(cohort.admission(1, 10, 100), Admission::Refused(Refusal::CompetingInput));
    }

    #[test]
    fn ended_upstream_resolves_its_unknown_intent() {
        let mut cohort = Cohort::new(vec![UPSTREAM, PIPE_PAGER]);
        cohort.declare(1, Intent::Data).unwrap();
        cohort.ended(0);
        assert_eq!(cohort.admission(1, 11, 100), Admission::Ready);
        assert_eq!(cohort.declare(0, Intent::Unused), Err(Refusal::Ended));
    }

    #[test]
    fn declaration_cannot_change_after_it_was_observed() {
        let mut cohort = Cohort::new(vec![TERMINAL]);
        cohort.declare(0, Intent::Unused).unwrap();
        assert_eq!(cohort.declare(0, Intent::Unused), Ok(()));
        assert_eq!(cohort.declare(0, Intent::Data), Err(Refusal::IntentChanged));
        assert_eq!(cohort.declare(0, Intent::Unknown), Err(Refusal::IntentChanged));
    }

    #[test]
    fn nonterminal_output_never_acquires_despite_terminal_input() {
        let mut cohort = Cohort::new(vec![UPSTREAM]);
        cohort.declare(0, Intent::Unused).unwrap();
        assert_eq!(cohort.admission(0, 10, 100), Admission::Refused(Refusal::NoTerminalOutput));
    }

    #[test]
    fn parent_stderr_alias_uses_its_actual_producer_provenance() {
        let streams = Streams { stdin: true, stdout: false, stderr: true };
        assert!(!terminal_output(streams, OutputRoute::ParentStdout));
        assert!(terminal_output(streams, OutputRoute::ParentStderr));
        assert!(!terminal_output(streams, OutputRoute::Other));
        let redirected = Streams { stderr: false, ..streams };
        assert!(!terminal_output(redirected, OutputRoute::ParentStderr));
    }

    #[test]
    fn identities_do_not_wrap_or_reuse_zero() {
        let mut counter = Counter::new();
        assert_eq!(counter.take(), Some(1));
        let mut counter = Counter { next: Some(u64::MAX) };
        assert_eq!(counter.take(), Some(u64::MAX));
        assert_eq!(counter.take(), None);
        assert_eq!(counter.take(), None);
    }
}
