//! The fixed acquisitions. No subprocess, health, retained-status or probe source.
use crate::model::{self, Facts, Issue, Question, Source, Space, Sshd};
// Shared module included by several harnesses; this one does not use the item.
#[allow(dead_code)]
pub fn collect(
    questions: &[Question],
    mut ticks: impl FnMut() -> u64,
    boot: impl FnOnce() -> Result<[u8; 16], i64>,
    nic: impl FnOnce() -> Result<[u8; 256], i64>,
    space: impl FnOnce(u64) -> Result<Space, i64>,
    sshd: impl FnOnce(u64) -> Result<Sshd, i64>,
) -> Facts {
    let start = ticks();
    let boot = boot().map_err(|code| Issue {
        status: "unavailable",
        reason: "boot_id_unavailable",
        code: Some(code),
    });
    let mut facts = Facts {
        boot,
        start,
        end: start,
        nic: None,
        space: None,
        sshd: None,
    };
    if facts.boot.is_err() {
        facts.end = ticks();
        return facts;
    }
    if questions.contains(&Question::Interface) || questions.contains(&Question::Sshd) {
        let at = ticks();
        let result = match model::remaining(start, at) {
            Ok(_) => nic().map_err(Issue::code),
            Err(issue) => Err(issue),
        };
        let end = ticks();
        facts.nic = Some(Source {
            result: result.and_then(|bytes| model::decode_nic(&bytes, at, end)),
            start: at,
            end,
        });
    }
    if questions.contains(&Question::Sshd) {
        let at = ticks();
        let result = model::remaining(start, at).and_then(|left| sshd(left).map_err(Issue::code));
        let end = ticks();
        facts.sshd = Some(Source {
            result: result.map(|mut observation| {
                observation.nic = facts.nic.clone();
                observation
            }),
            start: at,
            end,
        });
    }
    if questions.contains(&Question::Filesystem) {
        let at = ticks();
        let result = model::remaining(start, at).and_then(|left| space(left).map_err(Issue::code));
        let end = ticks();
        facts.space = Some(Source {
            result,
            start: at,
            end,
        });
    }
    facts.end = ticks();
    facts
}

/// Timestamp each pure decision after evaluation; this is kernel-tick elapsed
/// time, not Linux MTTI or wall time. A failed clock cannot create a verdict.
pub fn decide(
    facts: &Facts,
    questions: &[Question],
    mut ticks: impl FnMut() -> u64,
) -> Vec<model::Finding> {
    let mut latest = facts.end;
    questions
        .iter()
        .map(|q| {
            let mut finding = model::findings(facts, &[*q]).remove(0);
            let now = ticks();
            if now <= i64::MAX as u64 && now >= latest && now >= facts.start {
                latest = now;
                finding.decision_offset_ticks = Some(now - facts.start);
                if !model::window(facts.start, now) {
                    finding.verdict = model::Verdict::Unknown;
                    finding.reason = "decision_evidence_stale";
                    finding.issue = Some(Issue::new("stale", "decision_evidence_stale"));
                }
            } else {
                finding.verdict = model::Verdict::Unknown;
                finding.reason = "decision_clock_unavailable";
                finding.issue = Some(Issue::new("unavailable", "decision_clock_unavailable"));
            }
            finding
        })
        .collect()
}
