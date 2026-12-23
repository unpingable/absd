//! ABSD-native scoped diagnostic model. No I/O, probes or Linux collectors.
use serde_json::{Value, json};
use std::io::{self, Write};
// The worker's name in this image selection (fsd/src/journal.rs WORKER_NAME):
// the stock image's worker is `sshd`, a no-SSH image's is `served`.
#[cfg(not(feature = "no-ssh"))]
macro_rules! worker {
    () => {
        "sshd"
    };
}
#[cfg(feature = "no-ssh")]
macro_rules! worker {
    () => {
        "served"
    };
}
// The runtime uses both decoders; this model needs the normalized type.
#[allow(dead_code)]
#[path = "../runtime/src/space_wire.rs"]
pub mod space_wire;
pub use space_wire::Space;
pub const BUDGET: u64 = 1000;
pub const MAX_OUTPUT: usize = 16 * 1024;
pub const SCHEMA: &str = "absd.alibi.v1";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Question {
    Interface,
    Filesystem,
    Sshd,
}
impl Question {
    pub fn name(self) -> &'static str {
        match self {
            Self::Interface => "selected-interface-unavailable",
            Self::Filesystem => "reported-data-block-exhaustion",
            Self::Sshd => concat!("attributed-", worker!(), "-process-unavailable"),
        }
    }
    pub fn scope(self) -> &'static str {
        match self {
            Self::Interface => {
                "Only the current kernel-reported selected NIC initialization, quarantine and carrier. CLEAR does not establish addressing, routing, packet exchange, DNS or SSH reachability/cause."
            }
            Self::Filesystem => {
                "Only FSD-reported free data blocks shared by this binding's filesystem. CLEAR does not establish metadata space, a successful write, writability, device health or durability."
            }
            Self::Sshd => {
                "Only the PID attributed by init to the SSH role and a fresh exact-PID process sample. Attribution is not executable identity. SSH reachability and causality are always UNKNOWN; latest generation is UNKNOWN unless lifecycle coverage is complete and stable."
            }
        }
    }
    pub fn would_change_verdict(self) -> &'static str {
        match self {
            Self::Interface => {
                "In the same boot and within the 1000-tick decision window, a new valid kernel record reporting initialized, unquarantined and carrier UP changes DEGRADED or UNKNOWN to CLEAR; a valid record reporting uninitialized, quarantined or carrier DOWN changes CLEAR or UNKNOWN to DEGRADED. Missing, invalid or stale required evidence changes the conclusion to UNKNOWN."
            }
            Self::Filesystem => {
                "In the same boot and within the 1000-tick decision window, a new valid FSD SPACE reply reporting positive free data blocks changes DEGRADED or UNKNOWN to CLEAR; a valid reply reporting zero free data blocks changes CLEAR or UNKNOWN to DEGRADED. Missing, invalid or stale required evidence changes the conclusion to UNKNOWN."
            }
            Self::Sshd => {
                concat!("In the same boot and within the 1000-tick decision window, a valid started attribution plus an exact live PID row changes the process finding to CLEAR; an exact terminal PID row changes it to DEGRADED. Missing, conflicting, dropped, malformed or stale evidence, or a missing PID row, changes it to UNKNOWN and never proves ", worker!(), " stopped.")
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Clear,
    Degraded,
    Unknown,
}
impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Self::Clear => "CLEAR",
            Self::Degraded => "DEGRADED",
            Self::Unknown => "UNKNOWN",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issue {
    pub status: &'static str,
    pub reason: &'static str,
    pub code: Option<i64>,
}
impl Issue {
    pub const fn new(status: &'static str, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            code: None,
        }
    }
    pub fn code(code: i64) -> Self {
        let (status, reason) = match code {
            -13 | -1 => ("denied", "authority_refused"),
            -38 | -95 => ("unsupported", "source_unsupported"),
            -110 => ("unavailable", "deadline_expired"),
            -22 => ("malformed", "invalid_response_or_request"),
            -2 => ("unavailable", "no_file_server"),
            _ => ("unavailable", "source_failed"),
        };
        Self {
            status,
            reason,
            code: Some(code),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nic {
    pub driver: u64,
    pub initialized: bool,
    pub disabled: Option<bool>,
    pub carrier: Option<bool>,
    pub pci: Option<u16>,
    pub start: u64,
    pub end: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attribution {
    pub pid: u64,
    pub sequence: u64,
    pub ticks: Option<u64>,
    pub ended: Option<i64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessSample {
    pub slot: u64,
    pub pid: u64,
    pub state: u64,
    pub ticks: u64,
}
#[derive(Clone, Debug)]
pub struct Sshd {
    pub attribution: Option<Attribution>,
    pub process: Option<ProcessSample>,
    pub issue: Option<Issue>,
    pub complete: bool,
    pub latest_complete: bool,
    pub transition: bool,
    pub nic: Option<Source<Nic>>,
}
fn tick(t: u64) -> bool {
    t <= i64::MAX as u64
}
pub fn window(start: u64, end: u64) -> bool {
    tick(start) && tick(end) && end >= start && end - start <= BUDGET
}
// Shared module included by several harnesses; this one does not use the item.
#[allow(dead_code)]
pub fn remaining(start: u64, now: u64) -> Result<u64, Issue> {
    if !window(start, now) {
        return Err(Issue::new("unavailable", "invalid_or_expired_clock_window"));
    }
    let remaining = BUDGET - (now - start);
    if remaining == 0 {
        Err(Issue::code(-110))
    } else {
        Ok(remaining)
    }
}
// Shared module included by several harnesses; this one does not use the item.
#[allow(dead_code)]
pub fn decode_nic(bytes: &[u8; 256], start: u64, end: u64) -> Result<Nic, Issue> {
    let word = |n: usize| u64::from_le_bytes(bytes[n * 8..n * 8 + 8].try_into().unwrap());
    if word(0) != 1 || word(1) != 2 {
        return Err(Issue::new("unsupported", "nic_schema_unsupported"));
    }
    let flag = |n| match word(n) {
        0 => Ok(Some(false)),
        1 => Ok(Some(true)),
        u64::MAX => Ok(None),
        _ => Err(Issue::new("malformed", "nic_flag_invalid")),
    };
    if !(1..=3).contains(&word(3))
        || word(4) > 1
        || !(word(8) <= u16::MAX as u64 || word(8) == u64::MAX)
    {
        return Err(Issue::new("malformed", "nic_identity_invalid"));
    }
    if !window(start, end) || !window(word(2), word(9)) || word(2) < start || word(9) > end {
        return Err(Issue::new("unavailable", "nic_sample_not_current"));
    }
    Ok(Nic {
        driver: word(3),
        initialized: word(4) == 1,
        disabled: flag(5)?,
        carrier: flag(6)?,
        pci: u16::try_from(word(8)).ok(),
        start: word(2),
        end: word(9),
    })
}
#[derive(Clone, Debug)]
pub struct Source<T> {
    pub result: Result<T, Issue>,
    pub start: u64,
    pub end: u64,
}
#[derive(Clone, Debug)]
pub struct Facts {
    pub boot: Result<[u8; 16], Issue>,
    pub start: u64,
    pub end: u64,
    pub nic: Option<Source<Nic>>,
    pub space: Option<Source<Space>>,
    pub sshd: Option<Source<Sshd>>,
}
#[derive(Debug)]
pub struct Finding {
    pub question: Question,
    pub verdict: Verdict,
    pub reason: &'static str,
    pub issue: Option<Issue>,
    pub evidence: Value,
    pub source_start: u64,
    pub source_end: u64,
    pub complete: bool,
    pub decision_offset_ticks: Option<u64>,
}
fn evaluate<T>(
    q: Question,
    s: Option<&Source<T>>,
    facts: &Facts,
    inspect: impl FnOnce(&T) -> (Verdict, &'static str, bool, Value),
) -> Finding {
    let (start, end) = s.map_or((facts.start, facts.end), |s| (s.start, s.end));
    let mut result = Finding {
        question: q,
        verdict: Verdict::Unknown,
        reason: "source_not_collected",
        issue: None,
        evidence: Value::Null,
        source_start: start,
        source_end: end,
        complete: false,
        decision_offset_ticks: None,
    };
    let context = if let Err(issue) = facts.boot {
        Some(issue)
    } else if !window(facts.start, facts.end)
        || !window(start, end)
        || start < facts.start
        || end > facts.end
    {
        Some(Issue::new("unavailable", "invalid_or_expired_clock_window"))
    } else {
        None
    };
    if let Some(issue) = context {
        result.reason = issue.reason;
        result.issue = Some(issue);
        return result;
    }
    match s.map(|s| &s.result) {
        Some(Ok(value)) => {
            let (v, reason, complete, evidence) = inspect(value);
            result.verdict = v;
            result.reason = reason;
            result.complete = complete;
            result.evidence = evidence;
        }
        Some(Err(issue)) => {
            result.reason = issue.reason;
            result.issue = Some(*issue);
        }
        None => result.issue = Some(Issue::new("unavailable", "source_not_collected")),
    }
    result
}
fn nic_evidence(source: &Source<Nic>) -> Value {
    match &source.result {
        Ok(n) => {
            let (verdict, reason) =
                if !n.initialized || n.disabled == Some(true) || n.carrier == Some(false) {
                    ("DEGRADED", "kernel_reports_unavailable_interface")
                } else if n.disabled == Some(false) && n.carrier == Some(true) {
                    (
                        "CLEAR",
                        "kernel_reports_initialized_unquarantined_carrier_up",
                    )
                } else {
                    ("UNKNOWN", "interface_flags_unknown")
                };
            json!({
                "verdict": verdict,
                "reason": reason,
                "evidence": {"driver": n.driver, "initialized": n.initialized, "disabled": n.disabled, "carrier_up": n.carrier, "pci": n.pci, "sample_start_ticks": n.start, "sample_end_ticks": n.end},
                "required_source": {"status": "ok", "start_ticks": source.start, "end_ticks": source.end}
            })
        }
        Err(issue) => json!({
            "verdict": "UNKNOWN",
            "reason": issue.reason,
            "required_source": {"status": issue.status, "reason": issue.reason, "code": issue.code, "start_ticks": source.start, "end_ticks": source.end}
        }),
    }
}

pub fn findings(facts: &Facts, questions: &[Question]) -> Vec<Finding> {
    questions.iter().map(|q|match q {
        Question::Interface=>evaluate(*q,facts.nic.as_ref(),facts,|n| {
            let (v,reason)=if !n.initialized||n.disabled==Some(true)||n.carrier==Some(false) {(Verdict::Degraded,"kernel_reports_unavailable_interface")}
            else if n.disabled==Some(false)&&n.carrier==Some(true) {(Verdict::Clear,"kernel_reports_initialized_unquarantined_carrier_up")}
            else {(Verdict::Unknown,"interface_flags_unknown")};
            (v,reason,n.disabled.is_some()&&n.carrier.is_some(),json!({"driver":n.driver,"initialized":n.initialized,"disabled":n.disabled,"carrier_up":n.carrier,"pci":n.pci,"sample_start_ticks":n.start,"sample_end_ticks":n.end}))
        }),
        Question::Filesystem=>evaluate(*q,facts.space.as_ref(),facts,|s| {
            let (v,r)=if s.free_blocks==0 {(Verdict::Degraded,"fsd_reports_zero_free_data_blocks")} else {(Verdict::Clear,"fsd_reports_free_data_blocks")};
            (v,r,true,json!({"block_bytes":s.block_bytes,"data_blocks":s.data_blocks,"free_blocks":s.free_blocks,"filesystem_id":format!("{:016x}",s.filesystem_id),"commit":s.commit}))
        }),
        Question::Sshd=> {
            let mut finding = evaluate(*q, facts.sshd.as_ref(), facts, |s| {
                let (verdict, reason) = if let Some(issue) = s.issue {
                    (Verdict::Unknown, issue.reason)
                } else if let Some(attribution) = s.attribution {
                    match s.process {
                        Some(process) if process.state == 0 => (Verdict::Unknown, "attributed_process_state_unknown"),
                        Some(process) if attribution.ended.is_some() && (1..=4).contains(&process.state) => (Verdict::Unknown, "lifecycle_and_process_disagree"),
                        Some(_) if attribution.ended.is_some() => (Verdict::Degraded, "init_attributed_process_sampled_terminal"),
                        Some(process) if (1..=4).contains(&process.state) => (Verdict::Clear, "init_attributed_process_sampled_live"),
                        Some(_) => (Verdict::Degraded, "init_attributed_process_sampled_terminal"),
                        None => (Verdict::Unknown, "attributed_pid_not_in_census"),
                    }
                } else {
                    (Verdict::Unknown, "init_attribution_unavailable")
                };
                let attribution = s.attribution;
                let process = s.process;
                let evidence = json!({
                    "attributed_pid": attribution.map(|a| a.pid),
                    "attribution_sequence": attribution.map(|a| a.sequence),
                    "attribution_ticks": attribution.and_then(|a| a.ticks),
                    "attribution_ended": attribution.and_then(|a| a.ended),
                    "process_slot": process.map(|p| p.slot),
                    "process_state": process.map(|p| match p.state { 1 => "starting", 2 => "runnable", 3 => "running", 4 => "waiting", 5 => "exited", 6 => "faulted", 7 => "killed", _ => "unknown" }),
                    "process_state_code": process.map(|p| p.state),
                    "process_sample_ticks": process.map(|p| p.ticks),
                    "process_census_complete": s.complete,
                    "latest_generation_complete": s.latest_complete,
                    "acquisition_transition": s.transition,
                    "ssh_reachability": "UNKNOWN",
                    "ssh_cause": "UNKNOWN",
                    "nic": s.nic.as_ref().map(nic_evidence),
                });
                (verdict, reason, s.complete, evidence)
            });
            if let Some(Ok(observation)) = facts.sshd.as_ref().map(|s| &s.result) {
                finding.issue = observation.issue;
            }
            finding
        },
    }).collect()
}
pub fn exit_status(findings: &[Finding]) -> u8 {
    if findings.iter().any(|f| f.verdict == Verdict::Degraded) {
        1
    } else if findings.is_empty() || findings.iter().any(|f| f.verdict == Verdict::Unknown) {
        2
    } else {
        0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Output {
    Human,
    // Shared module included by several harnesses; this one does not use the item.
    #[allow(dead_code)]
    Verbose,
    Json,
}
fn human_summary(facts: &Facts, findings: &[Finding]) -> String {
    let mut text = "Alibi: scoped observations.\n".to_string();
    if facts.boot.is_err() {
        text += "Boot identity: UNKNOWN (boot identity unavailable).\n";
    }
    text += "Exact kernel/platform revisions: UNKNOWN (pin artifacts externally).\n";
    for f in findings {
        let (subject, source, scope, counter) = match f.question {
            Question::Interface => (
                "Selected NIC",
                "kernel NIC report",
                "Selected NIC only; addressing, routing, packet exchange, DNS and SSH reachability/cause are untested.",
                "initialized, unquarantined carrier up supports CLEAR; uninitialized, quarantined or carrier down supports DEGRADED.",
            ),
            Question::Filesystem => (
                "Data blocks",
                "FSD SPACE reply",
                "Shared data-block pool only; metadata space, writes, writability, device health and durability are untested.",
                "positive free data blocks support CLEAR; zero free data blocks support DEGRADED.",
            ),
            Question::Sshd => (
                "SSH process",
                "init lifecycle and exact-PID process census",
                "The init-attributed PID and its fresh process sample only; executable identity, listener operation, login, reachability and causality are untested.",
                "a live exact PID supports CLEAR; a terminal exact PID supports DEGRADED; missing or conflicting evidence supports UNKNOWN, never a stopped claim.",
            ),
        };
        text += &format!("{subject}: {}\n", f.verdict.name());
        if !f.evidence.is_null() {
            let label = if f.issue.is_some() {
                "Retained observation"
            } else {
                "Observation"
            };
            match f.question {
                Question::Interface => {
                    let flag = |key, yes, no| match f.evidence[key].as_bool() {
                        Some(true) => yes,
                        Some(false) => no,
                        None => "unknown",
                    };
                    text += &format!(
                        "  {label}: initialized={}, quarantined={}, carrier={}.\n",
                        flag("initialized", "yes", "no"),
                        flag("disabled", "yes", "no"),
                        flag("carrier_up", "up", "down")
                    );
                }
                Question::Filesystem => {
                    let number = |key| {
                        f.evidence[key]
                            .as_u64()
                            .map_or_else(|| "unknown".into(), |n| n.to_string())
                    };
                    text += &format!(
                        "  {label}: {} of {} data blocks free ({} bytes each).\n",
                        number("free_blocks"),
                        number("data_blocks"),
                        number("block_bytes")
                    );
                }
                Question::Sshd => {
                    let pid = f.evidence["attributed_pid"]
                        .as_u64()
                        .map_or_else(|| "UNKNOWN".into(), |n| n.to_string());
                    let state = f.evidence["process_state"]
                        .as_str()
                        .unwrap_or("not sampled");
                    let generation =
                        if f.evidence["latest_generation_complete"].as_bool() == Some(true) {
                            "complete"
                        } else {
                            "UNKNOWN"
                        };
                    text += &format!(
                        "  {label}: init-attributed PID {pid}; process state {state}; latest generation {generation}.\n"
                    );
                    if !f.evidence["nic"].is_null() {
                        let nic = &f.evidence["nic"];
                        let verdict = nic["verdict"].as_str().unwrap_or("UNKNOWN");
                        let carrier: &str = nic["evidence"]["carrier_up"]
                            .as_bool()
                            .map_or("unknown", |up| if up { "up" } else { "down" });
                        text += &format!("  Independent NIC: {verdict}; carrier={carrier}.\n");
                    }
                    text += "  SSH reachability/cause: UNKNOWN.\n";
                }
            }
        }
        let completeness = if f.complete {
            "complete"
        } else if f.evidence.is_null() {
            "no evidence"
        } else {
            "partial"
        };
        let freshness = if f.issue.is_none() && f.decision_offset_ticks.is_some_and(|n| n <= BUDGET)
        {
            "decision within time window"
        } else if f.issue.is_some_and(|i| i.status == "stale") {
            "retained evidence outside decision window"
        } else {
            "freshness unavailable"
        };
        text += &format!(
            "  Source: {source}; {}; {completeness}; {freshness}.\n",
            f.issue.map_or("ok", |i| i.status)
        );
        if f.issue.is_some() || f.verdict == Verdict::Unknown {
            let reason = match f.reason {
                "boot_id_unavailable" => "boot identity unavailable".into(),
                "invalid_response_or_request" => "malformed response or request".into(),
                _ => f.reason.replace('_', " "),
            };
            text += &format!("  Limitation: {reason}.\n");
        }
        text += &format!(
            "  Scope: {scope}\n  Would change: in the same boot and time window, {counter} Missing, invalid or stale evidence means UNKNOWN.\n"
        );
    }
    text += "No whole-host health or SSH cause is established. Health reports and arbitrary output were not collected.\nDetails: --verbose; machine receipt: --json.\n";
    text
}

pub fn render(
    facts: &Facts,
    findings: &[Finding],
    output: Output,
) -> Result<Vec<u8>, &'static str> {
    let boot = facts
        .boot
        .ok()
        .map(|id| id.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let rows: Vec<_> = findings
        .iter()
        .map(|f| {
            json!({
                "question": f.question.name(),
                "verdict": f.verdict.name(),
                "reason": f.reason,
                "scope": f.question.scope(),
                "would_change_verdict": f.question.would_change_verdict(),
                "evidence": f.evidence,
                "decision_offset_ticks": f.decision_offset_ticks,
                "source_completed_offset_ticks": f.source_end.checked_sub(facts.start),
                "required_source": {
                    "method": match f.question {
                        Question::Interface => "kernel:0x7fc1/query256/v1-kind2",
                        Question::Filesystem => "FSD:SPACE/strict/bounded",
                        Question::Sshd => concat!("kernel:service.", worker!(), "+lifecycle+capacity+0x7fc1/process/v1"),
                    },
                    "status": f.issue.map_or("ok", |i| i.status),
                    "completeness": if f.complete { "complete" }
                        else if f.evidence.is_null() { "none" } else { "partial" },
                    "reason": f.issue.map(|i| i.reason),
                    "code": f.issue.and_then(|i| i.code),
                    "start_ticks": f.source_start,
                    "end_ticks": f.source_end,
                }
            })
        })
        .collect();
    let mut bytes = if output == Output::Json {
        serde_json::to_vec(&json!({"schema":SCHEMA,"tool":"alibi","platform":"ABSD","kernel_revision":null,"platform_revision":null,"identity_status":"exact revisions unknown; pin artifacts externally","boot_id":boot,"start_ticks":facts.start,"end_ticks":facts.end,"budget_ticks":BUDGET,"exit_status":exit_status(findings),"findings":rows,"limits":"Scoped reported conditions only; no whole-host health, SSH causality, logs/health inference, active probes or Linux ReceiptV2 compatibility."})).map_err(|_|"serialization_failed")?
    } else if output == Output::Human {
        human_summary(facts, findings).into_bytes()
    } else {
        let mut text = format!(
            "Alibi: ABSD scoped observations; boot={} ticks={}..{}\nExact kernel/platform revisions: UNKNOWN (pin artifacts externally).\n",
            boot.unwrap_or_else(|| "UNKNOWN".into()),
            facts.start,
            facts.end
        );
        for row in &rows {
            text += &format!(
                "{}: {} ({})\n  {}\n  would_change_verdict: {}\n  source={} {} ticks={}..{} code={}\n  decision_offset_ticks={} source_completed_offset_ticks={}\n  evidence={}\n",
                row["question"].as_str().unwrap(),
                row["verdict"].as_str().unwrap(),
                row["reason"].as_str().unwrap(),
                row["scope"].as_str().unwrap(),
                row["would_change_verdict"].as_str().unwrap(),
                row["required_source"]["status"].as_str().unwrap(),
                row["required_source"]["completeness"].as_str().unwrap(),
                row["required_source"]["start_ticks"],
                row["required_source"]["end_ticks"],
                row["required_source"]["code"],
                row["decision_offset_ticks"],
                row["source_completed_offset_ticks"],
                row["evidence"]
            );
        }
        text += "No whole-host health or SSH cause is established. Health reports and arbitrary output were not collected.\n";
        text.into_bytes()
    };
    if bytes.last() != Some(&b'\n') {
        bytes.push(b'\n');
    }
    if bytes.len() > MAX_OUTPUT {
        return Err("receipt_output_limit");
    }
    Ok(bytes)
}
#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub explain: bool,
    pub json: bool,
    pub verbose: bool,
    pub questions: Vec<Question>,
}
pub fn options(args: &[String]) -> Result<Options, &'static str> {
    let mut explain = false;
    let mut json = false;
    let mut verbose = false;
    let mut q = None;
    for (at, arg) in args.iter().enumerate() {
        match arg.as_str() {
            "check" if at == 0 => {}
            "explain" if at == 0 => explain = true,
            "--json" if !json => json = true,
            "--verbose" if !verbose => verbose = true,
            "interface" | "network" if q.is_none() => q = Some(Question::Interface),
            "filesystem" | "storage" if q.is_none() => q = Some(Question::Filesystem),
            word if word == worker!() && q.is_none() => q = Some(Question::Sshd),
            _ => {
                return Err(
                    concat!("usage: alibi [check|explain] [interface|filesystem|", worker!(), "] [--json] [--verbose]; Both alibi and why accept network/storage as topic aliases. SSH reachability and cause remain UNKNOWN."),
                );
            }
        }
    }
    Ok(Options {
        explain,
        json,
        verbose,
        questions: q.map_or_else(
            || vec![Question::Interface, Question::Filesystem],
            |q| vec![q],
        ),
    })
}
pub fn explain(options: &Options) -> Result<Vec<u8>, &'static str> {
    let rows:Vec<_>=options.questions.iter().map(|q|json!({"question":q.name(),"scope":q.scope(),"would_change_verdict":q.would_change_verdict(),"unknown":"Missing, denied, unsupported, malformed, incomplete or stale required evidence; boot/clock failures also UNKNOWN. Startup FSD refusal104 can prevent main and any receipt."})).collect();
    let text = if options.json {
        serde_json::to_string(&json!({"schema":"absd.alibi.explain.v1","collection":"not performed","questions":rows,"exit_status":0})).map_err(|_|"serialization_failed")?
    } else {
        let mut t =
            "Alibi: explanation only; no sources collected and no verdict issued.\n".to_string();
        for row in rows {
            t += &format!(
                "{}\n{}\nwould_change_verdict: {}\n{}\n",
                row["question"].as_str().unwrap(),
                row["scope"].as_str().unwrap(),
                row["would_change_verdict"].as_str().unwrap(),
                row["unknown"].as_str().unwrap()
            );
        }
        t
    };
    let mut bytes = text.into_bytes();
    bytes.push(b'\n');
    if bytes.len() > MAX_OUTPUT {
        Err("receipt_output_limit")
    } else {
        Ok(bytes)
    }
}
// Shared module included by several harnesses; this one does not use the item.
#[allow(dead_code)]
pub fn write_output(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    writer.write_all(bytes)
}
