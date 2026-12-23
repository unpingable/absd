//! Command-line presentation of the shared, account-scoped item answers.
use absd_runtime::observation::{Incarnation, Payer, item::*};
use serde_json::{Value, json};
use std::{io::Write, process};

pub const USAGE: &str =
    "item BOOT INCARNATION [process|frames|escrow ISSUE|device ISSUE] [--system] [--json]";

pub fn run(question: Question, args: &[String]) -> ! {
    match execute(question, args) {
        Ok(code) => process::exit(code),
        Err((code, message)) => {
            eprintln!("{}: {message}", question.name());
            process::exit(code);
        }
    }
}

fn execute(question: Question, args: &[String]) -> Result<i32, (i32, String)> {
    let (key, system, json_output) =
        parse(args).ok_or_else(|| (64, format!("usage: {} {USAGE}", question.name())))?;
    let handle = if system {
        let handle = absd_runtime::diagnostics_handle();
        if handle == 0 {
            return Err((77, "Diagnostics READ grant unavailable".into()));
        }
        handle
    } else {
        0
    };
    let mut scratch = vec![[0; absd_runtime::observation::ACCOUNTING_V3_BYTES]; ITEM_BUFFER_ROWS];
    let answer = query(handle, key, question, &mut scratch)
        .map_err(|error| (74, format!("exact item observation failed ({error})")))?;
    let finding = finding_json(answer.finding);
    let boot = key
        .incarnation
        .boot
        .map(|byte| format!("{byte:02x}"))
        .concat();
    let mut output = std::io::stdout().lock();
    let result = if json_output {
        writeln!(
            output,
            "{}",
            json!({
                "version": ITEM_ANSWER_VERSION,
                "question": question.name(),
                "selector": {
                    "boot": boot, "incarnation": key.incarnation.number,
                    "kind": key.kind.name(), "issue": key.kind.issue()
                },
                "scope": if system { "diagnostics" } else { "account-local" },
                "observed_tick": answer.observed_tick,
                "finding": finding,
            })
        )
    } else {
        writeln!(
            output,
            "{} item boot={boot} incarnation={} kind={} issue={} {finding}",
            question.name(),
            key.incarnation.number,
            key.kind.name(),
            key.kind
                .issue()
                .map_or_else(|| "n/a".to_string(), |issue| issue.to_string()),
        )
    };
    result
        .and_then(|()| output.flush())
        .map_err(|error| (74, format!("output failed ({error})")))?;
    Ok(i32::from(matches!(
        answer.finding,
        Finding::Unavailable | Finding::Alibi(Exclusion::NotExcluded)
    )) * 2)
}

fn parse(args: &[String]) -> Option<(ItemKey, bool, bool)> {
    let [item, boot, number, rest @ ..] = args else {
        return None;
    };
    if item != "item" || boot.len() != 32 || !boot.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut nonce = [0; 16];
    for (index, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&boot[index * 2..index * 2 + 2], 16).ok()?;
    }
    let number = number.parse().ok().filter(|&number| number != 0)?;
    let (kind, options) = match rest {
        [kind, rest @ ..] if kind == "process" => (ItemKind::Process, rest),
        [kind, rest @ ..] if kind == "frames" => (ItemKind::ChargedFrames, rest),
        [kind, issue, rest @ ..] if matches!(kind.as_str(), "escrow" | "device") => {
            let issue = issue.parse().ok().filter(|&issue| issue != 0)?;
            let kind = if kind == "escrow" {
                ItemKind::FsdEscrow(issue)
            } else {
                ItemKind::UserDevice(issue)
            };
            (kind, rest)
        }
        _ => (ItemKind::Process, rest),
    };
    let (mut system, mut json) = (false, false);
    for flag in options {
        match flag.as_str() {
            "--system" if !system => system = true,
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    Some((
        ItemKey {
            incarnation: Incarnation {
                boot: nonce,
                number,
            },
            kind,
        },
        system,
        json,
    ))
}

fn finding_json(finding: Finding) -> Value {
    match finding {
        Finding::Unavailable => json!({"status": "unavailable"}),
        Finding::Why {
            process_state,
            class,
            blocker,
        } => json!({
            "status": "observed", "state": process_state.map(absd_runtime::observation::state),
            "class": class, "blocker": blocker, "causality": "unavailable"
        }),
        Finding::Owe {
            class,
            blocker,
            charged_frames,
            frame_bytes,
        } => json!({
            "status": "observed", "class": class, "blocker": blocker,
            "charged_frames": charged_frames, "frame_bytes": frame_bytes
        }),
        Finding::Alibi(exclusion) => json!({"status": match exclusion {
            Exclusion::NotExcluded => "not-excluded", Exclusion::Excluded => "excluded",
        }}),
        Finding::Who { payer, authority } => json!({
            "status": "observed",
            "payer": match payer {
                ItemPayer::Process(id) => json!({"kind": "process", "incarnation": id.number}),
                ItemPayer::Provider(Payer::KernelDevice) => json!({"kind": "kernel-device"}),
                ItemPayer::Provider(Payer::FsdAccount {root_pid, slot, issue}) =>
                    json!({"kind": "fsd-account", "root_pid": root_pid, "slot": slot, "issue": issue}),
            },
            "authority": authority.map_or_else(|| json!({"status": "no-occurrence-recorded"}), authority_json)
        }),
    }
}

fn authority_json(authority: Authority) -> Value {
    match authority {
        Authority::Creation {
            grant,
            issue,
            creator,
        } => json!({
            "kind": match grant {
                CreationGrant::Kernel => "kernel-creation", CreationGrant::Legacy => "legacy-creation",
                CreationGrant::Accounted => "accounted-creation",
            },
            "issue": issue,
            "creator": creator.map(|(pid, incarnation)| json!({"pid": pid, "incarnation": incarnation})),
        }),
        Authority::FsdEscrow {
            issue,
            issuer_pid,
            issuer_issue,
            source_pid,
            source,
        } => json!({
            "kind": "fsd-escrow", "issue": issue, "issuer": {"pid": issuer_pid, "issue": issuer_issue},
            "source_pid": source_pid,
            "source": match source {
                EscrowSource::Root { issue, remote } => json!({"kind": "root-constructor", "issue": issue, "remote": remote}),
                EscrowSource::Lease { slot, issue } => json!({"kind": "parent-lease", "slot": slot, "issue": issue}),
            }
        }),
        Authority::KernelDevice { generation } => {
            json!({"kind": "kernel-device-grant", "generation": generation})
        }
    }
}
