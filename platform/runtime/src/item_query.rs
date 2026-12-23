//! Read-only questions over a selected accounting occurrence.
use super::status_wire::nonzero;
use super::{ACCOUNTING_V3_BYTES, Incarnation, Payer, Snapshot, accounting_snapshot_v3, word};

pub const ITEM_ANSWER_VERSION: u64 = 1;
/// One process, 48 escrow leases and one device row, plus the header.
pub const ITEM_BUFFER_ROWS: usize = 51;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemKind {
    Process,
    ChargedFrames,
    FsdEscrow(u64),
    UserDevice(u64),
}

impl ItemKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::ChargedFrames => "frames",
            Self::FsdEscrow(_) => "escrow",
            Self::UserDevice(_) => "device",
        }
    }

    pub const fn issue(self) -> Option<u64> {
        match self {
            Self::Process | Self::ChargedFrames => None,
            Self::FsdEscrow(issue) | Self::UserDevice(issue) => Some(issue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ItemKey {
    pub incarnation: Incarnation,
    pub kind: ItemKind,
}

impl ItemKey {
    /// A collector supplies an exact key only when it recorded the binding
    /// together with the evidence. PID-only and unbound evidence supply None.
    pub fn accepts_evidence(self, collected_key: Option<Self>) -> bool {
        collected_key == Some(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Question {
    Why,
    Owe,
    Alibi,
    Who,
}

impl Question {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Why => "why",
            Self::Owe => "owe",
            Self::Alibi => "alibi",
            Self::Who => "who",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemPayer {
    Process(Incarnation),
    Provider(Payer),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreationGrant {
    Kernel,
    Legacy,
    Accounted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscrowSource {
    Root { issue: u64, remote: bool },
    Lease { slot: u64, issue: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authority {
    Creation {
        grant: CreationGrant,
        issue: u64,
        creator: Option<(u64, u64)>,
    },
    FsdEscrow {
        issue: u64,
        issuer_pid: u64,
        issuer_issue: u64,
        source_pid: u64,
        source: EscrowSource,
    },
    KernelDevice {
        generation: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Exclusion {
    NotExcluded,
    Excluded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Unavailable,
    Why {
        process_state: Option<u64>,
        class: u64,
        blocker: Option<u64>,
    },
    Owe {
        class: u64,
        blocker: Option<u64>,
        charged_frames: Option<u64>,
        frame_bytes: u64,
    },
    Alibi(Exclusion),
    Who {
        payer: ItemPayer,
        authority: Option<Authority>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Answer {
    pub key: ItemKey,
    pub question: Question,
    pub observed_tick: Option<u64>,
    pub finding: Finding,
}

pub fn query(
    handle: u64,
    key: ItemKey,
    question: Question,
    buffer: &mut [[u8; ACCOUNTING_V3_BYTES]],
) -> Result<Answer, i64> {
    if key.kind.issue() == Some(0) {
        return Err(-22);
    }
    let snapshot = accounting_snapshot_v3(handle, Some(key.incarnation), buffer)?;
    Ok(answer(&snapshot, key, question))
}

fn answer(
    snapshot: &Snapshot<'_, ACCOUNTING_V3_BYTES>,
    key: ItemKey,
    question: Question,
) -> Answer {
    let selected = snapshot.rows.iter().find(|row| {
        let kind = match word(row, 1) {
            1 if key.kind == ItemKind::ChargedFrames => ItemKind::ChargedFrames,
            1 => ItemKind::Process,
            8 => ItemKind::FsdEscrow(word(row, 30)),
            9 => ItemKind::UserDevice(word(row, 30)),
            _ => return false,
        };
        key.accepts_evidence(snapshot.boot.map(|boot| ItemKey {
            incarnation: Incarnation {
                boot,
                number: word(row, 20),
            },
            kind,
        }))
    });
    let finding = selected.map_or(Finding::Unavailable, |row| {
        let w = |at| word(row, at);
        match question {
            Question::Why => Finding::Why {
                process_state: (key.kind == ItemKind::Process).then(|| w(7)),
                class: w(28),
                blocker: nonzero(w(29)),
            },
            Question::Owe => Finding::Owe {
                class: w(28),
                blocker: nonzero(w(29)),
                charged_frames: (w(24) != u64::MAX).then(|| w(24)),
                frame_bytes: snapshot.frame_bytes,
            },
            Question::Alibi => Finding::Alibi(Exclusion::NotExcluded),
            Question::Who => {
                let payer = match key.kind {
                    ItemKind::Process | ItemKind::ChargedFrames => {
                        ItemPayer::Process(key.incarnation)
                    }
                    ItemKind::FsdEscrow(_) => ItemPayer::Provider(Payer::FsdAccount {
                        root_pid: w(5),
                        slot: w(9),
                        issue: w(6),
                    }),
                    ItemKind::UserDevice(_) => ItemPayer::Provider(Payer::KernelDevice),
                };
                let authority = if key.kind == ItemKind::ChargedFrames {
                    None
                } else {
                    recorded_authority(row)
                };
                Finding::Who { payer, authority }
            }
        }
    });
    Answer {
        key,
        question,
        observed_tick: selected.map(|_| snapshot.tick),
        finding,
    }
}

/// Decode the direct authority occurrence carried by an accounting v3 row.
pub fn recorded_authority(row: &[u8; ACCOUNTING_V3_BYTES]) -> Option<Authority> {
    if !super::status_wire::valid_v3_authority(row) {
        return None;
    }
    let w = |at| word(row, at);
    let issue = w(38);
    Some(match w(37) {
        kind @ 1..=3 => Authority::Creation {
            grant: match kind {
                1 => CreationGrant::Kernel,
                2 => CreationGrant::Legacy,
                _ => CreationGrant::Accounted,
            },
            issue,
            creator: nonzero(w(40)).map(|incarnation| (w(39), incarnation)),
        },
        4 => Authority::FsdEscrow {
            issue,
            issuer_pid: w(39),
            issuer_issue: w(41),
            source_pid: w(45),
            source: match w(42) {
                1 | 2 => EscrowSource::Root {
                    issue: w(43),
                    remote: w(42) == 2,
                },
                _ => EscrowSource::Lease {
                    slot: w(44),
                    issue: w(43),
                },
            },
        },
        5 => Authority::KernelDevice { generation: issue },
        _ => return None,
    })
}
