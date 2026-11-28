//! Version 1 physical keyboard records. The wire form is always 64 bytes,
//! little endian; native Rust layout is never transferred. Decoding grants
//! no authority and establishes no continuity: the reader must also check
//! its current seat, attachment, lease and monotonically advancing sequence.

pub const RECORD_BYTES: usize = 64;
pub const VERSION: u16 = 1;
pub const BASELINE_VALID: u32 = 1;
pub type KeyboardRecord = [u8; RECORD_BYTES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub seat: u64,
    pub attachment: u64,
    pub lease: u64,
}

/// Sorted, unique keyboard-page usages 0x04..=0xa4, followed by zero padding.
/// Modifier keys are represented only by the modifier bitmap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Baseline {
    pub modifiers: u8,
    pub keys: [u8; 6],
    pub key_count: u8,
}

impl Baseline {
    pub fn is_valid(self) -> bool {
        let count = self.key_count as usize;
        count <= self.keys.len()
            && self.keys[..count]
                .iter()
                .all(|key| (4..=0xa4).contains(key))
            && self.keys[..count].windows(2).all(|pair| pair[0] < pair[1])
            && self.keys[count..].iter().all(|key| *key == 0)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum LossReason {
    Malformed = 1,
    Rollover = 2,
    Unsupported = 3,
    Overflow = 4,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Press {
        usage: u16,
        modifiers: u8,
    },
    Release {
        usage: u16,
        modifiers: u8,
    },
    Sync(Baseline),
    Lost {
        baseline: Option<Baseline>,
        reason: LossReason,
        omitted: u32,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRecord;

/// Validated wire content. Identity values are compared by the owning
/// consumer; interpreting these numbers as handles would create authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    identity: Identity,
    sequence: u64,
    ticks: u64,
    event: Event,
}

impl Record {
    pub fn new(
        identity: Identity,
        sequence: u64,
        ticks: u64,
        event: Event,
    ) -> Result<Self, InvalidRecord> {
        let valid = match event {
            Event::Press { usage, .. } | Event::Release { usage, .. } => {
                (4..=0xa4).contains(&usage) || (0xe0..=0xe7).contains(&usage)
            }
            Event::Sync(baseline) => baseline.is_valid(),
            Event::Lost { baseline, .. } => baseline.is_none_or(Baseline::is_valid),
        };
        if !valid {
            return Err(InvalidRecord);
        }
        Ok(Self {
            identity,
            sequence,
            ticks,
            event,
        })
    }

    pub fn identity(self) -> Identity {
        self.identity
    }
    pub fn sequence(self) -> u64 {
        self.sequence
    }
    pub fn ticks(self) -> u64 {
        self.ticks
    }
    pub fn event(self) -> Event {
        self.event
    }

    pub fn to_bytes(self) -> KeyboardRecord {
        let mut bytes = [0; RECORD_BYTES];
        bytes[0..2].copy_from_slice(&VERSION.to_le_bytes());
        let (kind, baseline) = match self.event {
            Event::Press { usage, modifiers } | Event::Release { usage, modifiers } => {
                bytes[48..50].copy_from_slice(&usage.to_le_bytes());
                bytes[50] = modifiers;
                (
                    if matches!(self.event, Event::Press { .. }) {
                        1u16
                    } else {
                        2
                    },
                    None,
                )
            }
            Event::Sync(baseline) => (3, Some(baseline)),
            Event::Lost {
                baseline,
                reason,
                omitted,
            } => {
                bytes[56..58].copy_from_slice(&(reason as u16).to_le_bytes());
                bytes[60..64].copy_from_slice(&omitted.to_le_bytes());
                (4, baseline)
            }
        };
        bytes[2..4].copy_from_slice(&kind.to_le_bytes());
        if let Some(baseline) = baseline {
            bytes[4..8].copy_from_slice(&BASELINE_VALID.to_le_bytes());
            bytes[48] = baseline.modifiers;
            bytes[49] = baseline.key_count;
            bytes[50..56].copy_from_slice(&baseline.keys);
        }
        for (index, value) in [
            self.identity.seat,
            self.identity.attachment,
            self.identity.lease,
            self.sequence,
            self.ticks,
        ]
        .into_iter()
        .enumerate()
        {
            bytes[8 + index * 8..16 + index * 8].copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    pub fn from_bytes(bytes: KeyboardRecord) -> Result<Self, InvalidRecord> {
        let short = |offset| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let word = |offset| {
            let mut value = [0; 8];
            value.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(value)
        };
        if short(0) != VERSION {
            return Err(InvalidRecord);
        }
        let flags = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let baseline = || {
            let mut keys = [0; 6];
            keys.copy_from_slice(&bytes[50..56]);
            Baseline {
                modifiers: bytes[48],
                key_count: bytes[49],
                keys,
            }
        };
        let event = match short(2) {
            1 | 2 if flags == 0 && bytes[51..].iter().all(|b| *b == 0) => {
                if short(2) == 1 {
                    Event::Press {
                        usage: short(48),
                        modifiers: bytes[50],
                    }
                } else {
                    Event::Release {
                        usage: short(48),
                        modifiers: bytes[50],
                    }
                }
            }
            3 if flags == BASELINE_VALID && bytes[56..].iter().all(|b| *b == 0) => {
                Event::Sync(baseline())
            }
            4 if flags & !BASELINE_VALID == 0 && bytes[58..60] == [0, 0] => {
                let baseline = if flags == BASELINE_VALID {
                    Some(baseline())
                } else if bytes[48..56].iter().all(|b| *b == 0) {
                    None
                } else {
                    return Err(InvalidRecord);
                };
                let reason = match short(56) {
                    1 => LossReason::Malformed,
                    2 => LossReason::Rollover,
                    3 => LossReason::Unsupported,
                    4 => LossReason::Overflow,
                    _ => return Err(InvalidRecord),
                };
                Event::Lost {
                    baseline,
                    reason,
                    omitted: u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]),
                }
            }
            _ => return Err(InvalidRecord),
        };
        Self::new(
            Identity {
                seat: word(8),
                attachment: word(16),
                lease: word(24),
            },
            word(32),
            word(40),
            event,
        )
    }
}

#[cfg(test)]
#[path = "keyboard_tests.rs"]
mod tests;
