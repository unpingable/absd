//! Kernel accounting and custody wire decoders. See absd-kernel abi/src/status.rs.
use super::{BYTES, word};

pub const MAX_ROWS: usize = 256;
/// Process rows, 48 FSD leases, and one device generation.
pub const MAX_ACCOUNTING_ROWS: usize = MAX_ROWS + 49;
pub const ACCOUNTING_V3_BYTES: usize = 384;
pub const UNSUPPORTED: i64 = -38;
const INVALID: i64 = -22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Incarnation {
    pub boot: [u8; 16],
    pub number: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Memory {
    pub allocated: Option<u64>,
    pub resident: Option<u64>,
    pub shared: Option<u64>,
    pub charged: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payer {
    FsdAccount {
        root_pid: u64,
        slot: u64,
        issue: u64,
    },
    KernelDevice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Obligation {
    pub incarnation: u64,
    pub pid: u64,
    pub bound_root: Option<(u64, u64)>,
    pub payer: Payer,
    pub issue: u64,
    pub lease_slot: Option<u64>,
    pub blocker: u64,
}

impl Obligation {
    pub fn blocking_step(self) -> &'static str {
        match self.blocker {
            2 => "retire-fsd-escrow",
            3 => "remove-device-mappings",
            4 => "quiesce-device",
            5 => "device-successor-refused",
            _ => "n/a",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceTopic {
    Sshd,
    Fsd,
    Logd,
}

impl ServiceTopic {
    pub fn alibi_subject(self) -> Option<&'static str> {
        (self == Self::Sshd).then_some("sshd")
    }

    pub fn owe_subject(self) -> Option<&'static str> {
        (self == Self::Logd).then_some("logd")
    }
}

pub struct Snapshot<'a, const STRIDE: usize = BYTES> {
    pub version: u64,
    pub tick: u64,
    pub boot: Option<[u8; 16]>,
    /// Measured ticks per second as numerator / denominator.
    pub clock: Option<(u64, u64)>,
    pub load_milli: Option<[u64; 3]>,
    pub frame_bytes: u64,
    pub rows: &'a [[u8; STRIDE]],
}

impl<'a> Snapshot<'a, BYTES> {
    pub(super) fn decode(records: &'a [[u8; BYTES]]) -> Result<Self, i64> {
        Self::decode_for(records, 1, false, None, false)
    }
}

impl<'a, const STRIDE: usize> Snapshot<'a, STRIDE> {
    pub(super) fn decode_for(
        records: &'a [[u8; STRIDE]],
        version: u64,
        system: bool,
        selected: Option<Incarnation>,
        keep_unreadable_authority: bool,
    ) -> Result<Self, i64> {
        let (header, rows) = records.split_first().ok_or(INVALID)?;
        let flags = word(header, 4);
        let tick = word(header, 2);
        let frame_bytes = word(header, 5);
        let frequency = (word(header, 6), word(header, 7));
        if !matches!((version, STRIDE), (1 | 2, BYTES) | (3, ACCOUNTING_V3_BYTES))
            || word(header, 0) != version
            || word(header, 1) != 6
            || word(header, 3) != rows.len() as u64
            || flags & !7 != 0
            || !frame_bytes.is_power_of_two()
            || flags & 2 != 0 && frequency != (3_579_545, 3_579)
            || flags & 4 != 0 && flags & 2 == 0
            || version == 3 && header[BYTES..].iter().any(|&byte| byte != 0)
        {
            return Err(INVALID);
        }
        let boot = (flags & 1 != 0).then(|| header[64..80].try_into().unwrap());
        if version >= 2
            && (word(header, 13) != selected.map_or(0, |id| id.number)
                || word(header, 14) != u64::from(system)
                || !system && flags & 4 != 0
                || selected.is_some_and(|id| Some(id.boot) != boot))
        {
            return Err(INVALID);
        }
        if rows.iter().any(|row| {
            word(row, 0) != version
                || word(row, 2) != tick
                || word(row, 4) == 0
                || word(row, 20) == 0
                || if version == 1 {
                    word(row, 1) != 1
                        || !(2..=8).contains(&word(row, 7))
                        || word(row, 24).checked_mul(frame_bytes).is_none()
                } else {
                    selected.is_some_and(|id| id.number != word(row, 20))
                        || !valid_v2_row(row, frame_bytes, system)
                        || version == 3
                            && (!valid_v3_extension(row)
                                || !keep_unreadable_authority && !valid_v3_authority(row))
                }
        }) || rows
            .windows(2)
            .any(|pair| row_key(&pair[0], version) >= row_key(&pair[1], version))
        {
            return Err(INVALID);
        }
        Ok(Self {
            version,
            tick,
            boot,
            clock: (flags & 2 != 0).then_some(frequency),
            load_milli: (flags & 4 != 0).then(|| core::array::from_fn(|i| word(header, 10 + i))),
            frame_bytes,
            rows,
        })
    }

    pub fn processes(&self) -> impl Iterator<Item = &'a [u8; STRIDE]> {
        self.rows.iter().filter(|row| word(row, 1) == 1)
    }

    pub fn obligations(&self) -> impl Iterator<Item = Obligation> + 'a {
        self.rows.iter().filter_map(|row| {
            let (payer, lease_slot) = match word(row, 1) {
                8 => (
                    Payer::FsdAccount {
                        root_pid: word(row, 5),
                        slot: word(row, 9),
                        issue: word(row, 6),
                    },
                    Some(word(row, 10)),
                ),
                9 => (Payer::KernelDevice, None),
                _ => return None,
            };
            let root = word(row, 21);
            Some(Obligation {
                incarnation: word(row, 20),
                pid: word(row, 4),
                bound_root: (root != 0).then_some((root, word(row, 22))),
                payer,
                issue: word(row, 30),
                lease_slot,
                blocker: word(row, 29),
            })
        })
    }

    /// Pass a row from this snapshot's process iterator.
    pub fn memory(&self, row: &[u8; STRIDE]) -> Memory {
        let field = |at| {
            let count = word(row, at);
            (count != u64::MAX)
                .then(|| count.checked_mul(self.frame_bytes))
                .flatten()
        };
        if self.version == 1 {
            return Memory {
                resident: field(24),
                charged: field(24),
                ..Memory::default()
            };
        }
        Memory {
            allocated: field(25),
            resident: field(26),
            shared: field(27),
            charged: field(24),
        }
    }

    /// The subject refers to a current role. It is not a historical query key.
    pub fn service_topic(&self, row: &[u8; STRIDE]) -> Option<ServiceTopic> {
        if self.version < 2 || word(row, 1) != 1 {
            return None;
        }
        match word(row, 31) {
            1 => Some(ServiceTopic::Sshd),
            2 => Some(ServiceTopic::Fsd),
            3 => Some(ServiceTopic::Logd),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessMetadata {
    pub session: Option<u64>,
    pub personality: Option<u64>,
    pub convention: u64,
    pub personality_tag: u64,
    pub parent_incarnation: Option<u64>,
}

impl Snapshot<'_, ACCOUNTING_V3_BYTES> {
    pub fn process_metadata(&self, row: &[u8; ACCOUNTING_V3_BYTES]) -> Option<ProcessMetadata> {
        (word(row, 1) == 1).then(|| ProcessMetadata {
            session: nonzero(word(row, 32)),
            personality: (word(row, 33) != u64::MAX).then(|| word(row, 33)),
            convention: word(row, 34),
            personality_tag: word(row, 35),
            parent_incarnation: nonzero(word(row, 36)),
        })
    }
}

pub(super) fn nonzero(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

fn row_key<const STRIDE: usize>(row: &[u8; STRIDE], version: u64) -> (u64, u64, u64) {
    if version == 1 {
        return (word(row, 4), 0, 0);
    }
    let kind = word(row, 1);
    (
        word(row, 20),
        kind,
        if kind == 1 { 0 } else { word(row, 30) },
    )
}

fn valid_v2_row<const STRIDE: usize>(row: &[u8; STRIDE], frame_bytes: u64, system: bool) -> bool {
    if (word(row, 21) == 0) != (word(row, 22) == 0) {
        return false;
    }
    let class = word(row, 28);
    let blocker = word(row, 29);
    let issue = word(row, 30);
    let kind = word(row, 1);
    if kind == 1 {
        return (2..=8).contains(&word(row, 7))
            && (24..=27).all(|at| {
                let count = word(row, at);
                count == u64::MAX || count.checked_mul(frame_bytes).is_some()
            })
            && matches!((class, blocker), (0 | 1, 0) | (3, 1))
            && issue <= 1
            && word(row, 31) <= if system { 3 } else { 0 };
    }
    issue != 0
        && (23..=27).all(|at| word(row, at) == u64::MAX)
        && (class, blocker) == (if blocker == 0 { 1 } else { 3 }, blocker)
        && match kind {
            8 => {
                matches!(blocker, 0 | 2)
                    && word(row, 31) == 1
                    && word(row, 5) != 0
                    && word(row, 6) != 0
                    && word(row, 9) < 6
                    && word(row, 10) < 48
            }
            9 => matches!(blocker, 0 | 3..=5) && word(row, 31) == 2,
            _ => false,
        }
}

fn valid_v3_extension<const STRIDE: usize>(row: &[u8; STRIDE]) -> bool {
    word(row, 46) == 0 && word(row, 47) == 0 && (word(row, 1) == 1 || word(row, 33) == u64::MAX)
}

pub(super) fn valid_v3_authority<const STRIDE: usize>(row: &[u8; STRIDE]) -> bool {
    let w = |at| word(row, at);
    let zero = |range: core::ops::RangeInclusive<usize>| range.into_iter().all(|at| w(at) == 0);
    match (w(1), w(37)) {
        (1, 0) => zero(38..=45),
        (1, 1) => w(38) == w(20) && zero(39..=45),
        (1, 2 | 3) => w(38) == w(20) && w(39) != 0 && w(40) != 0 && zero(41..=45),
        (8, 4) => {
            w(38) == w(30)
                && w(39) != 0
                && w(40) == 0
                && w(41) != 0
                && w(43) != 0
                && w(45) != 0
                && match w(42) {
                    1 | 2 => w(44) == 0,
                    3 => w(44) < 48,
                    _ => false,
                }
        }
        (9, 5) => w(38) == w(30) && zero(39..=45),
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceCustody {
    pub state: u64,
    pub pid: u64,
    pub generation: u64,
    pub incarnation: u64,
}

impl ServiceCustody {
    pub fn state_name(self) -> &'static str {
        match self.state {
            1 => "running",
            2 => "stopping",
            3 => "stopped",
            4 => "not-present",
            5 => "pending",
            6 => "exhausted",
            7 => "retired",
            _ => "n/a",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct InitStatus {
    pub boot: [u8; 16],
    pub reported_tick: u64,
    pub sampled_tick: u64,
    pub sshd: ServiceCustody,
    pub fsd: ServiceCustody,
    pub logd: ServiceCustody,
}

impl InitStatus {
    pub(super) fn decode(record: &[u8; BYTES]) -> Result<Self, i64> {
        let reported_tick = word(record, 2);
        let sampled_tick = word(record, 3);
        if word(record, 0) != 1
            || word(record, 1) != 7
            || sampled_tick
                .checked_sub(reported_tick)
                .is_none_or(|age| age > 1000)
        {
            return Err(INVALID);
        }
        let read = |i: usize| {
            let at = 6 + i * 4;
            let row = ServiceCustody {
                state: word(record, at),
                pid: word(record, at + 1),
                generation: word(record, at + 2),
                incarnation: word(record, at + 3),
            };
            let live = matches!(row.state, 1 | 2);
            if live != (row.pid != 0)
                || live != (row.incarnation != 0)
                || (i < 2 && (!matches!(row.state, 0 | 1 | 3) || row.generation != 0))
                || (i == 2 && (row.state > 7 || live != (row.generation != 0)))
            {
                return Err(INVALID);
            }
            Ok(row)
        };
        Ok(Self {
            boot: record[32..48].try_into().unwrap(),
            reported_tick,
            sampled_tick,
            sshd: read(0)?,
            fsd: read(1)?,
            logd: read(2)?,
        })
    }
}
