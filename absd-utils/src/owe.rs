extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::fmt::Write as _;

pub const MAX_HEALTH_BYTES: usize = 2048;
pub const MAX_OUTPUT_BYTES: usize = 4096;
pub const ACQUISITION_LIMIT_TICKS: u64 = 1000;
pub const HELP: &str = "usage: owe logd | owe --help\nLevel 2 reports sampled logd collector-generation durability only; the broader owe destination remains open.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Options {
    Logd,
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Settled,
    Outstanding,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Persistence {
    Buffered,
    Written,
    Unconfirmed,
    Volatile,
}

impl Persistence {
    fn name(self) -> &'static str {
        match self {
            Self::Buffered => "buffered",
            Self::Written => "written",
            Self::Unconfirmed => "unconfirmed",
            Self::Volatile => "volatile",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    pub boot: [u8; 32],
    pub collector_pid: u64,
    pub sample_ticks: u64,
    pub pending: u64,
    pub persistence: Persistence,
    pub written: u64,
    pub flushed: u64,
    pub suppressed: u64,
    pub rotations: u64,
    pub memory_evicted: u64,
    pub sink_lost: u64,
    pub kernel_lost: u64,
    pub kernel_producer_dropped: u64,
    pub partial_tail_bytes: u64,
    pub error_none: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub health: Option<Health>,
    pub expected_boot: Option<[u8; 16]>,
    pub acquisition_ticks: u64,
    pub state: State,
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Settled,
    Outstanding,
    Unknown,
}

impl Exit {
    pub fn code(self) -> i32 {
        match self {
            Self::Settled => 0,
            Self::Outstanding => 1,
            Self::Unknown => 2,
        }
    }
}

pub fn parse(args: &[String]) -> Result<Options, &'static str> {
    match args {
        [command] if command == "logd" => Ok(Options::Logd),
        [flag] if flag == "--help" => Ok(Options::Help),
        [] => Err("missing owe subcommand"),
        _ => Err("unsupported owe arguments"),
    }
}

fn boot_hex(boot: &[u8]) -> String {
    let mut text = String::with_capacity(boot.len() * 2);
    for byte in boot {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn number(field: &str) -> Result<u64, &'static str> {
    let value = field.parse::<u64>().map_err(|_| "health number")?;
    if value.to_string() != field {
        return Err("health number is not canonical");
    }
    Ok(value)
}

fn health(input: &[u8]) -> Result<Health, &'static str> {
    if input.len() > MAX_HEALTH_BYTES {
        return Err("journal-health exceeds 2048 bytes");
    }
    let text = core::str::from_utf8(input).map_err(|_| "journal-health is not UTF-8")?;
    let text = text.strip_suffix('\n').ok_or("journal-health is partial")?;
    if text.contains(['\n', '\r']) {
        return Err("journal-health is not one record");
    }
    let (metadata, error) = text
        .split_once(" error=")
        .ok_or("journal-health error field")?;
    let fields: Vec<&str> = metadata.split(' ').collect();
    const NAMES: [&str; 15] = [
        "boot",
        "collector_pid",
        "sample_ticks",
        "counter_scope",
        "pending",
        "persistence",
        "written",
        "flushed",
        "suppressed",
        "rotations",
        "memory_evicted",
        "sink_lost",
        "kernel_lost",
        "kernel_producer_dropped",
        "partial_tail_bytes",
    ];
    if fields.len() != 16 || fields[0] != "journal" {
        return Err("journal-health field count");
    }
    let mut values = [""; 15];
    for (index, name) in NAMES.iter().enumerate() {
        values[index] = fields[index + 1]
            .strip_prefix(name)
            .and_then(|field| field.strip_prefix('='))
            .filter(|field| !field.is_empty())
            .ok_or("journal-health field order")?;
    }
    if values[0].len() != 32
        || !values[0]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("journal-health boot identity");
    }
    let mut boot = [0; 32];
    boot.copy_from_slice(values[0].as_bytes());
    let collector = values[1]
        .strip_prefix("Some(")
        .and_then(|value| value.strip_suffix(')'))
        .ok_or("journal-health collector identity")?;
    let collector_pid = number(collector)?;
    if collector_pid == 0 || values[3] != "collector_generation" {
        return Err("journal-health collector generation");
    }
    let persistence = match values[5] {
        "buffered" => Persistence::Buffered,
        "written" => Persistence::Written,
        "unconfirmed" => Persistence::Unconfirmed,
        "volatile" => Persistence::Volatile,
        _ => return Err("journal-health persistence"),
    };
    Ok(Health {
        boot,
        collector_pid,
        sample_ticks: number(values[2])?,
        pending: number(values[4])?,
        persistence,
        written: number(values[6])?,
        flushed: number(values[7])?,
        suppressed: number(values[8])?,
        rotations: number(values[9])?,
        memory_evicted: number(values[10])?,
        sink_lost: number(values[11])?,
        kernel_lost: number(values[12])?,
        kernel_producer_dropped: number(values[13])?,
        partial_tail_bytes: number(values[14])?,
        error_none: error == "None",
    })
}

fn observation(
    health: Option<Health>,
    expected_boot: [u8; 16],
    ticks: u64,
    state: State,
    reason: Option<&str>,
) -> Observation {
    Observation {
        health,
        expected_boot: Some(expected_boot),
        acquisition_ticks: ticks,
        state,
        reason: reason.map(ToString::to_string),
    }
}

fn bounded_reason(reason: &str) -> String {
    let bytes = reason.as_bytes();
    String::from_utf8_lossy(&bytes[..bytes.len().min(160)]).into_owned()
}

pub fn unavailable(reason: &str, expected_boot: [u8; 16], acquisition_ticks: u64) -> Observation {
    let reason = bounded_reason(reason);
    observation(
        None,
        expected_boot,
        acquisition_ticks,
        State::Unknown,
        Some(&reason),
    )
}

pub fn unavailable_without_boot(reason: &str, acquisition_ticks: u64) -> Observation {
    Observation {
        health: None,
        expected_boot: None,
        acquisition_ticks,
        state: State::Unknown,
        reason: Some(bounded_reason(reason)),
    }
}

pub fn observe(input: &[u8], expected_boot: [u8; 16], acquisition_ticks: u64) -> Observation {
    if acquisition_ticks >= ACQUISITION_LIMIT_TICKS {
        return unavailable(
            "journal-health acquisition deadline expired",
            expected_boot,
            acquisition_ticks,
        );
    }
    let health = match health(input) {
        Ok(health) => health,
        Err(reason) => return unavailable(reason, expected_boot, acquisition_ticks),
    };
    if health.boot != boot_hex(&expected_boot).as_bytes() {
        return observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Unknown,
            Some("wrong boot for retained journal-health sample"),
        );
    }
    if !health.error_none {
        return observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Unknown,
            Some("logd reported an error"),
        );
    }
    if health.suppressed != 0
        || health.sink_lost != 0
        || health.kernel_lost != 0
        || health.kernel_producer_dropped != 0
        || health.partial_tail_bytes != 0
    {
        return observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Unknown,
            Some("logd reported acquisition or settlement loss"),
        );
    }
    if health.flushed > health.written {
        return observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Unknown,
            Some("flushed watermark exceeds written watermark"),
        );
    }
    if health.pending > 0 {
        return if health.persistence == Persistence::Buffered {
            observation(
                Some(health),
                expected_boot,
                acquisition_ticks,
                State::Outstanding,
                None,
            )
        } else {
            observation(
                Some(health),
                expected_boot,
                acquisition_ticks,
                State::Unknown,
                Some("persistence and obligation counters disagree"),
            )
        };
    }
    if health.flushed < health.written {
        return if health.persistence == Persistence::Written {
            observation(
                Some(health),
                expected_boot,
                acquisition_ticks,
                State::Outstanding,
                None,
            )
        } else {
            observation(
                Some(health),
                expected_boot,
                acquisition_ticks,
                State::Unknown,
                Some("persistence and obligation counters disagree"),
            )
        };
    }
    if health.persistence == Persistence::Written {
        observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Settled,
            None,
        )
    } else {
        observation(
            Some(health),
            expected_boot,
            acquisition_ticks,
            State::Unknown,
            Some("persistence and obligation counters disagree"),
        )
    }
}

fn escaped(text: &str) -> String {
    let mut output = String::new();
    for byte in text.bytes() {
        match byte {
            b'\\' => output.push_str("\\\\"),
            0x20..=0x7e => output.push(byte as char),
            _ => {
                let _ = write!(output, "\\x{byte:02x}");
            }
        }
    }
    output
}

fn custody(health: &Health) -> &'static str {
    match (health.pending > 0, health.flushed < health.written) {
        (true, true) => "logd collector memory + FSD journal sink",
        (true, false) => "logd collector memory",
        (false, true) => "FSD journal sink",
        (false, false) => "FSD retained journal (component-reported)",
    }
}

pub fn render(observation: &Observation) -> Result<(Vec<u8>, Exit), &'static str> {
    let state = match observation.state {
        State::Settled => "SETTLED",
        State::Outstanding => "OUTSTANDING",
        State::Unknown => "UNKNOWN",
    };
    let mut text = String::from(
        "owe: logd durability obligations; level 2, broader destination remains open\n",
    );
    let _ = writeln!(text, "State: {state}");
    text.push_str("scope=sampled collector_generation journal durability; not a census of all filesystem/device obligations\n");
    text.push_str("observation=retained historical sample; current state and liveness may differ\nhistorical=true\n");
    let _ = writeln!(
        text,
        "expected_boot={}",
        observation
            .expected_boot
            .as_ref()
            .map_or_else(|| "UNKNOWN".into(), |boot| boot_hex(boot),)
    );
    if let Some(reason) = &observation.reason {
        let _ = writeln!(text, "reason={}", escaped(reason));
    }
    if let Some(health) = &observation.health {
        let _ = writeln!(
            text,
            "evidence=/var/log/journal-health sample_ticks={}",
            health.sample_ticks
        );
        let _ = writeln!(
            text,
            "sample_boot={} collector_pid={}",
            String::from_utf8_lossy(&health.boot),
            health.collector_pid
        );
        text.push_str("creditor=journal producers (aggregate; per-record creditor UNKNOWN)\nconsumer=FSD retained journal\n");
        let _ = writeln!(text, "custody={}", custody(health));
        let _ = writeln!(
            text,
            "pending={} written={} flushed={}",
            health.pending, health.written, health.flushed
        );
        let _ = writeln!(
            text,
            "persistence={} error={}",
            health.persistence.name(),
            if health.error_none {
                "none"
            } else {
                "reported"
            }
        );
        let _ = writeln!(
            text,
            "suppressed={} rotations={} memory_evicted={}",
            health.suppressed, health.rotations, health.memory_evicted
        );
        let _ = writeln!(
            text,
            "sink_lost={} kernel_lost={} kernel_producer_dropped={} partial_tail_bytes={}",
            health.sink_lost,
            health.kernel_lost,
            health.kernel_producer_dropped,
            health.partial_tail_bytes
        );
    } else {
        text.push_str("evidence=/var/log/journal-health sample_ticks=UNKNOWN\nsample_boot=UNKNOWN collector_pid=UNKNOWN custody=UNKNOWN\n");
    }
    text.push_str("settlement=component-reported FSD sync, not an independent device effect\nindependent_effect_witness=not-established\n");
    let _ = writeln!(
        text,
        "acquisition_ticks={} acquisition_limit_ticks={ACQUISITION_LIMIT_TICKS}",
        observation.acquisition_ticks
    );
    text.push_str("input_limit_bytes=2048 output_limit_bytes=4096\n");
    let bytes = text.into_bytes();
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err("owe_output_limit");
    }
    let exit = match observation.state {
        State::Settled => Exit::Settled,
        State::Outstanding => Exit::Outstanding,
        State::Unknown => Exit::Unknown,
    };
    Ok((bytes, exit))
}
