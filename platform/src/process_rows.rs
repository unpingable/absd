//! Decode and display the kernel process rows shared by ps and top.
use absd_runtime::observation::{self as obs, word};

/// Program index the kernel reports for a process started from an image in
/// its parent's memory (kernel abi `program::IMAGE`).
const FILESYSTEM_IMAGE: u64 = 0xffff_ffff;
/// Kernel abi `program::NAMES`, by catalog index. A name here is the
/// catalog slot's name, not a claim about what a platform build placed there.
pub const CATALOG: [&str; 46] = [
    "init",
    "hello-a",
    "hello-b",
    "exit7",
    "fault",
    "fpu",
    "trap",
    "privileged",
    "heap",
    "unmapped",
    "overflow",
    "cell",
    "shared",
    "readonly",
    "watcher",
    "piper",
    "sleeper",
    "shell",
    "fuzz",
    "multi-handle",
    "stack-grow",
    "stack-jump",
    "orphaner",
    "supervised-worker",
    "recovery-worker",
    "service-client",
    "client-service-worker",
    "alloc-probe",
    "isolation",
    "input-stream",
    "external-workload",
    "block-probe",
    "external-reader",
    "owner-1",
    "owner-2",
    "owner-3",
    "owner-4",
    "nic-probe",
    "file-server",
    "machine-probe",
    "hostile-probe",
    "rt-probe",
    "fpu-mxcsr",
    "smp-user",
    "logd",
    "maintenance-inspector",
];

/// Embedded-catalog names the shipped ps already printed keep their spelling.
pub fn image_name(id: u64) -> String {
    match id {
        0 => "init".into(),
        30 => "boot-worker".into(),
        32 => "boot-reader".into(),
        38 => "file-server".into(),
        44 => "logd".into(),
        FILESYSTEM_IMAGE => "filesystem-image".into(),
        id => match CATALOG.get(id as usize) {
            Some(name) => (*name).into(),
            None => format!("embedded:{id}"),
        },
    }
}

pub struct Row {
    pub slot: u64,
    pub pid: u64,
    pub ppid: u64,
    pub state: &'static str,
    pub wait: &'static str,
    pub handles: u64,
    pub cpu: Option<u64>,
    pub image_index: u64,
    pub image: String,
    /// The parent-declared display label (kernel words 15..=19), shown beside
    /// the kernel-observed image, never in its place: it is not identity.
    pub declared: Option<String>,
    pub exit: Option<i64>,
    pub fault_vector: Option<u64>,
    /// The kernel's incarnation for this row (word 20); None from a kernel
    /// that does not report one. A pid can be claimed again; pid and
    /// incarnation together name one process.
    pub incarnation: Option<u64>,
    /// Words 21 and 22: the bound root's pid and incarnation (the row's own
    /// for a root). Meaningful only with an incarnation: `Some(None)` is an
    /// unbound process, `None` an unknown binding.
    pub bound_root: Option<Option<(u64, u64)>>,
}

/// Words 20..=22 (kernel `observation::INCARNATION_WORD`). None when they are
/// not canonical: a root pid without its incarnation or the reverse, or
/// binding words from a row with no incarnation.
fn identity_of(record: &[u8; obs::BYTES]) -> Option<(Option<u64>, Option<Option<(u64, u64)>>)> {
    let (incarnation, root, root_incarnation) =
        (word(record, 20), word(record, 21), word(record, 22));
    if (root == 0) != (root_incarnation == 0) || (incarnation == 0 && root != 0) {
        return None;
    }
    Some(match incarnation {
        0 => (None, None),
        _ => (
            Some(incarnation),
            Some((root != 0).then_some((root, root_incarnation))),
        ),
    })
}

/// None when the declared-label words are not canonical (a malformed record).
pub fn row_of(record: &[u8; obs::BYTES], slot: u64) -> Option<Row> {
    let image_index = word(record, 6);
    let declared = obs::display_label::decode(record).ok()?.map(str::to_string);
    let (incarnation, bound_root) = identity_of(record)?;
    Some(Row {
        slot,
        pid: word(record, 4),
        ppid: word(record, 5),
        state: obs::state(word(record, 7)),
        wait: obs::wait(word(record, 8)),
        handles: word(record, 9),
        cpu: match word(record, 12) {
            u64::MAX => None,
            cpu => Some(cpu),
        },
        image_index,
        image: image_name(image_index),
        declared,
        exit: (word(record, 7) == 5).then(|| word(record, 10) as i64),
        fault_vector: (word(record, 7) == 6).then(|| word(record, 11)),
        incarnation,
        bound_root,
    })
}

pub fn human(row: &Row) -> String {
    let cpu = row.cpu.map_or("-".to_string(), |cpu| cpu.to_string());
    let mut line = format!(
        "{:5} {:5} {:9} {:10} {:7} {:3} {}",
        row.pid, row.ppid, row.state, row.wait, row.handles, cpu, row.image
    );
    if let Some(declared) = &row.declared {
        line.push_str(&format!(" declared={declared}"));
    }
    if let Some(incarnation) = row.incarnation {
        line.push_str(&format!(" incarnation={incarnation}"));
    }
    if let Some(Some((pid, incarnation))) = row.bound_root {
        line.push_str(&format!(
            " bound-root={pid} bound-root-incarnation={incarnation}"
        ));
    }
    if let Some(exit) = row.exit {
        line.push_str(&format!("\n      exit={exit}"));
    }
    if let Some(vector) = row.fault_vector {
        line.push_str(&format!("\n      fault-vector={vector}"));
    }
    line
}

pub fn read_slot(slot: u64) -> Result<Option<Row>, String> {
    let record = obs::read(slot).map_err(|code| format!("unavailable slot={slot} code={code}"))?;
    let malformed = || format!("malformed process snapshot slot={slot}");
    if word(&record, 1) != 1 || word(&record, 3) != slot {
        return Err(malformed());
    }
    if word(&record, 7) == 0 {
        return Ok(None);
    }
    row_of(&record, slot).map(Some).ok_or_else(malformed)
}
