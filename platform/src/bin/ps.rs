#![feature(restricted_std)]
//! Boot-scoped kernel process snapshots, independent of FSD and SSH.
//! Every column is kernel-observed. The kernel record carries no image path,
//! so a filesystem image is not named (docs: INVESTIGATION.md).
use absd_runtime::observation::{self as obs, word};

/// Program index the kernel reports for a process started from an image in
/// its parent's memory (kernel abi `program::IMAGE`).
const FILESYSTEM_IMAGE: u64 = 0xffff_ffff;
/// Kernel abi `program::NAMES`, by catalog index. A name here is the
/// catalog slot's name, not a claim about what a platform build placed there.
const CATALOG: [&str; 46] = [
    "init", "hello-a", "hello-b", "exit7", "fault", "fpu", "trap", "privileged", "heap",
    "unmapped", "overflow", "cell", "shared", "readonly", "watcher", "piper", "sleeper", "shell",
    "fuzz", "multi-handle", "stack-grow", "stack-jump", "orphaner", "supervised-worker",
    "recovery-worker", "service-client", "client-service-worker", "alloc-probe", "isolation",
    "input-stream", "external-workload", "block-probe", "external-reader", "owner-1", "owner-2",
    "owner-3", "owner-4", "nic-probe", "file-server", "machine-probe", "hostile-probe",
    "rt-probe", "fpu-mxcsr", "smp-user", "logd", "maintenance-inspector",
];

/// Embedded-catalog names the shipped ps already printed keep their spelling.
fn image_name(id: u64) -> String {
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

struct Row {
    slot: u64,
    pid: u64,
    ppid: u64,
    state: &'static str,
    wait: &'static str,
    handles: u64,
    cpu: Option<u64>,
    image_index: u64,
    image: String,
    /// The parent-declared display label (kernel words 15..=19), shown beside
    /// the kernel-observed image, never in its place: it is not identity.
    declared: Option<String>,
    exit: Option<i64>,
    fault_vector: Option<u64>,
    /// The kernel's incarnation for this row (word 20); None from a kernel
    /// that does not report one. A pid can be claimed again; pid and
    /// incarnation together name one process.
    incarnation: Option<u64>,
    /// Words 21 and 22: the bound root's pid and incarnation (the row's own
    /// for a root). Meaningful only with an incarnation: `Some(None)` is an
    /// unbound process, `None` an unknown binding.
    bound_root: Option<Option<(u64, u64)>>,
}

/// Words 20..=22 (kernel `observation::INCARNATION_WORD`). None when they are
/// not canonical: a root pid without its incarnation or the reverse, or
/// binding words from a row with no incarnation.
fn identity_of(record: &[u8; obs::BYTES]) -> Option<(Option<u64>, Option<Option<(u64, u64)>>)> {
    let (incarnation, root, root_incarnation) = (word(record, 20), word(record, 21), word(record, 22));
    if (root == 0) != (root_incarnation == 0) || (incarnation == 0 && root != 0) {
        return None;
    }
    Some(match incarnation {
        0 => (None, None),
        _ => (Some(incarnation), Some((root != 0).then_some((root, root_incarnation)))),
    })
}

/// None when the declared-label words are not canonical (a malformed record).
fn row_of(record: &[u8; obs::BYTES], slot: u64) -> Option<Row> {
    let image_index = word(record, 6);
    let declared = obs::display_label::decode(record).ok()?.map(str::to_string);
    let (incarnation, bound_root) = identity_of(record)?;
    Some(Row {
        slot, pid: word(record, 4), ppid: word(record, 5),
        state: obs::state(word(record, 7)),
        wait: obs::wait(word(record, 8)),
        handles: word(record, 9),
        cpu: match word(record, 12) { u64::MAX => None, cpu => Some(cpu) },
        image_index,
        image: image_name(image_index),
        declared,
        exit: (word(record, 7) == 5).then(|| word(record, 10) as i64),
        fault_vector: (word(record, 7) == 6).then(|| word(record, 11)),
        incarnation,
        bound_root,
    })
}

fn human(row: &Row) -> String {
    let cpu = row.cpu.map_or("-".to_string(), |cpu| cpu.to_string());
    let mut line = format!("{:5} {:5} {:9} {:10} {:7} {:3} {}", row.pid, row.ppid, row.state, row.wait, row.handles, cpu, row.image);
    if let Some(declared) = &row.declared { line.push_str(&format!(" declared={declared}")); }
    if let Some(incarnation) = row.incarnation { line.push_str(&format!(" incarnation={incarnation}")); }
    if let Some(Some((pid, incarnation))) = row.bound_root {
        line.push_str(&format!(" bound-root={pid} bound-root-incarnation={incarnation}"));
    }
    if let Some(exit) = row.exit { line.push_str(&format!("\n      exit={exit}")); }
    if let Some(vector) = row.fault_vector { line.push_str(&format!("\n      fault-vector={vector}")); }
    line
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt<T: ToString>(value: Option<T>) -> String {
    value.map_or("null".to_string(), |v| v.to_string())
}

/// Unknown codes (the runtime decoders' "unknown") are null in JSON.
fn json_known(text: &str) -> String {
    if text == "unknown" { "null".to_string() } else { json_string(text) }
}

/// One JSONL object; every field is from the kernel record. `binding` is
/// "bound", "unbound", or null when the kernel does not report it.
fn json(row: &Row) -> String {
    let binding = match row.bound_root {
        None => "null",
        Some(None) => "\"unbound\"",
        Some(Some(_)) => "\"bound\"",
    };
    let root = row.bound_root.flatten();
    format!(
        "{{\"v\":1,\"snapshot\":\"per-slot\",\"slot\":{},\"pid\":{},\"ppid\":{},\"state\":{},\"wait\":{},\"handles\":{},\"cpu\":{},\"image\":{},\"image_index\":{},\"exit\":{},\"fault_vector\":{},\"declared_name\":{},\"incarnation\":{},\"binding\":{},\"bound_root_pid\":{},\"bound_root_incarnation\":{}}}",
        row.slot, row.pid, row.ppid, json_known(row.state), json_known(row.wait), row.handles,
        json_opt(row.cpu), json_string(&row.image), row.image_index,
        json_opt(row.exit), json_opt(row.fault_vector),
        row.declared.as_deref().map_or("null".to_string(), json_string),
        json_opt(row.incarnation), binding,
        json_opt(root.map(|(pid, _)| pid)), json_opt(root.map(|(_, incarnation)| incarnation)),
    )
}

fn main() {
    absd_runtime::link_anchor();
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let as_json = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["-A"] => false,
        ["-A", "--json"] | ["--json", "-A"] => true,
        _ => { eprintln!("usage: ps [-A [--json]]"); std::process::exit(2); }
    };
    let capacity=match obs::capacity() {
        Ok(capacity)=>capacity,
        Err(code)=>{eprintln!("ps: process capacity unavailable code={code}; no partial census reported");std::process::exit(1);}
    };
    if !as_json { println!("  PID  PPID STATE     WAIT       HANDLES CPU IMAGE"); }
    let mut failed = false;
    for slot in 0..capacity.processes {
        match obs::read(slot as u64) {
            Ok(record) if word(&record,1)!=1 || word(&record,3)!=slot as u64 => {
                eprintln!("ps: malformed process snapshot slot={slot}"); failed=true; break;
            }
            Ok(record) if word(&record, 7) != 0 => {
                let Some(row) = row_of(&record, slot as u64) else {
                    eprintln!("ps: malformed process snapshot slot={slot}"); failed=true; break;
                };
                println!("{}", if as_json { json(&row) } else { human(&row) });
            }
            Ok(_) => {}
            Err(code) => { eprintln!("ps: unavailable slot={slot} code={code}"); failed = true; break; }
        }
    }
    if !as_json {
        println!("Snapshots are per row; PID identity is scoped to this boot. CPU%, command arguments and per-process memory: unknown.");
    }
    std::process::exit(i32::from(failed));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Row {
        Row { slot: 3, pid: 47, ppid: 2, state: "waiting", wait: "pipe", handles: 1, cpu: None,
              image_index: 30, image: "boot-worker".into(), declared: None, exit: None, fault_vector: None,
              incarnation: None, bound_root: None }
    }
    #[test]
    fn json_unknown_codes_are_null_and_human_text_is_unchanged() {
        let mut row = sample();
        row.state = obs::state(99);
        row.wait = obs::wait(99);
        assert!(json(&row).contains(r#""state":null,"wait":null"#));
        assert!(human(&row).contains("unknown"));
    }
    const CHILD: &[u8] = b"pid=9 stream=stdout SSH SESSION CHILD pid=23 spawn_right=true argv0=/bin/absd-sh fs_slot=4 spares=[5] control=true";

    #[test]
    fn json_escapes_quotes_backslashes_and_controls() {
        assert_eq!(json_string("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(json_string("\n\r\t\u{8}\u{c}"), r#""\n\r\t\b\f""#);
        assert_eq!(json_string("\u{0}\u{1b}\u{1f}\u{7f}"), r#""\u0000\u001b\u001f\u007f""#);
        assert_eq!(json_string("plain /bin/x"), "\"plain /bin/x\"");
    }

    #[test]
    fn json_row_has_version_snapshot_and_nulls() {
        assert_eq!(
            json(&sample()),
            r#"{"v":1,"snapshot":"per-slot","slot":3,"pid":47,"ppid":2,"state":"waiting","wait":"pipe","handles":1,"cpu":null,"image":"boot-worker","image_index":30,"exit":null,"fault_vector":null,"declared_name":null,"incarnation":null,"binding":null,"bound_root_pid":null,"bound_root_incarnation":null}"#
        );
    }

    #[test]
    fn json_row_carries_cpu_exit_and_fault() {
        let mut row = sample();
        row.cpu = Some(1); row.exit = Some(-1); row.fault_vector = Some(14);
        let text = json(&row);
        assert!(text.contains(r#""cpu":1"#) && text.contains(r#""exit":-1"#) && text.contains(r#""fault_vector":14"#));
        assert!(!text.contains('\n') && !text.contains("path"));
    }

    fn frame(text: &str) -> [u8; obs::BYTES] {
        let text = text.trim();
        core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
    }

    #[test]
    fn declared_init_never_renders_as_the_catalog_init() {
        // Shared kernel vector: a filesystem image whose parent declared "init".
        let record = frame(include_str!("../../tests/fixtures/observation-process-v1-label.hex"));
        let row = row_of(&record, 4).unwrap();
        assert_eq!((row.image.as_str(), row.image_index), ("filesystem-image", 0xffff_ffff));
        assert_eq!(row.declared.as_deref(), Some("init"));
        assert_ne!(row.image, image_name(0));
        assert!(human(&row).ends_with(" filesystem-image declared=init"));
        assert!(json(&row).contains(r#""image":"filesystem-image","image_index":4294967295"#));
        assert!(json(&row).contains(r#""declared_name":"init","incarnation":null,"binding":null"#));
    }

    #[test]
    fn older_records_and_non_canonical_labels() {
        // A record from a kernel without labels: tail zero, no declared name.
        let old = frame(include_str!("../../tests/fixtures/observation-process-v1.hex"));
        assert_eq!(row_of(&old, 3).unwrap().declared, None);
        // The label words alone change nothing else in the row.
        let labelled = frame(include_str!("../../tests/fixtures/observation-process-v1-label.hex"));
        let mut cleared = labelled;
        cleared[15 * 8..20 * 8].fill(0);
        let (a, b) = (row_of(&labelled, 4).unwrap(), row_of(&cleared, 4).unwrap());
        assert_eq!((a.pid, a.ppid, a.state, a.image_index), (b.pid, b.ppid, b.state, b.image_index));
        for (at, value) in [(15 * 8, 33u8), (16 * 8 + 4, b'x'), (16 * 8 + 1, b'/'), (16 * 8 + 1, b'\n')] {
            let mut bad = labelled;
            bad[at] = value;
            assert!(row_of(&bad, 4).is_none(), "byte {at}={value:#x} accepted");
        }
        let mut stray = cleared;
        stray[17 * 8] = 1;
        assert!(row_of(&stray, 4).is_none(), "nonzero padding without a length accepted");
    }

    /// Shared kernel vector: a terminating bound member, incarnation 61, of
    /// the account rooted at pid 40, incarnation 55.
    #[test]
    fn a_row_carries_its_incarnation_and_bound_root() {
        let record = frame(include_str!("../../tests/fixtures/observation-process-v1-binding.hex"));
        let row = row_of(&record, 3).unwrap();
        assert_eq!((row.pid, row.state, row.incarnation, row.bound_root), (47, "terminating", Some(61), Some(Some((40, 55)))));
        assert!(human(&row).ends_with(" boot-worker incarnation=61 bound-root=40 bound-root-incarnation=55"));
        assert!(json(&row).ends_with(r#""incarnation":61,"binding":"bound","bound_root_pid":40,"bound_root_incarnation":55}"#));
        // An unbound row: the incarnation, no root.
        let mut unbound = record;
        unbound[21 * 8..23 * 8].fill(0);
        let row = row_of(&unbound, 3).unwrap();
        assert_eq!((row.incarnation, row.bound_root), (Some(61), Some(None)));
        assert!(human(&row).ends_with(" boot-worker incarnation=61"));
        assert!(json(&row).ends_with(r#""incarnation":61,"binding":"unbound","bound_root_pid":null,"bound_root_incarnation":null}"#));
        // An older kernel: no incarnation, binding unknown (null), not "unbound".
        let old = frame(include_str!("../../tests/fixtures/observation-process-v1.hex"));
        let row = row_of(&old, 3).unwrap();
        assert_eq!((row.incarnation, row.bound_root), (None, None));
        assert!(json(&row).ends_with(r#""incarnation":null,"binding":null,"bound_root_pid":null,"bound_root_incarnation":null}"#));
        assert!(!human(&row).contains("incarnation"));
        // Non-canonical identity words are a malformed row, never a guess.
        for (at, value) in [(21, 0u64), (22, 0), (20, 0)] {
            let mut bad = record;
            bad[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
            assert!(row_of(&bad, 3).is_none(), "word {at}={value} accepted");
        }
    }

    #[test]
    fn human_rows_keep_their_format() {
        assert_eq!(human(&sample()), "   47     2 waiting   pipe             1 -   boot-worker");
        let mut row = sample();
        row.image = "filesystem-image".into(); row.exit = Some(7);
        assert_eq!(human(&row), "   47     2 waiting   pipe             1 -   filesystem-image\n      exit=7");
    }

    /// Drift check: with ABSD_PS_KERNEL_PROGRAM_RS naming the kernel's
    /// abi/src/program.rs, the table must equal its NAMES except at the listed
    /// compatibility aliases. Skips (with a message) when no path is given.
    #[test]
    fn catalog_matches_kernel_names() {
        let Ok(path) = std::env::var("ABSD_PS_KERNEL_PROGRAM_RS") else {
            eprintln!("catalog drift check SKIPPED: ABSD_PS_KERNEL_PROGRAM_RS not set");
            return;
        };
        let text = std::fs::read_to_string(&path).expect("kernel program.rs readable");
        let body = text.split("pub const NAMES: [&str;").nth(1).expect("NAMES present");
        let body = &body[body.find('[').unwrap() + 1..body.find("];").unwrap()];
        let names: Vec<&str> = body.split(',').map(|n| n.trim().trim_matches('"')).filter(|n| !n.is_empty()).collect();
        assert_eq!(names.len(), CATALOG.len(), "kernel catalog length changed");
        const ALIASES: [(usize, &str); 5] = [(0, "init"), (30, "boot-worker"), (32, "boot-reader"), (38, "file-server"), (44, "logd")];
        for (id, kernel) in names.iter().enumerate() {
            match ALIASES.iter().find(|(slot, _)| *slot == id) {
                Some((_, alias)) => assert_eq!(image_name(id as u64), *alias),
                None => assert_eq!(image_name(id as u64), *kernel, "slot {id} drifted"),
            }
            if !ALIASES.iter().any(|(slot, _)| *slot == id) { assert_eq!(CATALOG[id], *kernel); }
        }
    }

    #[test]
    fn catalog_names_keep_old_spellings_and_fill_the_rest() {
        assert_eq!(CATALOG.len(), 46);
        for (id, name) in [(0, "init"), (30, "boot-worker"), (32, "boot-reader"), (38, "file-server"), (44, "logd"), (17, "shell"), (33, "owner-1"), (43, "smp-user")] {
            assert_eq!(image_name(id), name);
        }
        assert_eq!(image_name(45), "maintenance-inspector");
        assert_eq!(image_name(46), "embedded:46");
        assert_eq!(image_name(0xffff_ffff), "filesystem-image");
        assert_eq!(image_name(u64::MAX), "embedded:18446744073709551615");
    }
}
