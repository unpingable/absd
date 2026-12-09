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
    exit: Option<i64>,
    fault_vector: Option<u64>,
}

fn row_of(record: &[u8; obs::BYTES], slot: u64) -> Row {
    let image_index = word(record, 6);
    Row {
        slot, pid: word(record, 4), ppid: word(record, 5),
        state: obs::state(word(record, 7)),
        wait: obs::wait(word(record, 8)),
        handles: word(record, 9),
        cpu: match word(record, 12) { u64::MAX => None, cpu => Some(cpu) },
        image_index,
        image: image_name(image_index),
        exit: (word(record, 7) == 5).then(|| word(record, 10) as i64),
        fault_vector: (word(record, 7) == 6).then(|| word(record, 11)),
    }
}

fn human(row: &Row) -> String {
    let cpu = row.cpu.map_or("-".to_string(), |cpu| cpu.to_string());
    let mut line = format!("{:5} {:5} {:9} {:10} {:7} {:3} {}", row.pid, row.ppid, row.state, row.wait, row.handles, cpu, row.image);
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

/// One JSONL object; every field is from the kernel record.
fn json(row: &Row) -> String {
    format!(
        "{{\"v\":1,\"snapshot\":\"per-slot\",\"slot\":{},\"pid\":{},\"ppid\":{},\"state\":{},\"wait\":{},\"handles\":{},\"cpu\":{},\"image\":{},\"image_index\":{},\"exit\":{},\"fault_vector\":{}}}",
        row.slot, row.pid, row.ppid, json_known(row.state), json_known(row.wait), row.handles,
        json_opt(row.cpu), json_string(&row.image), row.image_index,
        json_opt(row.exit), json_opt(row.fault_vector),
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
                let row = row_of(&record, slot as u64);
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
              image_index: 30, image: "boot-worker".into(), exit: None, fault_vector: None }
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
            r#"{"v":1,"snapshot":"per-slot","slot":3,"pid":47,"ppid":2,"state":"waiting","wait":"pipe","handles":1,"cpu":null,"image":"boot-worker","image_index":30,"exit":null,"fault_vector":null}"#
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
