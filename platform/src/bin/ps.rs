#![feature(restricted_std)]
//! Boot-scoped kernel process snapshots, independent of FSD and SSH.
//! Every column is kernel-observed. The kernel record carries no image path,
//! so a filesystem image is not named (docs: INVESTIGATION.md).
use absd_runtime::observation as obs;

#[path = "../process_rows.rs"]
#[allow(dead_code)] // top also consumes the sampled clock and boot fields.
mod process_rows;
use process_rows::{Row, Snapshot, human_accounted};
#[cfg(test)]
use process_rows::{CATALOG, human, image_name, row_of};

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
fn json(row: &Row, atomic: bool) -> String {
    let binding = match row.bound_root {
        None => "null",
        Some(None) => "\"unbound\"",
        Some(Some(_)) => "\"bound\"",
    };
    let root = row.bound_root.flatten();
    let mut out = format!(
        "{{\"v\":{},\"snapshot\":\"{}\",\"slot\":{},\"pid\":{},\"ppid\":{},\"state\":{},\"wait\":{},\"handles\":{},\"cpu\":{},\"image\":{},\"image_index\":{},\"exit\":{},\"fault_vector\":{},\"declared_name\":{},\"incarnation\":{},\"binding\":{},\"bound_root_pid\":{},\"bound_root_incarnation\":{}}}",
        if row.accounting_memory.is_some() { 2 } else { 1 },
        if atomic { "atomic" } else { "per-slot" },
        row.slot,
        row.pid,
        row.ppid,
        json_known(row.state),
        json_known(row.wait),
        row.handles,
        json_opt(row.cpu),
        json_string(&row.image),
        row.image_index,
        json_opt(row.exit),
        json_opt(row.fault_vector),
        row.declared
            .as_deref()
            .map_or("null".to_string(), json_string),
        json_opt(row.incarnation),
        binding,
        json_opt(root.map(|(pid, _)| pid)),
        json_opt(root.map(|(_, incarnation)| incarnation)),
    );
    if atomic {
        out.pop();
        out.push_str(&format!(
            ",\"cpu_ms\":{},\"resident_bytes\":{}}}",
            json_opt(row.cpu_ms),
            json_opt(row.resident_bytes)
        ));
    }
    if let Some(memory) = row.accounting_memory {
        out.pop();
        out.push_str(&format!(
            ",\"allocated_bytes\":{},\"shared_bytes\":{},\"charged_bytes\":{}}}",
            json_opt(memory.allocated),
            json_opt(memory.shared),
            json_opt(memory.charged),
        ));
    }
    out
}

fn with_boot(mut object: String, boot: Option<&str>) -> String {
    let boot = boot.map_or_else(|| "null".into(), json_string);
    object.pop();
    object.push_str(&format!(",\"boot\":{boot}}}"));
    object
}

fn obligation_json(row: obs::Obligation) -> String {
    let (payer, root, slot, issue) = match row.payer {
        obs::Payer::FsdAccount { root_pid, slot, issue } =>
            ("fsd-account", Some(root_pid), Some(slot), Some(issue)),
        obs::Payer::KernelDevice => ("kernel-device", None, None, None),
    };
    format!(
        "{{\"v\":2,\"kind\":\"obligation\",\"pid\":{},\"incarnation\":{},\"issue\":{},\"payer\":\"{payer}\",\"payer_root_pid\":{},\"payer_slot\":{},\"payer_issue\":{},\"lease_slot\":{},\"blocker\":{}}}",
        row.pid, row.incarnation, row.issue, json_opt(root), json_opt(slot), json_opt(issue),
        json_opt(row.lease_slot), row.blocker,
    )
}

fn selection(key: &str) -> Option<obs::Incarnation> {
    let (boot, number) = key.split_once(':')?;
    if boot.len() != 32 || !boot.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let number = number.parse().ok().filter(|&number| number != 0)?;
    let boot = core::array::from_fn(|i| u8::from_str_radix(&boot[i * 2..i * 2 + 2], 16).unwrap());
    Some(obs::Incarnation { boot, number })
}

fn init_status() {
    let status = absd_runtime::observation::init_status(absd_runtime::diagnostics_handle())
        .unwrap_or_else(|error| {
            eprintln!("ps: init status n/a (code={error})");
            std::process::exit(1);
        });
    let boot: String = status
        .boot
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    println!(
        "init custody boot={boot} reported_tick={} sampled_tick={}",
        status.reported_tick, status.sampled_tick
    );
    for (name, row) in [
        #[cfg(feature = "no-ssh")]
        ("served", status.sshd),
        #[cfg(not(feature = "no-ssh"))]
        ("sshd", status.sshd),
        ("fsd", status.fsd),
        ("logd", status.logd),
    ] {
        print!("service={name} state={}", row.state_name());
        if row.pid != 0 {
            print!(" pid={} incarnation={}", row.pid, row.incarnation);
        }
        if row.generation != 0 {
            print!(" generation={}", row.generation);
        }
        println!();
    }
}

fn main() {
    absd_runtime::link_anchor();
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if arguments == ["--init-status"] {
        init_status();
        return;
    }
    let (as_json, selected) = match arguments.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["-A"] => (false, None),
        ["-A", "--json"] | ["--json", "-A"] => (true, None),
        ["--incarnation", key] => {
            let Some(id) = selection(key) else {
                eprintln!("ps: an incarnation key is 32 hexadecimal boot digits, ':' and a nonzero number");
                std::process::exit(2);
            };
            (false, Some(id))
        }
        _ => {
            eprintln!("usage: ps [-A [--json]] | ps --init-status | ps --incarnation BOOT:NUMBER");
            std::process::exit(2);
        }
    };
    let snapshot = Snapshot::query(absd_runtime::diagnostics_handle(), selected).unwrap_or_else(|error| {
        eprintln!("ps: {error}");
        std::process::exit(1);
    });
    let boot = snapshot.boot.map(|id| {
        id.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    });
    if !as_json {
        println!("{}", process_rows::HEADER);
    }
    for row in &snapshot.rows {
        println!(
            "{}",
            if as_json {
                let object = json(row, snapshot.atomic);
                if row.accounting_memory.is_some() {
                    with_boot(object, boot.as_deref())
                } else {
                    object
                }
            } else {
                human_accounted(row)
            }
        );
    }
    for &row in &snapshot.obligations {
        println!("{}", if as_json {
            with_boot(obligation_json(row), boot.as_deref())
        } else {
            process_rows::human_obligation(row)
        });
    }
    if !as_json {
        if selected.is_some() && snapshot.rows.is_empty() && snapshot.obligations.is_empty() {
            println!("No visible process or covered obligations for this incarnation.");
        }
        if let Some(boot) = boot {
            println!("boot={boot}");
        }
        println!("{}", process_rows::load_line(snapshot.load_milli));
        let scope = if snapshot.atomic {
            "Atomic process snapshot."
        } else {
            "Snapshots are per row."
        };
        if snapshot.boot.is_some() {
            println!("{scope} Incarnation identity is scoped to this boot.");
        } else {
            println!("{scope} PID identity is scoped to this boot.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Row {
        Row { slot: 3, cpu_ticks: None, cpu_ms: None, resident_bytes: None, accounting_memory: None, pid: 47, ppid: 2, state: "waiting", wait: "pipe", handles: 1, cpu: None,
              image_index: 30, image: "boot-worker".into(), declared: None, exit: None, fault_vector: None,
              incarnation: None, bound_root: None }
    }
    #[test]
    fn json_unknown_codes_are_null_and_human_text_is_unchanged() {
        let mut row = sample();
        row.state = obs::state(99);
        row.wait = obs::wait(99);
        assert!(json(&row, false).contains(r#""state":null,"wait":null"#));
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
            json(&sample(), false),
            r#"{"v":1,"snapshot":"per-slot","slot":3,"pid":47,"ppid":2,"state":"waiting","wait":"pipe","handles":1,"cpu":null,"image":"boot-worker","image_index":30,"exit":null,"fault_vector":null,"declared_name":null,"incarnation":null,"binding":null,"bound_root_pid":null,"bound_root_incarnation":null}"#
        );
    }

    #[test]
    fn json_row_carries_cpu_exit_and_fault() {
        let mut row = sample();
        row.cpu = Some(1); row.exit = Some(-1); row.fault_vector = Some(14);
        let text = json(&row, false);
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
        assert!(json(&row, false).contains(r#""image":"filesystem-image","image_index":4294967295"#));
        assert!(json(&row, false).contains(r#""declared_name":"init","incarnation":null,"binding":null"#));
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
        assert!(json(&row, false).ends_with(r#""incarnation":61,"binding":"bound","bound_root_pid":40,"bound_root_incarnation":55}"#));
        // An unbound row: the incarnation, no root.
        let mut unbound = record;
        unbound[21 * 8..23 * 8].fill(0);
        let row = row_of(&unbound, 3).unwrap();
        assert_eq!((row.incarnation, row.bound_root), (Some(61), Some(None)));
        assert!(human(&row).ends_with(" boot-worker incarnation=61"));
        assert!(json(&row, false).ends_with(r#""incarnation":61,"binding":"unbound","bound_root_pid":null,"bound_root_incarnation":null}"#));
        // An older kernel: no incarnation, binding unknown (null), not "unbound".
        let old = frame(include_str!("../../tests/fixtures/observation-process-v1.hex"));
        let row = row_of(&old, 3).unwrap();
        assert_eq!((row.incarnation, row.bound_root), (None, None));
        assert!(json(&row, false).ends_with(r#""incarnation":null,"binding":null,"bound_root_pid":null,"bound_root_incarnation":null}"#));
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
        assert_eq!(CATALOG.len(), 47);
        for (id, name) in [(0, "init"), (30, "boot-worker"), (32, "boot-reader"), (38, "file-server"), (44, "logd"), (17, "shell"), (33, "owner-1"), (43, "smp-user")] {
            assert_eq!(image_name(id), name);
        }
        assert_eq!(image_name(45), "maintenance-inspector");
        assert_eq!(image_name(46), "ssh-transport");
        assert_eq!(image_name(47), "embedded:47");
        assert_eq!(image_name(0xffff_ffff), "filesystem-image");
        assert_eq!(image_name(u64::MAX), "embedded:18446744073709551615");
    }
}
