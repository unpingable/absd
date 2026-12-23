//! Presentation only. Enrollment and lifecycle actions consume the original
//! service protocol directly. Status formatting never sends a second request.
use super::{Host, Shell};
use std::collections::BTreeMap;
use std::io::Write;

fn render(text: &str, json: bool) -> Option<String> {
    let mut rows = Vec::new();
    let mut processes = Vec::new();
    for line in text.lines() {
        let process = line.starts_with("process ");
        let mut fields = BTreeMap::new();
        for word in line.split_ascii_whitespace().skip(usize::from(process)) {
            let (key, value) = word.split_once('=')?;
            if key.is_empty()
                || value.is_empty()
                || !word
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
                || fields.insert(key, value).is_some()
            {
                return None;
            }
        }
        if !process {
            fields.get("service")?;
            fields.get("state")?;
        }
        if json {
            let pairs = fields
                .iter()
                .map(|(k, v)| format!(r#""{k}":"{v}""#))
                .collect::<Vec<_>>();
            let target = if process { &mut processes } else { &mut rows };
            target.push(format!("{{{}}}", pairs.join(",")));
        } else if process {
            let mut row = format!(
                "Process: {}",
                fields.get("state").copied().unwrap_or("unknown")
            );
            for (key, label) in [
                ("custody", "Custody"),
                ("reason", "Reason"),
                ("supervisory", "Supervision"),
            ] {
                if let Some(value) = fields.get(key) {
                    row.push_str(&format!("\n  {label:<13}{value}"));
                }
            }
            rows.push(row);
        } else {
            let name = fields["service"];
            let state = fields["state"];
            let mut row = format!("{name}: {state}");
            if let Some(enabled) = fields.get("enabled") {
                row.push_str("\n  Enabled      ");
                row.push_str(match *enabled {
                    "true" => "yes",
                    "false" => "no",
                    _ => "unknown",
                });
            }
            for (key, label) in [
                ("control", "Control"),
                ("custody", "Custody"),
                ("settlement", "Settlement"),
            ] {
                if let Some(value) = fields.get(key) {
                    row.push_str(&format!("\n  {label:<13}{value}"));
                }
            }
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(if json {
        format!(
            r#"{{"v":1,"services":[{}],"processes":[{}]}}"#,
            rows.join(","),
            processes.join(",")
        )
    } else {
        rows.join("\n\n")
    })
}

impl<H: Host> Shell<H> {
    pub(super) fn service_command(
        &mut self,
        args: &[String],
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        if args.first().map(String::as_str) != Some("status") {
            return self.service(args, out, err);
        }
        let option = args.get(1).map(String::as_str);
        let json = option == Some("--json");
        let verbose = matches!(option, Some("-v" | "--verbose"));
        let mut request = args.to_vec();
        if json || verbose {
            request.remove(1);
        }
        if verbose
            || (!json
                && (self.host.terminal_size().is_none()
                    || !matches!(
                        self.output_context[0].as_ref(),
                        super::Destination::Parent(0)
                    )))
        {
            return self.service(&request, out, err);
        }
        let mut bytes = Vec::new();
        let rc = self.service(&request, &mut bytes, err);
        if rc != 0 {
            return rc;
        }
        match std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| render(s, json))
        {
            Some(text) => super::write_line(out, err, &text),
            None => {
                let _ = writeln!(
                    err,
                    "svc: could not read status. Use svc status --verbose to see the original reply."
                );
                1
            }
        }
    }
}

#[test]
fn shows_status_without_losing_unknown_custody_or_inventing_enablement() {
    let reply = "service=logd state=unknown custody=unconfirmed\nservice=fsd state=running pid=2 control=essential\n";
    assert_eq!(
        render(reply, false).unwrap(),
        "logd: unknown\n  Custody      unconfirmed\n\nfsd: running\n  Control      essential"
    );
    assert!(render(reply, true).unwrap().contains(r#""pid":"2""#));
    assert!(render("service=x state=running state=offline", true).is_none());
    assert!(render("service=x state=\"running\"", true).is_none());
}

#[test]
fn init_processes_are_separate() {
    for process in [
        "process pid=4 parent=init program=3 state=running custody=reap-only supervisory=none reason=no_kill_handle",
        "process custody=unknown reason=observation_unavailable code=4",
    ] {
        let input = format!("service=fsd state=running\n{process}\n");
        let display = render(&input, false).unwrap();
        assert!(display.contains("\n\nProcess: ") && display.contains("  Custody"));
        assert!(display.lines().all(|row| row.len() <= 40));
        assert!(!display.contains("pid="));
        assert!(render(&input, true).unwrap().contains(r#""processes":[{"#));
    }
}
