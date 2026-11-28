#[cfg(test)]
#[allow(dead_code)]
#[path = "kernel_log_wire.rs"]
mod kernel_log_wire;
#[cfg(test)]
mod jsonl_tests {
    use super::*;
    use serde_json::{Value, json};

    fn options(args: &[&str]) -> Options {
        parse(args.iter().map(|s| s.to_string())).unwrap()
    }
    fn sample() -> Record {
        Record {
            boot: *b"0123456789abcdef0123456789abcdef",
            sequence: 9,
            ticks: 123,
            severity: 3,
            source: "service.sshd".into(),
            kernel_sequence: None,
            flags: 16,
            message: "pid=7 stream=stderr damaged".into(),
        }
    }
    fn retained(data: &[u8], args: &[&str]) -> Vec<u8> {
        let o = options(args);
        let temp = std::env::temp_dir().join(format!(
            "absd-jsonl-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&temp).unwrap();
        std::fs::write(temp.join("current"), data).unwrap();
        let mut out = Vec::new();
        let result = run_retained(o, &temp, &temp.join("health"), &mut out);
        std::fs::remove_dir_all(&temp).unwrap();
        result.unwrap();
        out
    }
    fn rows(out: &[u8]) -> Vec<Value> {
        std::str::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
    // Run the real retained reader in a child so stderr is tested at its
    // consumer boundary without changing the production notice plumbing.
    #[test]
    fn retained_gap_child() {
        let Some(root) = std::env::var_os("ABSD_LOGS_GAP_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let args: Vec<String> =
            serde_json::from_str(&std::env::var("ABSD_LOGS_GAP_ARGS").unwrap()).unwrap();
        run_retained(
            parse(args.into_iter()).unwrap(),
            &root,
            &root.join("health"),
            &mut io::stdout(),
        )
        .unwrap();
    }
    fn gap_view(records: &[Record], args: &[&str]) -> (String, String) {
        let root = std::env::temp_dir().join(format!(
            "absd-gap-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&root).unwrap();
        let data: Vec<u8> = records.iter().flat_map(Record::encode).collect();
        std::fs::write(root.join("current"), data).unwrap();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "jsonl_tests::retained_gap_child", "--nocapture"])
            .env("ABSD_LOGS_GAP_ROOT", &root)
            .env("ABSD_LOGS_GAP_ARGS", serde_json::to_string(args).unwrap())
            .output()
            .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let out = String::from_utf8(result.stdout).unwrap();
        let notices = String::from_utf8(result.stderr).unwrap();
        assert!(result.status.success(), "{out}\n{notices}");
        assert!(out.contains("test result: ok. 1 passed; 0 failed"), "{out}");
        (out, notices)
    }
    fn gap_record(sequence: u64, hidden: bool) -> Record {
        let mut record = sample();
        record.sequence = sequence;
        record.ticks = sequence;
        record.source = if hidden {
            "service.private"
        } else {
            "service.sshd"
        }
        .into();
        record.severity = if hidden { 6 } else { 3 };
        record.message = if hidden {
            "private-content"
        } else {
            "visible-content"
        }
        .into();
        record
    }
    #[test]
    fn retained_gap_at_boot_start_is_reported() {
        for args in [vec![], vec!["--jsonl"], vec!["--export"]] {
            let (out, notices) = gap_view(&[gap_record(4, false)], &args);
            assert!(out.contains("visible-content"), "{out}");
            assert!(
                notices.contains("retained sequence gap 1..3"),
                "{notices:?}"
            );
        }
        let mut other = gap_record(2, false);
        other.boot = *b"fedcba9876543210fedcba9876543210";
        let records = [gap_record(4, false), other];
        let (_, notices) = gap_view(&records, &["-b", "all"]);
        assert_eq!(notices.matches("retained sequence gap").count(), 2);
        assert!(notices.contains("gap 1..1"), "{notices}");
        let (_, notices) = gap_view(&records, &["-b", "-1"]);
        assert_eq!(notices.matches("retained sequence gap").count(), 1);
        assert!(notices.contains("gap 1..3"), "{notices}");
        complete_history_controls();
    }
    #[test]
    fn retained_gap_survives_source_filter() {
        filtered_gap(&["-u", "sshd"]);
    }
    #[test]
    fn retained_gap_survives_priority_filter() {
        filtered_gap(&["-p", "3"]);
    }
    fn filtered_gap(args: &[&str]) {
        for records in [
            vec![
                gap_record(1, false),
                gap_record(3, true),
                gap_record(4, false),
            ],
            vec![gap_record(1, true), gap_record(3, true)],
        ] {
            let (out, notices) = gap_view(&records, args);
            assert!(
                notices.contains("retained sequence gap 2..2"),
                "{notices:?}"
            );
            for hidden in ["service.private", "private-content"] {
                assert!(!out.contains(hidden), "{out}");
                assert!(!notices.contains(hidden), "{notices}");
            }
        }
        complete_history_controls();
    }
    fn complete_history_controls() {
        let complete = [
            gap_record(1, false),
            gap_record(2, true),
            gap_record(3, false),
        ];
        for args in [
            vec![],
            vec!["-u", "sshd"],
            vec!["-p", "3"],
            vec!["-n", "1"],
            vec!["--since", "3"],
            vec!["--after", "2"],
        ] {
            let (_, notices) = gap_view(&complete, &args);
            assert!(notices.is_empty(), "{args:?}: {notices}");
        }
        assert!(
            gap_view(&[gap_record(4, false)], &["--after", "3"])
                .1
                .is_empty()
        );
        let mut other = gap_record(1, false);
        other.boot = *b"fedcba9876543210fedcba9876543210";
        assert!(
            gap_view(&[complete[0].clone(), other], &["-b", "all"])
                .1
                .is_empty()
        );
    }
    #[test]
    fn jsonl_escaping_round_trips_controls_quotes_slashes_and_unicode() {
        let text = "\0\u{1}\u{1b}\u{1f}\u{7f}\n\r\t\u{8}\u{c}\"\\ café 水 🙂";
        let mut record = sample();
        record.message = absd_fsd::journal::escape_text(text.as_bytes());
        let out = retained(&record.encode(), &["--jsonl"]);
        assert_eq!(rows(&out)[0]["message"], text);
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 1);
        let line = std::str::from_utf8(&out).unwrap();
        assert!(
            line.contains(r#""message":"\u0000\u0001\u001b\u001f\u007f\n\r\t\b\f\"\\ café 水 🙂""#),
            "{line}"
        );
    }
    #[test]
    fn jsonl_real_fields_and_damaged_flags_survive_selection_and_export() {
        let record = sample();
        let out = retained(&record.encode(), &["--jsonl", "-u", "sshd", "-n", "1"]);
        assert_eq!(
            rows(&out),
            vec![json!({
                "v": 1, "valid": true, "boot": "0123456789abcdef0123456789abcdef",
                "sequence": 9, "ticks": 123, "source": "service.sshd", "severity": 3,
                "kernel_sequence": null, "flags": 16, "message": "pid=7 stream=stderr damaged",
                "message_escaped": "pid=7 stream=stderr damaged"
            })]
        );
        assert_eq!(
            out,
            retained(&record.encode(), &["--export", "--jsonl", "-n", "0"])
        );
        assert!(retained(&record.encode(), &["--jsonl", "-u", "fsd"]).is_empty());
        assert!(retained(&record.encode(), &["--jsonl", "-p", "2"]).is_empty());
        assert!(retained(&record.encode(), &["--jsonl", "--since", "124"]).is_empty());
        assert!(retained(&record.encode(), &["--jsonl", "--after", "9"]).is_empty());
    }
    #[test]
    fn jsonl_invalid_record_and_partial_tail_are_visible_even_with_filters() {
        let raw = b"not J1 \xff\"\\\x1b\nJ1 partial";
        let out = retained(raw, &["--jsonl", "-u", "sshd", "-n", "0"]);
        let got = rows(&out);
        assert_eq!(got.len(), 2);
        for row in &got {
            assert_eq!(row["v"], 1);
            assert_eq!(row["valid"], false);
            for key in [
                "boot",
                "sequence",
                "ticks",
                "source",
                "severity",
                "kernel_sequence",
                "flags",
                "message",
                "message_escaped",
            ] {
                assert_eq!(row.get(key), Some(&Value::Null), "{key}");
            }
            assert_eq!(row["file"], "current");
        }
        assert_eq!(got[0]["error"], "invalid_record");
        assert_eq!(got[0]["offset"], 0);
        assert_eq!(got[0]["raw_escaped"], "not J1 \\xff\"\\x5c\\x1b\\x0a");
        assert_eq!(got[1]["error"], "partial_record");
        assert_eq!(got[1]["offset"], 12);
        assert_eq!(got[1]["raw_escaped"], "J1 partial");
    }
    #[test]
    fn jsonl_non_utf8_message_is_null_with_recoverable_bytes() {
        let mut record = sample();
        record.message = r"bad\xff\x00".into();
        let got = rows(&retained(&record.encode(), &["--jsonl"]));
        assert_eq!(got[0]["valid"], true);
        assert_eq!(got[0]["message"], Value::Null);
        assert_eq!(got[0]["message_escaped"], r"bad\xff\x00");
    }
    #[test]
    fn jsonl_empty_log_and_zero_selected_records_emit_no_objects() {
        assert!(retained(b"", &["--jsonl"]).is_empty());
        assert!(retained(&sample().encode(), &["--jsonl", "-n", "0"]).is_empty());
    }
    #[test]
    fn jsonl_summaries_and_raw_file_are_refused_before_acquisition() {
        for flag in ["--health", "--list-boots", "--sources", "--raw-file"] {
            let mut args = vec!["--jsonl", flag];
            if flag == "--raw-file" {
                args.push("unused");
            }
            let error = parse(args.into_iter().map(str::to_string)).err().unwrap();
            assert!(error.contains("--jsonl cannot be combined"), "{error}");
        }
    }
    #[test]
    fn jsonl_volatile_recent_export_and_follow_share_the_record_formatter() {
        for args in [
            vec!["--volatile", "--jsonl", "-n", "1"],
            vec!["--volatile", "--jsonl", "--export"],
            vec!["--volatile", "--jsonl", "-n", "1", "-f"],
        ] {
            let o = options(&args);
            let mut n = 0;
            let mut out = Vec::new();
            let mut notices = Vec::new();
            let result = volatile_view(
                sample().boot,
                || {
                    n += 1;
                    if n > 3 {
                        return Err(io::Error::other("end fixture"));
                    }
                    let mut record = sample();
                    record.sequence = n;
                    record.ticks = 0;
                    record.source = "unknown".into();
                    Ok(ViewRead {
                        record: Some(record),
                        next: n + 1,
                        oldest: 1,
                        end: 3,
                        lost: 0,
                        producer_dropped: 0,
                    })
                },
                || {},
                &o,
                &mut out,
                &mut notices,
            );
            if o.follow {
                assert!(result.unwrap_err().to_string().contains("end fixture"));
            } else {
                result.unwrap();
            }
            let got = rows(&out);
            let expected: Vec<u64> = if o.follow {
                vec![2, 3]
            } else if o.export {
                vec![1, 2]
            } else {
                vec![2]
            };
            assert_eq!(
                got.iter()
                    .map(|r| r["sequence"].as_u64().unwrap())
                    .collect::<Vec<_>>(),
                expected
            );
            for row in got {
                assert_eq!(row["v"], 1);
                assert_eq!(row["ticks"], Value::Null);
                assert_eq!(row["source"], Value::Null);
                assert_eq!(row["flags"], 16);
            }
        }
    }
    // Every read reports its own ring state. The view fixes its initial window from
    // the first read's end, so a later end or drop count can only be the entry's own.
    fn ring_end_of(n: u64) -> u64 {
        1000 + n * 10
    }
    fn dropped_of(n: u64) -> u64 {
        n * 7
    }
    fn volatile_output(args: &[&str], reads: u64, end_first: u64) -> Vec<u8> {
        let o = options(args);
        let mut n = 0;
        let mut out = Vec::new();
        let mut notices = Vec::new();
        let result = volatile_view(
            sample().boot,
            || {
                n += 1;
                if n > reads {
                    return Err(io::Error::other("end fixture"));
                }
                let mut record = sample();
                record.sequence = n;
                record.kernel_sequence = Some(n);
                Ok(ViewRead {
                    record: Some(record),
                    next: n + 1,
                    oldest: 1,
                    end: if n == 1 { end_first } else { ring_end_of(n) },
                    lost: 0,
                    producer_dropped: dropped_of(n),
                })
            },
            || {},
            &o,
            &mut out,
            &mut notices,
        );
        if o.follow {
            assert!(result.unwrap_err().to_string().contains("end fixture"));
        } else {
            result.unwrap();
        }
        out
    }
    #[test]
    fn volatile_entries_carry_the_ring_state_of_their_own_read() {
        // The recent view prints entries after later reads have happened.
        for (args, expected) in [
            (vec!["--volatile", "--jsonl", "-n", "2"], vec![3, 4]),
            (vec!["--volatile", "--jsonl", "--export"], vec![1, 2, 3, 4]),
            (vec!["--volatile", "--jsonl", "-n", "2", "-f"], vec![3, 4, 5, 6]),
        ] {
            let got = rows(&volatile_output(&args, 6, 5));
            let sequences: Vec<u64> = got.iter().map(|r| r["sequence"].as_u64().unwrap()).collect();
            assert_eq!(sequences, expected, "{args:?}");
            for row in got {
                let n = row["sequence"].as_u64().unwrap();
                let end = if n == 1 { 5 } else { ring_end_of(n) };
                assert_eq!(row["ring_end"], end, "{args:?}");
                assert_eq!(row["producer_dropped"], dropped_of(n), "{args:?}");
            }
        }
    }
    #[test]
    fn volatile_members_are_appended_after_the_unchanged_record_object() {
        let mut record = sample();
        record.sequence = 1;
        record.kernel_sequence = Some(1);
        let out = volatile_output(&["--volatile", "--jsonl", "--export"], 1, 2);
        let line = std::str::from_utf8(&out).unwrap();
        let shared = json_record(&record, true);
        let shared = shared.strip_suffix("}\n").unwrap();
        assert_eq!(line, format!("{shared},\"ring_end\":2,\"producer_dropped\":7}}\n"));
    }
    #[test]
    fn volatile_text_and_retained_objects_do_not_gain_the_members() {
        let mut record = sample();
        record.sequence = 1;
        record.kernel_sequence = Some(1);
        assert_eq!(volatile_output(&["--volatile", "--export"], 1, 2), record.encode());
        let retained = rows(&retained(&sample().encode(), &["--jsonl"]));
        assert!(retained[0].get("ring_end").is_none());
        assert!(retained[0].get("producer_dropped").is_none());
    }
    #[test]
    fn shared_kernel_frame_reaches_the_object_with_its_own_values() {
        use kernel_log_wire as wire;
        let hex = include_str!("kernel-log-v1.hex").trim();
        let mut frame = [0; wire::FRAME_BYTES];
        for (i, byte) in frame.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        // The shared vector as written, then with a drop total only that frame can supply.
        for dropped in [None, Some(0x0102_0304_0506u64)] {
            if let Some(value) = dropped {
                frame[40..48].copy_from_slice(&value.to_le_bytes());
            }
            let read = wire::decode(&frame).unwrap();
            let entry = read.record.unwrap();
            let boot = sample().boot;
            let mut pending = Some(ViewRead {
                record: Some(Record {
                    boot,
                    sequence: entry.sequence,
                    ticks: entry.ticks.unwrap_or(0),
                    severity: entry.severity,
                    source: String::from_utf8_lossy(entry.source()).into_owned(),
                    kernel_sequence: Some(entry.sequence),
                    flags: entry.flags as u64,
                    message: absd_fsd::journal::escape_text(entry.text()),
                }),
                next: read.next,
                oldest: read.oldest,
                end: read.end,
                lost: read.lost,
                producer_dropped: read.producer_dropped,
            });
            let (mut out, mut notices) = (Vec::new(), Vec::new());
            volatile_view(
                boot,
                || Ok(pending.take().unwrap()),
                || {},
                &options(&["--volatile", "--jsonl", "--export"]),
                &mut out,
                &mut notices,
            )
            .unwrap();
            let got = rows(&out);
            assert_eq!(got.len(), 1);
            assert_eq!(got[0]["sequence"], 1);
            assert_eq!(got[0]["message"], "x\ny");
            assert_eq!(got[0]["ring_end"], read.end);
            assert_eq!(got[0]["producer_dropped"], read.producer_dropped);
            assert_eq!(read.end, 2);
            assert_eq!(read.producer_dropped, dropped.unwrap_or(0));
        }
    }
}
