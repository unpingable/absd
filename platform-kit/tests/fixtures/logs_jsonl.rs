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
}
