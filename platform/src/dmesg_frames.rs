//! `dmesg --frames`: the promised, lossless kernel-log export
//! (absd-klog-frames version 1, specified in dmesg(1) and
//! docs/KLOG-FRAMES.md). One JSON object per line. Every committed record a
//! reader could not deliver is named by an explicit `gap`, and every producer
//! contention drop by a `drop`, so silence always means nothing was lost.
use std::fmt::Write;

pub const FORMAT: &str = "absd-klog-frames";
pub const VERSION: u32 = 1;
/// Flag bits in wire order, with their names in the export.
pub const FLAG_NAMES: [(u32, &str); 5] = [
    (1, "truncated"),
    (2, "partial"),
    (4, "emergency"),
    (8, "inferred"),
    (16, "damaged"),
];
pub const LEVELS: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warn", "notice", "info", "debug",
];

/// One JSON string whose code points are exactly the bytes, U+0000..U+00FF,
/// one per byte. `"` and `\` are escaped, printable ASCII is literal and every
/// other byte is `\u00XX`, so the line is ASCII and has no raw controls. A
/// consumer recovers the bytes exactly by encoding the decoded string as
/// ISO-8859-1 (Python: `json.loads(line)["text"].encode("latin-1")`).
pub fn bytes_json(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b' '..=b'~' => out.push(b as char),
            _ => {
                let _ = write!(out, "\\u{:04x}", b);
            }
        }
    }
    out.push('"');
    out
}

fn opt(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |n| n.to_string())
}

/// The fields of one kernel read the export depends on (wire frame v1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Observed<'a> {
    pub record: Option<Entry<'a>>,
    pub next: u64,
    pub oldest: u64,
    pub end: u64,
    pub lost: u64,
    pub producer_dropped: u64,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry<'a> {
    pub sequence: u64,
    pub ticks: Option<u64>,
    pub severity: u8,
    pub flags: u32,
    pub source: &'a [u8],
    pub text: &'a [u8],
}

pub fn header(boot: Option<&str>, follow: bool, since: u64, dropped_total: Option<u64>) -> String {
    format!(
        "{{\"type\":\"header\",\"format\":\"{FORMAT}\",\"version\":{VERSION},\"boot\":{},\"mode\":\"{}\",\"since\":{since},\"dropped_total\":{}}}",
        boot.map_or_else(|| "null".into(), |b| format!("\"{b}\"")),
        if follow { "follow" } else { "snapshot" },
        opt(dropped_total)
    )
}

pub fn entry(e: &Entry, dropped: u64) -> String {
    let names: Vec<String> = FLAG_NAMES
        .iter()
        .filter(|(bit, _)| e.flags & bit != 0)
        .map(|(_, name)| format!("\"{name}\""))
        .collect();
    format!(
        "{{\"type\":\"entry\",\"seq\":{},\"ticks\":{},\"severity\":{},\"level\":\"{}\",\"flags\":{},\"flag_names\":[{}],\"source\":{},\"text\":{},\"dropped\":{dropped}}}",
        e.sequence,
        opt(e.ticks),
        e.severity,
        LEVELS[(e.severity as usize).min(7)],
        e.flags,
        names.join(","),
        bytes_json(e.source),
        bytes_json(e.text),
    )
}

/// Turns successive kernel reads into export lines. It derives every gap from
/// sequence arithmetic and checks the kernel's own `lost` count against it; a
/// disagreement, a repeated or backward sequence, or a falling drop counter
/// is a contradiction, never output.
pub struct Exporter {
    follow: bool,
    expected: u64,
    snapshot_end: Option<u64>,
    dropped: Option<u64>,
    seen_end: Option<u64>,
    caught_up: bool,
}
impl Exporter {
    /// `since` is the first sequence wanted; 0 and 1 both mean from boot.
    /// `dropped_total` is the drop total an earlier export of this boot
    /// already delivered: drops are then reported only past it, so a resumed
    /// export repeats no drop. None reports the whole counter as new.
    pub fn new(since: u64, follow: bool, dropped_total: Option<u64>) -> Self {
        Self {
            follow,
            expected: since.max(1),
            snapshot_end: None,
            dropped: dropped_total,
            seen_end: None,
            caught_up: false,
        }
    }
    /// The drop total delivered so far, with `next()` the resume point.
    pub fn dropped(&self) -> Option<u64> {
        self.dropped
    }
    /// The next sequence this export would deliver: the resume point.
    pub fn next(&self) -> u64 {
        self.expected
    }
    /// One read made with `cursor`. Returns its lines and whether a snapshot
    /// is complete. A follow export never completes.
    pub fn read(&mut self, cursor: u64, read: &Observed) -> Result<(Vec<String>, bool), String> {
        let mut lines = Vec::new();
        if cursor != 0 && cursor != self.expected {
            return Err(format!("read at {cursor}, expected {}", self.expected));
        }
        if read.end == 0 || read.oldest == 0 || read.oldest > read.end {
            return Err(format!("oldest={} end={}", read.oldest, read.end));
        }
        let boundary =
            *self
                .snapshot_end
                .get_or_insert(if self.follow { u64::MAX } else { read.end });
        if let Some(previous) = self.dropped {
            if read.producer_dropped < previous {
                return Err(format!(
                    "producer_dropped fell from {previous} to {}",
                    read.producer_dropped
                ));
            }
        }
        let new_drops = read.producer_dropped - self.dropped.unwrap_or(0);
        if new_drops != 0 {
            lines.push(format!(
                "{{\"type\":\"drop\",\"count\":{new_drops},\"total\":{},\"after_end\":{},\"by_end\":{}}}",
                read.producer_dropped,
                opt(self.seen_end),
                read.end
            ));
        }
        self.dropped = Some(read.producer_dropped);
        self.seen_end = Some(read.end);
        let mut done = false;
        match &read.record {
            Some(record) => {
                if record.sequence < self.expected {
                    return Err(format!(
                        "sequence {} repeats or precedes expected {}",
                        record.sequence, self.expected
                    ));
                }
                if read.next != record.sequence + 1 {
                    return Err(format!(
                        "next={} after sequence {}",
                        read.next, record.sequence
                    ));
                }
                let skipped = record.sequence - self.expected;
                // The kernel counts loss from a nonzero cursor; from cursor
                // zero it reports the overwritten prefix as `oldest` instead.
                let consistent = if cursor == 0 {
                    read.lost == 0 && record.sequence == read.oldest
                } else {
                    read.lost == skipped
                };
                if !consistent {
                    return Err(format!(
                        "kernel lost={} oldest={} but sequence {} follows expected {}",
                        read.lost, read.oldest, record.sequence, self.expected
                    ));
                }
                let last = record.sequence.min(boundary) - 1;
                if last >= self.expected {
                    lines.push(format!(
                        "{{\"type\":\"gap\",\"reason\":\"overwritten\",\"first\":{},\"last\":{last},\"count\":{}}}",
                        self.expected,
                        last - self.expected + 1
                    ));
                }
                if record.sequence >= boundary {
                    self.expected = boundary;
                    done = true;
                } else {
                    lines.push(entry(record, read.producer_dropped));
                    self.expected = record.sequence + 1;
                    self.caught_up = false;
                }
            }
            None => {
                if read.lost != 0
                    || self.expected < read.oldest
                    || read.next != read.end
                    || read.next != self.expected
                {
                    return Err(format!(
                        "empty read: lost={} oldest={} next={} end={} expected {}",
                        read.lost, read.oldest, read.next, read.end, self.expected
                    ));
                }
            }
        }
        if !self.follow && self.expected >= boundary {
            done = true;
        }
        if done {
            lines.push(format!(
                "{{\"type\":\"end\",\"next\":{},\"dropped\":{}}}",
                self.expected, read.producer_dropped
            ));
        } else if self.follow && read.next >= read.end && !self.caught_up {
            self.caught_up = true;
            lines.push(format!(
                "{{\"type\":\"caught_up\",\"next\":{},\"dropped\":{}}}",
                self.expected, read.producer_dropped
            ));
        }
        Ok((lines, done))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test-side JSON string decoder for this export's alphabet only.
    fn decode(json: &str) -> Vec<u8> {
        let inner = json.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
        let (mut out, mut chars) = (Vec::new(), inner.chars());
        while let Some(c) = chars.next() {
            if c != '\\' {
                assert!((' '..='~').contains(&c) && c != '"', "raw {c:?}");
                out.push(c as u8);
                continue;
            }
            match chars.next().unwrap() {
                '"' => out.push(b'"'),
                '\\' => out.push(b'\\'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let point = u32::from_str_radix(&hex, 16).unwrap();
                    assert!(point <= 0xff, "only one byte per code point");
                    out.push(point as u8);
                }
                other => panic!("escape {other:?} is not in the alphabet"),
            }
        }
        out
    }
    fn field<'a>(line: &'a str, name: &str) -> &'a str {
        let key = format!("\"{name}\":");
        let start = line.find(&key).unwrap() + key.len();
        let rest = &line[start..];
        if rest.starts_with('"') {
            let mut end = 1;
            let bytes = rest.as_bytes();
            while bytes[end] != b'"' {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            &rest[..=end]
        } else {
            &rest[..rest.find([',', '}']).unwrap()]
        }
    }
    fn number(line: &str, name: &str) -> u64 {
        field(line, name).parse().unwrap()
    }

    #[test]
    fn escaping_round_trips_every_byte_and_arbitrary_strings() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&bytes_json(&all)), all);
        let mut state = 0x9e3779b97f4a7c15u64;
        for len in 0..600 {
            let text: Vec<u8> = (0..len % 481)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            let json = bytes_json(&text);
            assert!(
                json.bytes().all(|b| (b' '..=b'~').contains(&b)),
                "ASCII, no controls"
            );
            assert_eq!(decode(&json), text);
        }
        assert_eq!(
            bytes_json(b"a\"b\\c\n\x7f\xff"),
            r#""a\"b\\c\u000a\u007f\u00ff""#
        );
    }

    /// The kernel ring's read, as in kernel src/kernel_log.rs `Log::read`.
    struct Ring {
        end: u64,
        dropped: u64,
    }
    const CAPACITY: u64 = 128;
    impl Ring {
        fn read(&self, cursor: u64) -> Observed<'static> {
            let oldest = self.end.saturating_sub(CAPACITY).max(1);
            assert!(cursor <= self.end);
            let at = if cursor == 0 {
                oldest
            } else {
                cursor.max(oldest)
            };
            let record = (at < self.end).then_some(Entry {
                sequence: at,
                ticks: Some(at * 10),
                severity: 6,
                flags: 0,
                source: b"kernel",
                text: b"x",
            });
            Observed {
                next: at + u64::from(record.is_some()),
                record,
                oldest,
                end: self.end,
                lost: if cursor == 0 {
                    0
                } else {
                    oldest.saturating_sub(cursor)
                },
                producer_dropped: self.dropped,
            }
        }
    }
    /// Drives one export; `produce(reads)` commits records between reads.
    fn export(
        ring: &mut Ring,
        since: u64,
        follow: bool,
        reads: usize,
        produce: impl Fn(usize) -> (u64, u64),
    ) -> (Vec<String>, Exporter) {
        let mut exporter = Exporter::new(since, follow, None);
        let (mut lines, mut cursor) = (Vec::new(), since);
        for n in 0..reads {
            let (records, drops) = produce(n);
            ring.end += records;
            ring.dropped += drops;
            let read = ring.read(cursor);
            let (step, done) = exporter.read(cursor, &read).unwrap();
            lines.extend(step);
            cursor = exporter.next();
            if done {
                break;
            }
        }
        (lines, exporter)
    }
    /// Every sequence in `first..end` is named exactly once, by an entry or a gap.
    fn accounted(lines: &[String], first: u64) -> Vec<u64> {
        let mut seen = Vec::new();
        for line in lines {
            match field(line, "type") {
                "\"entry\"" => seen.push(number(line, "seq")),
                "\"gap\"" => {
                    let (a, b) = (number(line, "first"), number(line, "last"));
                    assert_eq!(number(line, "count"), b - a + 1);
                    seen.extend(a..=b);
                }
                _ => {}
            }
        }
        let expected: Vec<u64> = (first..first + seen.len() as u64).collect();
        assert_eq!(seen, expected, "no duplicate and no omission");
        seen
    }

    #[test]
    fn a_forced_overflow_yields_exact_gap_ranges_and_counts() {
        // 300 records before the first read, then 200 more after three reads.
        let mut ring = Ring { end: 1, dropped: 0 };
        let (lines, exporter) = export(&mut ring, 0, true, 400, |n| match n {
            0 => (300, 0),
            3 => (200, 0),
            _ => (0, 0),
        });
        let gaps: Vec<&String> = lines.iter().filter(|l| l.contains("\"gap\"")).collect();
        assert_eq!(gaps.len(), 2);
        // Oldest retained after 300 commits is 301 - 128 = 173.
        assert_eq!(
            (number(gaps[0], "first"), number(gaps[0], "last")),
            (1, 172)
        );
        // Reader at 176 when 200 more arrive: oldest becomes 501 - 128 = 373.
        assert_eq!(
            (
                number(gaps[1], "first"),
                number(gaps[1], "last"),
                number(gaps[1], "count")
            ),
            (176, 372, 197)
        );
        assert_eq!(accounted(&lines, 1).last(), Some(&500));
        assert_eq!(exporter.next(), 501);
        assert!(lines.last().unwrap().contains("\"caught_up\""));
    }

    #[test]
    fn follow_resumes_from_a_sequence_without_duplicates_or_omissions() {
        let mut ring = Ring { end: 1, dropped: 0 };
        let (first, exporter) = export(&mut ring, 0, true, 40, |n| ((n % 3) as u64, 0));
        let resume = exporter.next();
        // The collector restarts at its resume point while production continues.
        let (second, _) = export(&mut ring, resume, true, 60, |n| ((n % 2) as u64, 0));
        let first_entry = second.iter().find(|l| l.contains("\"entry\"")).unwrap();
        assert!(
            first_entry.contains(&format!("\"seq\":{resume},")),
            "resumes at {resume}: {first_entry}"
        );
        let mut all = first.clone();
        all.extend(second);
        let seen = accounted(&all, 1);
        assert_eq!(seen.last().copied(), Some(ring.end - 1));
        assert!(
            all.iter().all(|l| !l.contains("\"gap\"")),
            "a keeping-up reader sees no gap"
        );
    }

    #[test]
    fn producer_drops_are_counted_once_with_their_interval() {
        let mut ring = Ring { end: 1, dropped: 2 };
        let (lines, _) = export(&mut ring, 0, true, 10, |n| (1, if n == 4 { 5 } else { 0 }));
        let drops: Vec<&String> = lines.iter().filter(|l| l.contains("\"drop\"")).collect();
        assert_eq!(drops.len(), 2);
        assert_eq!(
            (number(drops[0], "count"), number(drops[0], "total")),
            (2, 2)
        );
        assert_eq!(field(drops[0], "after_end"), "null");
        assert_eq!(
            (number(drops[1], "count"), number(drops[1], "total")),
            (5, 7)
        );
        assert_eq!(
            number(drops[1], "by_end"),
            number(drops[1], "after_end") + 1
        );
    }

    #[test]
    fn a_snapshot_reports_the_gap_inside_its_boundary_and_stops() {
        let mut ring = Ring {
            end: 11,
            dropped: 0,
        };
        let mut exporter = Exporter::new(3, false, None);
        let (lines, done) = exporter.read(3, &ring.read(3)).unwrap();
        assert!(!done && lines[0].contains("\"seq\":3"));
        // 300 commits overwrite the rest of the snapshot window (4..10).
        ring.end += 300;
        let (lines, done) = exporter.read(4, &ring.read(4)).unwrap();
        assert!(done);
        assert_eq!(
            lines,
            [
                r#"{"type":"gap","reason":"overwritten","first":4,"last":10,"count":7}"#,
                r#"{"type":"end","next":11,"dropped":0}"#
            ]
        );
    }

    #[test]
    fn contradictions_are_refused_never_exported() {
        let ring = Ring {
            end: 200,
            dropped: 4,
        };
        let mut lied = ring.read(10);
        lied.lost = 3;
        assert!(
            Exporter::new(10, true, None).read(10, &lied).is_err(),
            "lost disagrees with sequences"
        );
        let mut exporter = Exporter::new(150, true, None);
        exporter.read(150, &ring.read(150)).unwrap();
        assert!(
            exporter.read(150, &ring.read(150)).is_err(),
            "a repeated read position"
        );
        let mut fewer = ring.read(151);
        fewer.producer_dropped = 1;
        assert!(exporter.read(151, &fewer).is_err(), "the drop counter fell");
    }

    #[test]
    fn a_resumed_export_repeats_no_drop_and_reports_only_later_advances() {
        let mut ring = Ring { end: 1, dropped: 0 };
        let (first, exporter) = export(&mut ring, 0, true, 12, |n| (1, if n == 3 { 5 } else { 0 }));
        let (resume, total) = (exporter.next(), exporter.dropped());
        assert_eq!(total, Some(5));
        let drops = |lines: &[String]| -> Vec<(u64, u64)> {
            lines
                .iter()
                .filter(|l| l.contains("\"drop\""))
                .map(|l| (number(l, "count"), number(l, "total")))
                .collect()
        };
        assert_eq!(drops(&first), [(5, 5)]);
        // Unchanged counter across the restart: no drop at all.
        let mut resumed = Exporter::new(resume, true, total);
        let (lines, _) = resumed.read(resume, &ring.read(resume)).unwrap();
        assert!(drops(&lines).is_empty(), "{lines:?}");
        // The counter advances by 3 across the restart: exactly that is new.
        ring.dropped += 3;
        let mut resumed = Exporter::new(resume, true, total);
        let (lines, _) = resumed.read(resume, &ring.read(resume)).unwrap();
        assert_eq!(drops(&lines), [(3, 8)]);
        assert!(lines.iter().any(|l| l.contains("\"after_end\":null")));
        // A total above the kernel's counter is another boot or a bad token.
        let mut wrong = Exporter::new(resume, true, Some(100));
        assert!(wrong.read(resume, &ring.read(resume)).is_err());
    }

    #[test]
    fn a_repeated_or_backward_sequence_at_the_expected_cursor_is_refused() {
        let ring = Ring {
            end: 200,
            dropped: 0,
        };
        for returned in [150, 149] {
            let mut exporter = Exporter::new(150, true, None);
            exporter.read(150, &ring.read(150)).unwrap();
            assert_eq!(exporter.next(), 151);
            // The cursor is right; the kernel returns an old record anyway.
            let mut stale = ring.read(returned);
            stale.lost = 0;
            assert!(
                exporter.read(151, &stale).is_err(),
                "sequence {returned} after 150"
            );
        }
    }

    #[test]
    fn a_kernel_lying_at_cursor_zero_is_refused() {
        let ring = Ring {
            end: 300,
            dropped: 0,
        };
        let mut lost = ring.read(0);
        lost.lost = 4;
        assert!(
            Exporter::new(0, true, None).read(0, &lost).is_err(),
            "lost from cursor zero"
        );
        let mut late = ring.read(0);
        let record = late.record.as_mut().unwrap();
        record.sequence += 1;
        late.next += 1;
        assert!(
            Exporter::new(0, true, None).read(0, &late).is_err(),
            "first record is not oldest"
        );
    }

    #[test]
    fn entry_names_every_field_and_flag() {
        let e = Entry {
            sequence: 7,
            ticks: None,
            severity: 3,
            flags: 1 | 16 | 64,
            source: b"ata",
            text: b"t",
        };
        assert_eq!(
            entry(&e, 9),
            r#"{"type":"entry","seq":7,"ticks":null,"severity":3,"level":"err","flags":81,"flag_names":["truncated","damaged"],"source":"ata","text":"t","dropped":9}"#
        );
    }
}
