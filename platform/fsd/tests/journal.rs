use absd_fsd::journal::{Journal, MAX_RECORD, MEMORY_LIMIT, Record, decode_text, escape_text};

#[test]
fn hostile_text_round_trips_without_terminal_controls_or_forged_metadata() {
    let text = b"\x1b[2J\nJ1 forged kernel authentication\r\0\xff\\";
    let escaped = escape_text(text);
    assert!(!escaped.bytes().any(|b| b < 32 || b == 127));
    assert_eq!(decode_text(&escaped).unwrap(), text);
    let mut j = Journal::new(*b"0123456789abcdef0123456789abcdef");
    let r = j.capture(12, "service.sshd", 6, Some(7), 0, text).unwrap();
    let parsed = Record::parse(&r.encode()).unwrap();
    assert_eq!(parsed.source, "service.sshd");
    assert_eq!(parsed.message, escaped);
}

#[test]
fn flood_and_idle_reader_are_bounded_and_loss_is_visible() {
    let mut j = Journal::new(*b"0123456789abcdef0123456789abcdef");
    for n in 0..20000 {
        j.capture(1, "service.noisy", 6, Some(n), 0, &[0x1b; 4000]);
    }
    assert!(j.suppressed > 0);
    assert!(j.memory_bytes() <= MEMORY_LIMIT / 4);
    assert!(j.recent().iter().all(|r| r.encode().len() <= MAX_RECORD));
    assert!(
        j.capture(2, "service.quiet", 3, None, 0, b"unrelated failure")
            .is_some()
    );
    let r = j
        .capture(2000, "service.noisy", 6, None, 0, b"after flood")
        .unwrap();
    assert!(r.flags & absd_fsd::journal::SUPPRESSED != 0);
}

use absd_fs::{Device, Error, Fs, SECTOR};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
};
#[derive(Clone)]
struct Disk {
    sectors: Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>,
    fail: Rc<RefCell<bool>>,
    flushes: Rc<Cell<usize>>,
}
impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, n: u64, b: &mut [u8; SECTOR]) -> Result<(), Error> {
        *b = self
            .sectors
            .borrow()
            .get(&n)
            .copied()
            .unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, n: u64, b: &[u8; SECTOR]) -> Result<(), Error> {
        if *self.fail.borrow() {
            return Err(Error::Device(-5));
        }
        self.sectors.borrow_mut().insert(n, *b);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.flushes.set(self.flushes.get() + 1);
        if *self.fail.borrow() {
            Err(Error::Device(-5))
        } else {
            Ok(())
        }
    }
}
fn disk() -> Disk {
    Disk {
        sectors: Default::default(),
        fail: Default::default(),
        flushes: Default::default(),
    }
}
fn setup() -> (Disk, Fs<Disk>) {
    let mut d = disk();
    absd_fs::format(&mut d, 7).unwrap();
    let mut fs = Fs::mount(d.clone(), true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    (d, fs)
}
#[test]
fn two_service_streams_rotation_restart_and_orderly_previous_boot_history() {
    use absd_fsd::journal::{FILE_LIMIT, FILES, read_bounded};
    let (d, mut fs) = setup();
    let first = *b"0123456789abcdef0123456789abcdef";
    let mut j = Journal::new(first);
    j.open(&mut fs).unwrap();
    for i in 0..1800 {
        let source = if i % 2 == 0 {
            "service.sshd"
        } else {
            "service.fsd"
        };
        let record = j
            .capture(
                i * 1000,
                source,
                if i % 2 == 0 { 6 } else { 3 },
                Some(i),
                0,
                b"pid=7 stream=stderr failure retained",
            )
            .unwrap();
        j.persist(&mut fs, &record);
    }
    assert!(j.rotations > 0);
    j.sync(&mut fs).unwrap();
    assert_eq!(j.flushed, j.written);
    for f in FILES {
        if let Ok(a) = fs.stat(format!("/var/log/journal/{f}").as_bytes()) {
            assert!(a.size <= FILE_LIMIT);
        }
    }
    drop(j);
    drop(fs);
    let mut fs = Fs::mount(d.clone(), true).unwrap();
    let mut resumed = Journal::new(first);
    resumed.open(&mut fs).unwrap();
    assert_eq!(resumed.resumed_kernel, Some(1799));
    let record = resumed
        .capture(
            2_000_000,
            "service.sshd",
            3,
            Some(1800),
            0,
            b"collector resumed",
        )
        .unwrap();
    assert_eq!(record.sequence, 1801);
    resumed.persist(&mut fs, &record);
    resumed.sync(&mut fs).unwrap();
    drop(resumed);
    drop(fs);
    let mut fs = Fs::mount(d, true).unwrap();
    let mut next = Journal::new(*b"fedcba9876543210fedcba9876543210");
    next.open(&mut fs).unwrap();
    let previous = read_bounded(&mut fs, b"/var/log/journal/previous").unwrap();
    assert!(
        previous
            .split(|b| *b == b'\n')
            .filter_map(Record::parse)
            .any(|r| r.boot == first && r.message == "collector resumed")
    );
    assert_eq!(next.resumed_kernel, None);
}
#[test]
fn readonly_sink_backoff_is_bounded_and_failed_device_keeps_emergency_records() {
    let (d, mut fs) = setup();
    let mut j = Journal::new(*b"0123456789abcdef0123456789abcdef");
    j.open(&mut fs).unwrap();
    fs.set_readonly_path(b"/var/log/journal/current", true)
        .unwrap();
    for i in 0..100 {
        let r = j
            .capture(i * 40, "service.sshd", 3, None, 0, b"sink unavailable")
            .unwrap();
        j.persist(&mut fs, &r);
    }
    assert_eq!(j.sink_lost, 0, "retained pending records are not lost");
    assert_eq!(j.pending(), 100);
    assert!(j.health().contains("persistence=volatile"));
    assert!(j.memory_bytes() <= MEMORY_LIMIT);
    fs.set_readonly_path(b"/var/log/journal/current", false)
        .unwrap();
    let r = j
        .capture(10000, "service.fsd", 3, None, 0, b"sink recovered")
        .unwrap();
    j.persist(&mut fs, &r);
    assert!(j.sink_error.is_none());
    *d.fail.borrow_mut() = true;
    assert!(j.sync(&mut fs).is_err());
    assert!(!j.recent().is_empty());
}

#[test]
fn incomplete_tail_is_counted_and_repaired_before_append() {
    use absd_fs::OpenFlags;
    let (_, mut fs) = setup();
    let boot = *b"0123456789abcdef0123456789abcdef";
    let mut j = Journal::new(boot);
    j.open(&mut fs).unwrap();
    let r = j
        .capture(1, "service.fsd", 5, Some(1), 0, b"complete")
        .unwrap();
    j.persist(&mut fs, &r);
    j.sync(&mut fs).unwrap();
    let h = fs
        .open(
            absd_fsd::journal::CURRENT,
            OpenFlags {
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
    let size = fs.fstat(h).unwrap().size;
    fs.write_at(h, size, b"J1 incomplete").unwrap();
    fs.close(h).unwrap();
    let mut next = Journal::new(boot);
    next.open(&mut fs).unwrap();
    assert_eq!(next.partial_tail, 13);
    assert_eq!(next.resumed_kernel, Some(1));
    let r = next
        .capture(2, "service.fsd", 5, Some(2), 0, b"after restart")
        .unwrap();
    next.persist(&mut fs, &r);
    let data = absd_fsd::journal::read_bounded(&mut fs, absd_fsd::journal::CURRENT).unwrap();
    assert_eq!(
        data.split_inclusive(|b| *b == b'\n')
            .filter_map(Record::parse)
            .count(),
        2
    );
}
#[test]
fn full_sink_retains_pending_work_without_unbounded_queue_or_retry() {
    use absd_fs::OpenFlags;
    let (_, mut fs) = setup();
    let mut j = Journal::new(*b"0123456789abcdef0123456789abcdef");
    j.open(&mut fs).unwrap();
    let h = fs
        .open(
            b"/fill",
            OpenFlags {
                write: true,
                create: true,
                ..Default::default()
            },
        )
        .unwrap();
    // Consume real filesystem data blocks, preserving metadata headroom.
    let mut offset = 0;
    let data = [0u8; 4096];
    loop {
        match fs.write_at(h, offset, &data) {
            Ok(n) => offset += n as u64,
            Err(Error::NoSpace) => break,
            Err(e) => panic!("unexpected fill failure {e:?}"),
        }
    }
    fs.close(h).unwrap();
    for n in 0..100 {
        if let Some(r) = j.capture(n * 40, "service.sshd", 3, None, 0, b"full sink") {
            j.persist(&mut fs, &r);
        }
    }
    assert_eq!(j.sink_lost, 0);
    assert!(j.pending() > 0);
    assert_eq!(j.sink_error, Some(Error::NoSpace));
    assert!(j.memory_bytes() <= MEMORY_LIMIT);
}

#[test]
fn idle_health_publishing_does_not_commit_or_rewrite_the_sample() {
    use absd_fsd::journal::{HealthPublisher, read_bounded};
    let (disk, mut fs) = setup();
    let mut journal = Journal::new(*b"0123456789abcdef0123456789abcdef");
    journal.open(&mut fs).unwrap();
    let record = journal
        .capture(1, "service.fsd", 5, Some(7), 0, b"one record")
        .unwrap();
    journal.persist(&mut fs, &record);
    let mut publisher = HealthPublisher::new();
    assert!(publisher.publish(&mut journal, &mut fs, 1000).unwrap());
    let original = read_bounded(&mut fs, b"/var/log/journal-health").unwrap();
    let stats = fs.write_stats();
    let flushes = disk.flushes.get();
    for now in (2000..=120000).step_by(1000) {
        assert!(!publisher.publish(&mut journal, &mut fs, now).unwrap());
    }
    assert_eq!(fs.write_stats(), stats);
    assert_eq!(
        disk.flushes.get(),
        flushes,
        "idle polls issued actual device flushes"
    );
    assert_eq!(
        read_bounded(&mut fs, b"/var/log/journal-health").unwrap(),
        original
    );
    journal.suppressed += 1;
    assert!(publisher.publish(&mut journal, &mut fs, 121000).unwrap());
    assert!(fs.write_stats().commits > stats.commits);
    assert!(
        String::from_utf8(read_bounded(&mut fs, b"/var/log/journal-health").unwrap())
            .unwrap()
            .contains("suppressed=1")
    );
    assert_eq!(journal.flushed, journal.written);
}

#[test]
fn compatibility_projection_does_not_join_lifecycle_or_process_instances() {
    let mut view = absd_fsd::log::LegacyProjection::default();
    assert!(view.push(b"pid=4 stream=stderr old tail").is_empty());
    // The instance ended: its unfinished line is final, and marked.
    assert_eq!(
        view.push(b"pid=4 stream=lifecycle ended status=0"),
        vec![b"pid=4 stream=stderr partial: old tail".to_vec()]
    );
    assert_eq!(view.push(b"pid=5 stream=stdout new\n"), vec![b"new".to_vec()]);
    assert_eq!(
        view.push(b"pid=5 stream=stderr error\n"),
        vec![b"error".to_vec()]
    );
    // Another pid's end, or a non-ending lifecycle record, keeps a line.
    assert!(view.push(b"pid=5 stream=stdout half").is_empty());
    assert!(view.push(b"pid=6 stream=lifecycle ended status=1").is_empty());
    assert!(view.push(b"pid=5 stream=lifecycle started").is_empty());
    assert_eq!(view.push(b"pid=5 stream=stdout  done\n"), vec![b"half done".to_vec()]);
}

/// The 2026-11-12 operator boot: sshd's stdout and stderr chunks
/// interleaved mid-line. Each line must come out whole, with no `partial:`.
#[test]
fn compatibility_projection_keeps_interleaved_stdout_and_stderr_lines_whole() {
    let mut view = absd_fsd::log::LegacyProjection::default();
    let mut lines = Vec::new();
    for chunk in [
        b"pid=3 stream=stdout SSH STORAGE VIA FILE SERVER OK block=none control=/ssh:ro,/bin:ro,/etc:ro,/var/log:rw,/var/log/j".as_slice(),
        b"pid=3 stream=stderr sshd: clock: SNTP enabled=false\n",
        b"pid=3 stream=stderr sshd: host key 256 SHA256:dhqdmbDkpubn5Xte",
        b"pid=3 stream=stderr ", // an empty chunk changes nothing
        b"pid=3 stream=stdout ournal:ro,/var/log/journal-health:ro,/var/state:ro slots=18\n",
        b"pid=3 stream=stdout SSH ENTROPY OK s",
        b"pid=3 stream=stdout ource=rdrand\n",
        b"pid=3 stream=stderr O4e8jvA0kqbW5rE+OHtTEppuQLI (ED25519)\n",
    ] {
        lines.extend(view.push(chunk));
    }
    let lines: Vec<String> = lines.into_iter().map(|l| String::from_utf8(l).unwrap()).collect();
    assert_eq!(
        lines,
        [
            "sshd: clock: SNTP enabled=false",
            "SSH STORAGE VIA FILE SERVER OK block=none control=/ssh:ro,/bin:ro,/etc:ro,/var/log:rw,/var/log/journal:ro,/var/log/journal-health:ro,/var/state:ro slots=18",
            "SSH ENTROPY OK source=rdrand",
            "sshd: host key 256 SHA256:dhqdmbDkpubn5XteO4e8jvA0kqbW5rE+OHtTEppuQLI (ED25519)",
        ]
    );
}

/// Several writers' streams cut at arbitrary points and interleaved: every
/// writer's bytes come back exactly, line by line, none lost or repeated.
#[test]
fn compatibility_projection_conserves_every_writers_bytes_when_interleaved() {
    let writers: [(u64, &str); 3] = [(3, "stdout"), (3, "stderr"), (9, "stdout")];
    let streams: Vec<Vec<u8>> = (0..3)
        .map(|w| {
            (0..40)
                .flat_map(|n| format!("writer {w} line {n} {}\n", "x".repeat((n * 7 + w * 3) % 50)).into_bytes())
                .collect()
        })
        .collect();
    let mut offsets = [0usize; 3];
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut view = absd_fsd::log::LegacyProjection::default();
    let mut got: Vec<Vec<u8>> = vec![Vec::new(); 3];
    let mut owner: std::collections::VecDeque<usize> = Default::default();
    while offsets.iter().zip(&streams).any(|(o, s)| *o < s.len()) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let w = (seed % 3) as usize;
        if offsets[w] >= streams[w].len() {
            continue;
        }
        let take = 1 + (seed >> 8) as usize % 37;
        let end = (offsets[w] + take).min(streams[w].len());
        let body = &streams[w][offsets[w]..end];
        offsets[w] = end;
        let (pid, stream) = writers[w];
        let mut chunk = format!("pid={pid} stream={stream} ").into_bytes();
        chunk.extend_from_slice(body);
        owner.extend(std::iter::repeat_n(w, body.iter().filter(|b| **b == b'\n').count()));
        for line in view.push(&chunk) {
            assert!(!line.windows(8).any(|x| x == b"partial:"), "{}", String::from_utf8_lossy(&line));
            let w = owner.pop_front().unwrap();
            got[w].extend_from_slice(&line);
            got[w].push(b'\n');
        }
    }
    assert!(owner.is_empty());
    assert_eq!(got, streams);
    assert!(view.push(b"pid=3 stream=lifecycle ended status=0").is_empty());
    assert!(view.push(b"pid=9 stream=lifecycle ended status=0").is_empty());
}

/// Records the journal suppressed are gone from every view; the projection
/// must not join a line across them (the 2026-11-12 native run showed
/// `SSHSSH SESSION CHILD ...`). It cuts every pending line and says so.
#[test]
fn compatibility_projection_marks_lines_cut_by_suppressed_records() {
    let mut view = absd_fsd::log::LegacyProjection::default();
    assert!(view.push(b"pid=3 stream=stdout SSH").is_empty());
    assert!(view.push(b"pid=3 stream=stderr half").is_empty());
    assert_eq!(
        view.gap(3),
        vec![
            b"pid=3 stream=stdout partial: SSH".to_vec(),
            b"pid=3 stream=stderr partial: half".to_vec(),
            b"journal suppressed 3 records here; lines above may be incomplete".to_vec(),
        ]
    );
    assert_eq!(
        view.push(b"pid=3 stream=stdout SSH SESSION CHILD pid=23\n"),
        vec![b"SSH SESSION CHILD pid=23".to_vec()]
    );
}

#[test]
fn compatibility_projection_bounds_pending_lines_and_marks_what_it_cuts() {
    use absd_fsd::log::{PENDING_LINE, PENDING_WRITERS};
    let mut view = absd_fsd::log::LegacyProjection::default();
    // The per-line bound is unchanged: emitted unmarked, the rest continues.
    let long = vec![b'a'; PENDING_LINE + 5];
    let mut chunk = b"pid=2 stream=stdout ".to_vec();
    chunk.extend_from_slice(&long);
    chunk.push(b'\n');
    assert_eq!(view.push(&chunk), vec![vec![b'a'; PENDING_LINE], vec![b'a'; 5]]);
    // A writer beyond the bound first emits the oldest pending line, marked.
    for pid in 1..=PENDING_WRITERS as u64 {
        assert!(view.push(format!("pid={pid} stream=stderr w{pid}").as_bytes()).is_empty());
    }
    assert_eq!(
        view.push(b"pid=99 stream=stdout late"),
        vec![b"pid=1 stream=stderr partial: w1".to_vec()]
    );
    // Writer 2's line was not cut and still completes whole.
    assert_eq!(view.push(b"pid=2 stream=stderr  end\n"), vec![b"w2 end".to_vec()]);
    assert_eq!(view.push(b"pid=99 stream=stdout r\n"), vec![b"later".to_vec()]);
}

#[test]
fn reserved_admission_keeps_the_same_source_rate_and_memory_bounds() {
    use absd_fsd::journal::{
        MAX_SOURCES, RESERVED_SOURCES, SOURCE_RECORDS, SOURCE_WINDOW, SUPPRESSED,
    };
    assert_eq!(MAX_SOURCES, 16);
    assert_eq!(SOURCE_RECORDS, 32);
    assert_eq!(SOURCE_WINDOW, 1000);
    let mut journal = Journal::new(*b"0123456789abcdef0123456789abcdef");
    let mut admitted = 0;
    for number in 0..MAX_SOURCES + 8 {
        admitted += usize::from(
            journal
                .capture(1, &format!("other{number}"), 6, None, 0, b"typed record")
                .is_some(),
        );
    }
    assert_eq!(admitted, MAX_SOURCES - RESERVED_SOURCES.len());
    for source in RESERVED_SOURCES {
        assert!(
            journal
                .capture(1, source, 6, None, 0, b"managed record")
                .is_some(),
            "{source}"
        );
    }
    let names: std::collections::BTreeSet<_> = journal
        .recent()
        .iter()
        .map(|record| record.source.as_str())
        .collect();
    assert_eq!(names.len(), MAX_SOURCES);
    for _ in 1..SOURCE_RECORDS {
        assert!(
            journal
                .capture(1, "service.sshd", 6, None, 0, b"within budget")
                .is_some()
        );
    }
    assert!(
        journal
            .capture(1, "service.sshd", 6, None, 0, b"over budget")
            .is_none()
    );
    let after = journal
        .capture(SOURCE_WINDOW, "service.sshd", 6, None, 0, b"next window")
        .unwrap();
    assert_ne!(after.flags & SUPPRESSED, 0);
    assert!(after.message.starts_with("[suppressed=1]"));
    assert!(journal.memory_bytes() <= MEMORY_LIMIT);
}

#[test]
fn only_unacknowledged_memory_evictions_count_as_unconfirmed_sink_loss() {
    let mut j = Journal::new(*b"0123456789abcdef0123456789abcdef");
    for n in 0..1000 {
        j.capture(n * 1000, "service.sshd", 3, Some(n), 0, &[b'x'; 320])
            .unwrap();
    }
    assert!(j.evicted > 0);
    assert_eq!(j.sink_lost, j.evicted);
    assert!(j.pending() > 0);
    assert!(j.memory_bytes() <= MEMORY_LIMIT / 4);
}

#[test]
fn service_manager_records_keep_a_reserved_slot_when_typed_labels_fill_the_rest() {
    use absd_fsd::journal::{MAX_SOURCES, RESERVED_SOURCES};
    assert!(RESERVED_SOURCES.contains(&"service.svcmgr"));
    let mut journal = Journal::new(*b"0123456789abcdef0123456789abcdef");
    // Typed labels take every shared slot first, and more are refused.
    let admitted = (0..MAX_SOURCES * 2)
        .filter(|number| {
            journal
                .capture(1, &format!("typed{number}"), 6, None, 0, b"typed record")
                .is_some()
        })
        .count();
    assert_eq!(admitted, MAX_SOURCES - RESERVED_SOURCES.len());
    let record = journal
        .capture(2, "service.svcmgr", 5, Some(9), 0, b"pid=1 stream=lifecycle event=start")
        .expect("the service manager's record is admitted");
    assert_eq!(record.source, "service.svcmgr");
}
