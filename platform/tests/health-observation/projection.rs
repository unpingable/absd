use absd_fsd::{log::Generation, recovery::HEALTH_BYTES, version::Refusal};
use health_observation::{Issue, Sample, read_recovery, render, version_issue};
use std::fs;
use std::path::PathBuf;

const BOOT: &str = "00112233445566778899aabbccddeeff";
fn sample() -> Sample {
    Sample {
        start: 100,
        end: 106,
        ticks: 102,
        pid: Some(17),
        boot: Ok([
            0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255,
        ]),
        release: Ok(b"absd-20261017.1".to_vec()),
        recovery: Ok(Generation {
            seq: 9,
            streak: 2,
            previous: "failed",
        }),
    }
}
const FRESH_BOOT: &str = "ffffffffffffffffffffffffffffffff";

fn projection(boot: &str, verdict: &str) -> Vec<u8> {
    let mut bytes = format!("absd-health-recovery v1 boot={boot} {verdict}\n").into_bytes();
    bytes.resize(HEALTH_BYTES, 0);
    bytes
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(case: &str) -> Self {
        let path = std::env::temp_dir().join(format!("health-{case}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn source_refusals_and_rendered_samples() {
    let mut output = Vec::new();
    let mut collect = |s: Sample, expected: i32| {
        let (text, status) = render(s).unwrap();
        assert_eq!(status, expected);
        output.push(format!("{text}\n"));
    };
    collect(sample(), 0);
    let mut s = sample();
    s.start = u64::MAX - 1;
    s.ticks = u64::MAX;
    s.end = u64::MAX;
    s.recovery.as_mut().unwrap().seq = 9007199254740993;
    collect(s, 0);
    let mut s = sample();
    s.boot = Err(-95);
    collect(s, 1);
    let mut s = sample();
    s.pid = None;
    collect(s, 0);
    for (refusal, expected) in [
        (Refusal::NoAnswer, Issue::unavailable("no_answer")),
        (
            Refusal::NoServer(-13),
            Issue {
                availability: "denied",
                reason: "fsd_refused",
            },
        ),
        (
            Refusal::Refused(-1),
            Issue {
                availability: "denied",
                reason: "fsd_refused",
            },
        ),
        (
            Refusal::Refused(-95),
            Issue {
                availability: "unsupported",
                reason: "unsupported",
            },
        ),
        (Refusal::NoServer(-32), Issue::unavailable("io_error")),
        (Refusal::Refused(-5), Issue::unavailable("fsd_refused")),
        (Refusal::Malformed, Issue::malformed("malformed")),
        (
            Refusal::Protocol { server: 99 },
            Issue::malformed("protocol_mismatch"),
        ),
        (
            Refusal::Release {
                server: b"other".to_vec(),
            },
            Issue::malformed("release_mismatch"),
        ),
    ] {
        assert_eq!(version_issue(refusal), expected);
        let mut s = sample();
        s.release = Err(expected);
        s.recovery = Err(expected);
        collect(s, 1);
    }
    for bytes in [vec![0xff], vec![b'x'; 65], b"UPPER".to_vec(), vec![]] {
        let mut s = sample();
        s.release = Ok(bytes);
        collect(s, 1);
    }
    let dir = TempDir::new("refusals");
    let path = dir.0.join("fsd-recovery");
    let wrong_boot = projection(FRESH_BOOT, "seq=9 streak=2 previous=failed");
    let mut extra_byte = projection(BOOT, "seq=9 streak=2 previous=failed");
    extra_byte.push(0);
    for (bytes, reason) in [
        (None, "recovery_not_retained"),
        (Some(wrong_boot), "wrong_boot"),
        (Some(extra_byte), "recovery_malformed"),
        (Some(vec![0; HEALTH_BYTES - 1]), "recovery_malformed"),
        (
            Some(projection(BOOT, "seq=0 streak=2 previous=failed")),
            "recovery_malformed",
        ),
        (
            Some(projection(BOOT, "seq=9 streak=2 previous=other")),
            "recovery_malformed",
        ),
    ] {
        if let Some(bytes) = bytes {
            fs::write(&path, bytes).unwrap();
        }
        let mut s = sample();
        s.recovery = read_recovery(BOOT, &path);
        assert_eq!(s.recovery.as_ref().unwrap_err().reason, reason);
        collect(s, 1);
    }
    let mut s = sample();
    s.release = Err(Issue::unavailable("fsd_absent"));
    s.recovery = Err(Issue::unavailable("fsd_absent"));
    collect(s, 1);
    // Every actual output goes through the independently written named validator.
    std::fs::write(
        std::env::var("ABSD_HEALTH_RENDERED_OUTPUT").unwrap(),
        output.concat(),
    )
    .unwrap();
}

#[test]
fn interval_refuses_instead_of_inventing_order() {
    let mut s = sample();
    s.end = 99;
    assert!(render(s).is_err());
    let mut s = sample();
    s.ticks = 99;
    assert!(render(s).is_err());
    let mut s = sample();
    s.ticks = 107;
    assert!(render(s).is_err());
}

#[test]
fn same_boot_recovery_survives_both_log_generations() {
    let dir = TempDir::new("rotation");
    let path = dir.0.join("fsd-recovery");
    let current = dir.0.join("fsd");
    let rotated = dir.0.join("fsd.0");
    fs::write(&path, projection(BOOT, "seq=9 streak=2 previous=failed")).unwrap();
    fs::write(
        &current,
        format!(
            "0 fsd: started: boot {BOOT}, dev\n1 fsd: FSD RECOVERY seq=9 streak=2 previous=failed\n"
        ),
    )
    .unwrap();
    for rotations in 0..=2 {
        let verdict = read_recovery(BOOT, &path).unwrap();
        assert_eq!(
            (verdict.seq, verdict.streak, verdict.previous),
            (9, 2, "failed")
        );
        if rotations < 2 {
            fs::rename(&current, &rotated).unwrap();
            fs::write(&current, b"2 fsd: ordinary activity\n").unwrap();
        }
    }
    assert!(
        !fs::read_to_string(&rotated)
            .unwrap()
            .contains("FSD RECOVERY")
    );
    assert_eq!(
        read_recovery(FRESH_BOOT, &path),
        Err(Issue::unavailable("wrong_boot"))
    );
    fs::write(
        &path,
        projection(FRESH_BOOT, "seq=10 streak=0 previous=ended"),
    )
    .unwrap();
    let verdict = read_recovery(FRESH_BOOT, &path).unwrap();
    assert_eq!(
        (verdict.seq, verdict.streak, verdict.previous),
        (10, 0, "ended")
    );
    assert_eq!(
        read_recovery(BOOT, &path),
        Err(Issue::unavailable("wrong_boot"))
    );
}
