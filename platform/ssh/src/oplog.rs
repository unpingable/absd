//! SSH diagnostics use ordinary stdout for known routine information and
//! stderr for failures and unclassified events. Init captures both streams with its
//! trusted service/PID label; FSD's collector persists it and maintains the
//! legacy /var/log/sshd projection. The producer never synchronously opens,
//! rotates or writes a log through the very service it is diagnosing.
pub use crate::stderr_line::line;

/// Known routine information. Init assigns info priority from stdout;
/// producer text cannot forge the trusted service/PID metadata.
pub fn info(text: String) {
    println!("{text}");
}

pub fn session_exit(prefix: &str, exit: crate::conn::Exit) {
    // A fault's address goes to the session's own client only, never to
    // the system log (kernel docs/OPERATOR-OBSERVATIONS.md).
    let text = match exit {
        crate::conn::Exit::Fault(fault) => {
            format!("{prefix} session child exited: Fault(vector {})", fault.vector)
        }
        exit => format!("{prefix} session child exited: {exit:?}"),
    };
    match exit {
        crate::conn::Exit::Code(0) => info(text),
        _ => line(text),
    }
}

/// A kernel outcome record (`[kind, status or vector, fault address,
/// error]`, kernel abi `Outcome`) for the system log: the kind and the
/// status or vector, never the fault address or error code.
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub fn outcome_summary(record: &[u64; 4]) -> String {
    match record[0] {
        1 => format!("exited {}", record[1] as i32),
        2 => format!("fault vector {}", record[1]),
        3 => "killed".into(),
        kind => format!("kind {kind}"),
    }
}

/// Reporting only: Ending keeps ownership of wait/kill/release decisions.
#[cfg_attr(not(target_os = "absd"), allow(dead_code))]
pub fn ending_result(
    pid: u32,
    sent: bool,
    took: u128,
    read: i64,
    // Whether the child succeeded, never its ExitStatus: a fault's address
    // must not reach the system log, so this function never sees it.
    result: std::io::Result<bool>,
) {
    match result {
        Ok(success) => {
            let text = format!(
                "SSH SESSION END pid={pid} sent={} exited=true forced=false ms={took} read={read}",
                u8::from(sent)
            );
            if success {
                info(text)
            } else {
                line(text)
            }
        }
        Err(error) => line(format!(
            "SSH SESSION END pid={pid} sent={} exited=unknown forced=false ms={took} read={read} wait_error={error}",
            u8::from(sent)
        )),
    }
}

#[cfg(target_os = "absd")]
pub fn open() {}
#[cfg(target_os = "absd")]
pub fn flush() {}

#[cfg(target_os = "absd")]
fn notice_frame(text: &str) -> Vec<u8> {
    use absd_fsd::proto::{Frame, MAX_NOTICE, op};
    let bytes = &text.as_bytes()[..text.len().min(MAX_NOTICE)];
    Frame::request(op::NOTICE).bytes(bytes).finish()
}

/// Preserve the raw boot-console announcement that accompanies the
/// framed worker record. Startup must settle this exchange before it
/// can use the same channel for credentials and other filesystem work.
#[cfg(target_os = "absd")]
pub fn startup_notice(text: &str) -> Result<(), i64> {
    line(text.to_string());
    let (status, _) = absd_runtime::fsd::request_on(0, notice_frame(text))?;
    if status == 0 { Ok(()) } else { Err(status) }
}

/// Existing short-budget notices for qualification controls and diagnostics
/// that can give up on the console mirror.
#[cfg(target_os = "absd")]
pub fn notice(text: &str) {
    line(text.to_string());
    let _ = absd_runtime::fsd::request_on_within(0, notice_frame(text), 100);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::stderr_line::write_line;

    #[test]
    fn captured_actual_reporting_distinguishes_success_failure_and_unknown_wait() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "oplog::tests::emit_actual_reporting",
                "--nocapture",
            ])
            .env("ABSD_OPLOG_TEST_CHILD", "1")
            .output()
            .unwrap();
        assert!(result.status.success());
        let out = String::from_utf8(result.stdout).unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        for text in [&out, &err] {
            for secret in [0x100_0000_0010u64, 0x80_0040_1a2b] {
                for leak in [format!("{secret:x}"), secret.to_string()] {
                    assert!(!text.contains(&leak), "fault address or pc logged: {leak}");
                }
            }
            for leak in ["address", "at pc", "pc="] {
                assert!(!text.contains(leak), "fault detail logged: {leak}");
            }
        }
        for expected in [
            "routine explicit info",
            "conn-zero session child exited: Code(0)",
            "pid=41 sent=1 exited=true",
        ] {
            assert!(out.contains(expected), "missing info: {expected}");
            assert!(!err.contains(expected), "info became warning: {expected}");
        }
        for expected in [
            "unclassified stays warning",
            "conn-seven session child exited: Code(7)",
            "conn-abnormal session child exited: Abnormal",
            "conn-fault session child exited: Fault(vector 14)",
            "pid=42 sent=1 exited=true",
            "pid=43 sent=1 exited=unknown",
            "wait_error=wait refused",
        ] {
            assert!(err.contains(expected), "missing warning: {expected}");
            assert!(!out.contains(expected), "warning became info: {expected}");
        }
    }

    #[test]
    fn line_writes_one_stderr_record_including_its_newline() {
        use std::os::{fd::OwnedFd, unix::net::UnixDatagram};
        use std::process::{Command, Stdio};

        // A datagram socket preserves the individual writes that an ordinary
        // pipe capture could coalesce.
        let (reader, writer) = UnixDatagram::pair().unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "oplog::tests::emit_one_line", "--nocapture"])
            .env("ABSD_OPLOG_TEST_CHILD", "1")
            .stderr(Stdio::from(OwnedFd::from(writer)))
            .output()
            .unwrap();
        assert!(result.status.success());
        reader.set_nonblocking(true).unwrap();
        let mut bytes = [0; 128];
        let size = reader.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..size], b"SSH OFFLINE startup policy refused\n");
        assert_eq!(
            reader.recv(&mut bytes).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn emit_one_line() {
        if std::env::var_os("ABSD_OPLOG_TEST_CHILD").is_some() {
            line("SSH OFFLINE startup policy refused".into());
        }
    }

    #[test]
    fn user_diagnostics_use_the_single_write_reporter() {
        for (name, source) in [
            ("absd.rs", include_str!("absd.rs")),
            ("admission.rs", include_str!("admission.rs")),
            ("fsd_main.rs", include_str!("fsd_main.rs")),
            ("fsd_server.rs", include_str!("fsd_server.rs")),
            ("linux.rs", include_str!("linux.rs")),
            ("main.rs", include_str!("main.rs")),
            ("service_journal.rs", include_str!("service_journal.rs")),
            ("sshtest.rs", include_str!("sshtest.rs")),
        ] {
            assert!(
                !source.lines().any(|line| {
                    !line.trim_start().starts_with("//") && line.contains("eprintln!")
                }),
                "{name}: use the single-write stderr reporter for diagnostics"
            );
        }
    }

    /// Records each `write` call, as init's pipe reader would see them.
    struct Writes(Vec<Vec<u8>>);
    impl std::io::Write for Writes {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_diagnostic_line_is_one_write_with_its_newline() {
        let mut out = Writes(Vec::new());
        write_line(&mut out, "SSH OFFLINE startup policy refused".into()).unwrap();
        write_line(&mut out, String::new()).unwrap();
        assert_eq!(
            out.0,
            [b"SSH OFFLINE startup policy refused\n".to_vec(), b"\n".to_vec()]
        );
    }

    #[test]
    fn an_outcome_record_is_logged_without_its_fault_address() {
        let address = 0x100_0000_0010u64;
        let faulted = [2, 14, address, 6];
        let text = outcome_summary(&faulted);
        assert_eq!(text, "fault vector 14");
        for leak in [format!("{address:x}"), address.to_string()] {
            assert!(!text.contains(&leak));
        }
        assert_eq!(outcome_summary(&[1, 7, 0, 0]), "exited 7");
        assert_eq!(outcome_summary(&[1, u32::MAX as u64, 0, 0]), "exited -1");
        assert_eq!(outcome_summary(&[3, 0, 0, 0]), "killed");
        assert_eq!(outcome_summary(&[9, 0, 0, 0]), "kind 9");
    }

    #[test]
    fn emit_actual_reporting() {
        if std::env::var_os("ABSD_OPLOG_TEST_CHILD").is_none() {
            return;
        }
        info("routine explicit info".into());
        line("unclassified stays warning".into());
        session_exit("conn-zero", crate::conn::Exit::Code(0));
        session_exit("conn-seven", crate::conn::Exit::Code(7));
        session_exit("conn-abnormal", crate::conn::Exit::Abnormal);
        session_exit(
            "conn-fault",
            crate::conn::Exit::Fault(crate::fault::Fault {
                vector: 14,
                address: Some(0x100_0000_0010),
                error: Some(6),
                pc: Some(0x80_0040_1a2b),
            }),
        );
        ending_result(41, true, 2, 0, Ok(true));
        ending_result(42, true, 2, 0, Ok(false));
        ending_result(43, true, 2, 0, Err(std::io::Error::other("wait refused")));
    }
}
