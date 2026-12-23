use absd_fs::{Device, Error, Fs, SECTOR};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use super::End;

#[derive(Clone, Default)]
struct Disk(Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>, bool);
impl Device for Disk {
    fn sectors(&self) -> u64 {
        4096
    }
    fn read(&mut self, n: u64, out: &mut [u8; SECTOR]) -> Result<(), Error> {
        *out = self.0.borrow().get(&n).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, n: u64, data: &[u8; SECTOR]) -> Result<(), Error> {
        assert!(!self.1);
        self.0.borrow_mut().insert(n, *data);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        assert!(!self.1);
        Ok(())
    }
}

fn reject_unusable_verifier(descriptor: Option<&[u8]>) {
    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    fs.mkdir(b"/ssh").unwrap();
    if let Some(descriptor) = descriptor {
        fs.replace_file(b"/ssh/local-login", descriptor).unwrap();
    }
    fs.sync().unwrap();
    drop(fs);

    disk.1 = true;
    let mut fs = Fs::mount(disk, false).unwrap();
    assert_eq!(
        super::session(
            &mut fs,
            super::Previous::Failed,
            || panic!("read input without a verifier"),
            |_| panic!("wrote a session prompt without a verifier"),
            |_| panic!("scheduled a login retry without a verifier"),
        ),
        End::Interrupted,
    );
}

#[test]
fn missing_local_login_interrupts_inspection() {
    reject_unusable_verifier(None);
}

#[test]
fn malformed_local_login_interrupts_inspection() {
    reject_unusable_verifier(Some(b"ABSD-LOCAL-1 operator corrupt\n"));
}

#[test]
fn interrupted_login_can_read_home_without_any_write_or_flush() {
    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    for dir in ["/home", "/home/operator", "/ssh"] {
        fs.mkdir(dir.as_bytes()).unwrap();
    }
    fs.replace_file(b"/home/operator/proof", b"saved content")
        .unwrap();
    fs.replace_file(b"/ssh/other", b"private material").unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let digest = Sha256::digest(token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs.replace_file(
        b"/ssh/local-login",
        format!("ABSD-LOCAL-1 operator {digest}\n").as_bytes(),
    )
    .unwrap();
    fs.sync().unwrap();
    drop(fs);
    disk.1 = true;
    let mut fs = Fs::mount(disk, false).unwrap();
    let mut run = |input: String, delays: &[u64], output_ok: bool| {
        let mut waits = Vec::new();
        let mut bytes = input.bytes();
        let mut out = String::new();
        let end = super::session(
            &mut fs,
            super::Previous::Failed,
            || bytes.next(),
            |s| {
                out.push_str(s);
                output_ok || !out.ends_with("read-only> \n")
            },
            |ticks| waits.push(ticks),
        );
        assert_eq!(waits, delays);
        assert!(
            !out.contains(token) && !out.contains(&digest) && !out.contains("private material")
        );
        (end, out)
    };
    let (end, out) = run(
        "shutdown\nshutdown\nshutdown\n".into(),
        &[2_000, 4_000],
        true,
    );
    assert_eq!(end, End::Interrupted);
    assert!(!out.contains("read-only> "), "{out}");
    assert!(
        !run(
            format!("{token}{}\ncat proof\n", "x".repeat(256)),
            &[2_000, 4_000],
            true,
        )
        .1
        .contains("saved content")
    );
    assert!(
        !run(
            format!("bad\nbad\nbad\n{token}\ncat proof\n"),
            &[2_000, 4_000],
            true,
        )
        .1
        .contains("saved content")
    );
    let (end, out) = run(
        format!(
            "bad\n{token}\nstatus\nls\ncat ../../ssh/other\ncat /ssh/other\nrm proof\ncat proof\nexit\nexit\n"
        ),
        &[2_000],
        true,
    );
    assert!(
        out.contains("Login refused")
            && out
                .matches("Earlier writes may still reach this disk.")
                .count()
                == 2
            && out
                .matches("Shutting down will not restore write access.")
                .count()
                == 2
            && out.contains("Keep the disk offline")
            && out.contains("Do not reinstall")
            && out.contains("stopped during use")
            && out.contains("proof")
            && out.contains("saved content"),
        "{out}"
    );
    assert!(
        out.contains("exit: End inspection. The computer stays on until you switch it off.\n"),
        "{out}"
    );
    assert!(
        out.contains("shutdown: Switch off the computer.\n"),
        "{out}"
    );
    assert_eq!(end, End::Exit);
    let (end, out) = run(
        format!("{token}\nexit\nexit\nshutdown\ncat proof\n"),
        &[],
        true,
    );
    assert_eq!(end, End::Exit);
    assert!(!out.contains("saved content"), "{out}");
    // The first exit explains the end state and offers shutdown instead.
    let (end, out) = run(format!("{token}\nexit\nshutdown\n"), &[], true);
    assert_eq!(end, End::Shutdown);
    assert!(out.contains(super::EXIT_CHOICE), "{out}");
    // Anything else between the two cancels leaving.
    let (end, out) = run(format!("{token}\nexit\ncat proof\nexit\n"), &[], true);
    assert_eq!(end, End::Interrupted);
    assert!(out.contains("saved content"), "{out}");
    assert_eq!(out.matches(super::EXIT_CHOICE).count(), 2, "{out}");
    let (end, out) = run(format!("{token}\nshutdown\ncat proof\n"), &[], true);
    assert_eq!(end, End::Shutdown);
    assert!(!out.contains("saved content"), "{out}");
    assert_eq!(
        run(format!("{token}\n{}shutdown\n", " ".repeat(128)), &[], true).0,
        End::Interrupted
    );
    assert_eq!(
        run(format!("{token}\nshutdown\n"), &[], false).0,
        End::Interrupted
    );
}

#[test]
fn idle_sign_in_waits_without_a_silent_timeout() {
    // A screen-reader user's pause: many timed-out poll slices, then input.
    let mut script = vec![Err(super::READ_TIMED_OUT); 1_000];
    script.push(Ok(1));
    let mut polls = script.into_iter();
    let got = super::next_byte(|byte| {
        let step = polls.next().expect("read after the byte arrived");
        if step == Ok(1) {
            byte[0] = b'x';
        }
        step
    });
    assert_eq!(got, Some(b'x'));
    assert_eq!(polls.next(), None);
    // End of stream and other errors still end the session, on the first
    // read: a scripted second read fails at once instead of hanging.
    assert_eq!(super::next_byte(scripted(&[Ok(0)])), None);
    assert_eq!(super::next_byte(scripted(&[Err(-5)])), None);
    assert_eq!(super::next_byte(scripted(&[Err(-1)])), None);
}

/// A read source that returns `steps` in order and panics on any read past
/// them, so a reader that retries a terminal result fails instead of hanging.
fn scripted(steps: &[Result<usize, i64>]) -> impl FnMut(&mut [u8; 1]) -> Result<usize, i64> {
    let mut steps = steps.iter().copied();
    move |byte| {
        let step = steps.next().expect("read past the end of the script");
        if step == Ok(1) {
            byte[0] = b'x';
        }
        step
    }
}

#[test]
fn slow_password_entry_signs_in() {
    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    for dir in ["/home", "/home/operator", "/ssh"] {
        fs.mkdir(dir.as_bytes()).unwrap();
    }
    let token = "0123456789abcdef0123456789abcdef";
    let digest = Sha256::digest(token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs.replace_file(
        b"/ssh/local-login",
        format!("ABSD-LOCAL-1 operator {digest}\n").as_bytes(),
    )
    .unwrap();
    fs.sync().unwrap();
    drop(fs);
    disk.1 = true;
    let mut fs = Fs::mount(disk, false).unwrap();
    // Each byte arrives after more than the old 30 s per-byte bound.
    let mut bytes = format!("{token}\nshutdown\n").into_bytes().into_iter();
    let mut pending = 0;
    let mut out = String::new();
    let end = super::session(
        &mut fs,
        super::Previous::Failed,
        || {
            super::next_byte(|byte| {
                if pending < 31 {
                    pending += 1;
                    return Err(super::READ_TIMED_OUT);
                }
                pending = 0;
                byte[0] = bytes.next().expect("read past the end of the script");
                Ok(1)
            })
        },
        |s| {
            out.push_str(s);
            true
        },
        |_| panic!("no retry delay after a correct password"),
    );
    assert_eq!(end, End::Shutdown, "{out}");
    assert!(out.contains("read-only> "), "{out}");
}

#[test]
fn inspection_shutdown_preserves_an_interrupted_start_until_authorized_resume() {
    use absd_fsd::recovery::{self, Previous, Refusal};
    use absd_fsd::resume;
    use absd_fsd::write_guard::{self as guard, Resume, State};

    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/ssh").unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let digest = Sha256::digest(token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    fs.replace_file(
        b"/ssh/local-login",
        format!("ABSD-LOCAL-1 operator {digest}\n").as_bytes(),
    )
    .unwrap();
    fs.replace_file(guard::PATH, &State::Fresh.bytes()).unwrap();
    fs.replace_file(resume::PATH, &resume::none()).unwrap();
    fs.sync().unwrap();
    let admission = guard::assess(&mut fs, Resume::Never).unwrap();
    guard::begin(&mut fs, admission).unwrap();
    let (ledger, _) = recovery::charge(&mut fs, &[b'1'; 32]).unwrap();
    drop(fs); // cut before readiness

    disk.1 = true; // panic on any write or flush
    let mut reader = Fs::mount(disk.clone(), false).unwrap();
    let Err(Refusal::Unfenced(previous)) = guard::assess(&mut reader, Resume::Allowed) else {
        panic!("interrupted start was not fenced");
    };
    let mut input = format!("{token}\nshutdown\n").into_bytes().into_iter();
    let mut output = String::new();
    let end = super::session(
        &mut reader,
        previous,
        || input.next(),
        |text| {
            output.push_str(text);
            true
        },
        |_| panic!(),
    );
    assert_eq!(end, End::Shutdown);
    drop(reader);
    let mut reader = Fs::mount(disk.clone(), false).unwrap();
    assert_eq!(
        guard::assess(&mut reader, Resume::Allowed),
        Err(Refusal::Unfenced(Previous::NotReady))
    );

    // Model the independent S-R1 host act on an exclusively held regular
    // image. Neither inspection nor S5 creates this authorization.
    let record = resume::Record {
        id: [b'a'; 32],
        fs: reader.fs_id(),
        seq: reader.sequence(),
        image: reader.image_digest(),
        ledger_seq: ledger.seq,
        ledger_boot: ledger.boot,
        previous,
        time: 1,
    };
    drop(reader);
    disk.1 = false;
    let mut host = Fs::mount(disk.clone(), true).unwrap();
    host.transition_sector_marker(resume::PATH, &resume::none(), &resume::encode(&record))
        .unwrap();
    drop(host);
    let mut reader = Fs::mount(disk.clone(), false).unwrap();
    let admission = guard::assess(&mut reader, Resume::Allowed).unwrap();
    drop(reader);
    let mut writer = Fs::mount(disk.clone(), true).unwrap();
    guard::begin(&mut writer, admission).unwrap();
    assert_eq!(resume::read(&mut writer).unwrap(), Some(resume::Slot::None));
    let next = [b'2'; 32];
    recovery::charge(&mut writer, &next).unwrap();
    writer.replace_file(b"/var/proof", b"saved").unwrap();
    writer.sync().unwrap();
    drop(writer);
    let mut reader = Fs::mount(disk, false).unwrap();
    let mut proof = [0; 5];
    assert_eq!(super::read(&mut reader, b"/var/proof", &mut proof), Some(5));
    assert_eq!(&proof, b"saved");
    assert!(
        output.contains("previous startup did not finish"),
        "{output}"
    );
}

fn recovery_disk(ssh: Option<&[u8]>, accounts: Option<&[u8]>) -> Fs<Disk> {
    let mut disk = Disk::default();
    absd_fs::format(&mut disk, 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    if let Some(record) = ssh {
        fs.mkdir(b"/ssh").unwrap();
        fs.replace_file(b"/ssh/local-login", record).unwrap();
    }
    if let Some(record) = accounts {
        fs.mkdir(b"/accounts").unwrap();
        fs.replace_file(b"/accounts/local-login", record).unwrap();
    }
    fs.sync().unwrap();
    drop(fs);
    disk.1 = true;
    Fs::mount(disk, false).unwrap()
}

fn check_recovery(mut fs: Fs<Disk>, rejected: &str, accepted: &str) {
    let mut input = format!("{rejected}\n{accepted}\nshutdown\n")
        .into_bytes()
        .into_iter();
    let mut output = String::new();
    let mut delays = Vec::new();
    let end = super::session(
        &mut fs,
        super::Previous::Failed,
        || input.next(),
        |s| {
            output.push_str(s);
            true
        },
        |ticks| delays.push(ticks),
    );
    assert_eq!(end, End::Shutdown);
    assert_eq!(delays, [2_000]);
    assert_eq!(output.matches("Login refused").count(), 1);
    assert_eq!(output.matches("read-only> ").count(), 1);
    assert!(!output.contains(rejected) && !output.contains(accepted));
}

#[cfg(not(feature = "no-ssh"))]
#[test]
fn recovery_after_binary_password_change() {
    use absd_fsd::write_guard;
    use base64::{Engine, engine::general_purpose::STANDARD};

    // Installer vector from served-core, saved by the password-change encoder.
    let mut data = [0; 48];
    STANDARD
        .decode_slice(
            "AAECAwQFBgcICQoLDA0OD7Py+YmSlQkKtWycY0glMZvaElzVdPZs53U6MSRkL+GN",
            &mut data,
        )
        .unwrap();
    let record = write_guard::local_record(&data);
    check_recovery(
        recovery_disk(Some(&record), None),
        "previous test phrase",
        "example test phrase",
    );
}

#[cfg(feature = "no-ssh")]
fn token_record(token: &str) -> String {
    let digest = Sha256::digest(token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    format!("ABSD-LOCAL-1 operator {digest}\n")
}

#[cfg(feature = "no-ssh")]
#[test]
fn recovery_accounts_only() {
    let current = "0123456789abcdef0123456789abcdef";
    let record = token_record(current);
    check_recovery(recovery_disk(None, Some(record.as_bytes())), "bad", current);
}

#[cfg(feature = "no-ssh")]
#[test]
fn recovery_accounts_precede_divergent_legacy() {
    let old = "000102030405060708090a0b0c0d0e0f";
    let current = "0123456789abcdef0123456789abcdef";
    let legacy = token_record(old);
    let accounts = token_record(current);
    check_recovery(
        recovery_disk(Some(legacy.as_bytes()), Some(accounts.as_bytes())),
        old,
        current,
    );
    // A malformed accounts file must not re-enable the legacy credential.
    let mut fs = recovery_disk(Some(legacy.as_bytes()), Some(b"broken"));
    assert_eq!(
        super::session(
            &mut fs,
            super::Previous::Failed,
            || panic!("unexpected input"),
            |_| panic!("unexpected prompt"),
            |_| panic!("unexpected delay"),
        ),
        End::Interrupted,
    );
}

#[cfg(feature = "no-ssh")]
#[test]
fn recovery_does_not_import_legacy_password() {
    // Writable accounts preparation imports only V1 tokens.
    reject_unusable_verifier(Some(
        b"ABSD-LOCAL-2 operator AAECAwQFBgcICQoLDA0OD7Py+YmSlQkKtWycY0glMZvaElzVdPZs53U6MSRkL+GN\n",
    ));
}
