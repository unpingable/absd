//! Private post-refusal inspection. No worker, networking or writable mount.
use crate::local_auth::VERIFIER_PATH;
#[cfg(feature = "no-ssh")]
use crate::local_auth::Verifier;
use absd_fs::{Device, Fs, OpenFlags};
use absd_fsd::console_text::render;
use absd_fsd::recovery::Previous;
use zeroize::Zeroize;

use absd_served_core::login_delay;

// Use the SSH worker's parser (including saved_local), input rules and
// comparison. Inspection has no service loop to poll between derivation steps.
#[cfg(not(feature = "no-ssh"))]
#[path = "local_auth.rs"]
#[cfg_attr(not(test), allow(dead_code))] // Enrollment and encoding are worker-only.
mod ssh_auth;
#[cfg(not(feature = "no-ssh"))]
use ssh_auth::Verifier;

#[cfg(not(feature = "no-ssh"))]
impl Verifier {
    fn password(&self) -> bool {
        matches!(self, Self::Passphrase(..))
    }

    fn verify(&self, input: &[u8]) -> bool {
        let Self::Passphrase(salt, _) = self else {
            return self.verify_token(input);
        };
        let Some(mut job) = ssh_auth::Derivation::start(input, *salt) else {
            return false;
        };
        loop {
            if let Some(computed) = job.step() {
                return self.matches(&computed);
            }
        }
    }
}

/// What the first `exit` explains before the operator confirms it.
const EXIT_CHOICE: &str = concat!(
    "After inspection ends, the computer stays on but can do nothing more until it is switched off and on again.\n",
    "Type shutdown to switch off the computer now, or type exit again to end inspection.\n",
    "Any other command continues inspection.\n",
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
enum End {
    Exit = 0,
    Interrupted = 3,
    // Mirrors absd_abi::program::FSD_INSPECTION_SHUTDOWN_STATUS.
    Shutdown = 94,
}

fn read<D: Device>(fs: &mut Fs<D>, path: &[u8], bytes: &mut [u8]) -> Option<usize> {
    let h = fs
        .open(
            path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .ok()?;
    let n = fs.read_at(h, 0, bytes);
    fs.close(h).ok()?;
    n.ok()
}

// SSH always uses /ssh/local-login. No-SSH keeps /accounts/local-login
// even if unreadable or malformed. Only when absent, mirror the V1 token
// migration in accounts::prepare without creating or copying anything.
fn login_verifier<D: Device>(fs: &mut Fs<D>) -> Option<Verifier> {
    let path = VERIFIER_PATH.as_bytes();
    let mut descriptor = [0; 128];
    #[cfg(feature = "no-ssh")]
    match fs.stat(path) {
        Ok(_) => {}
        Err(absd_fs::Error::NotFound) => {
            use absd_fsd::accounts;
            let n = read(fs, accounts::LEGACY_LOCAL_LOGIN, &mut descriptor)?;
            let legacy = &descriptor[..n];
            if !accounts::is_verifier(legacy) {
                return None;
            }
            return Verifier::parse(legacy);
        }
        Err(_) => return None,
    }
    let n = read(fs, path, &mut descriptor)?;
    Verifier::parse(&descriptor[..n])
}

/// The kernel's `transfer` timeout status (`absd_runtime` `ERROR_TIMEOUT`).
const READ_TIMED_OUT: i64 = -110;

/// The next console byte. The local sign-in and the read-only prompt have no
/// idle limit, like the ordinary local console: a slow typist or a
/// screen-reader user keeps a visible prompt for as long as they need. Only
/// the local console reaches the prompt: the keyboard, or a serial line
/// where one is attached (COM1, including BMC serial-over-LAN). The session
/// cannot write, and three refused passwords end it. A timed-out wait is
/// only a poll slice; end of stream and every other error end the session.
fn next_byte(mut read: impl FnMut(&mut [u8; 1]) -> Result<usize, i64>) -> Option<u8> {
    let mut byte = [0];
    loop {
        match read(&mut byte) {
            Ok(1) => return Some(byte[0]),
            Err(READ_TIMED_OUT) => {}
            _ => return None,
        }
    }
}

// Discard a whole overlong or invalid line. Never process its tail as a command.
fn line(input: &mut impl FnMut() -> Option<u8>) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    let mut bad = false;
    loop {
        let Some(byte) = input() else {
            buf.as_mut_slice().zeroize();
            return None;
        };
        match byte {
            b'\n' | b'\r' => {
                if bad {
                    buf.as_mut_slice().zeroize();
                    buf.clear();
                }
                return Some(buf);
            }
            8 | 127 => {
                if let Some(last) = buf.last_mut() {
                    last.zeroize();
                    buf.pop();
                }
            }
            byte @ 32..=126 if buf.len() < 128 => buf.push(byte),
            _ => bad = true,
        }
    }
}

fn session<D: Device>(
    fs: &mut Fs<D>,
    previous: Previous,
    mut input: impl FnMut() -> Option<u8>,
    mut output: impl FnMut(&str) -> bool,
    mut wait_ticks: impl FnMut(u64),
) -> End {
    let Some(verifier) = login_verifier(fs) else {
        return End::Interrupted;
    };
    const ATTEMPTS: u32 = 3;
    for attempt in 1..=ATTEMPTS {
        let prompt = if verifier.password() {
            "Operator password (hidden)> "
        } else {
            "Maintenance token (hidden)> "
        };
        if !output(prompt) {
            return End::Interrupted;
        }
        let Some(mut token) = line(&mut input) else {
            return End::Interrupted;
        };
        let valid = verifier.verify(&token);
        token.as_mut_slice().zeroize();
        if valid {
            break;
        }
        if attempt == ATTEMPTS {
            output("\nLogin refused.\n");
            return End::Interrupted;
        }
        let delay = login_delay::seconds(attempt);
        if !output(&format!("\nLogin refused. Retry in {delay}s.\n")) {
            return End::Interrupted;
        }
        // The native scheduler tick is one millisecond.
        wait_ticks(delay * 1_000);
    }
    let history = match previous {
        Previous::Failed => "The system stopped during use without a confirmed clean shutdown.",
        Previous::NotReady => "The previous startup did not finish.",
        Previous::Ended => {
            "An earlier shutdown finished, but later disk changes may be incomplete."
        }
        Previous::None => "ABSD could not verify a safe starting point for this disk.",
    };
    let status = format!(
        "Read-only inspection. {history}\n\
         Earlier writes may still reach this disk. Shutting down will not restore write access.\n\
         Keep the disk offline after inspection and get help copying your files. Do not reinstall.\n"
    );
    if !output("\n") || !output(&status) {
        return End::Interrupted;
    }
    let help = concat!(
        "Home /home/operator. Commands: status, ls, cat NAME (first 512 bytes).\n",
        "shutdown: Switch off the computer.\n",
        "exit: End inspection. The computer stays on until you switch it off.\n",
    );
    if !output(help) {
        return End::Interrupted;
    }
    let mut leaving = false;
    while output("read-only> ") {
        let Some(bytes) = line(&mut input) else {
            return End::Interrupted;
        };
        let Ok(command) = std::str::from_utf8(&bytes) else {
            return End::Interrupted;
        };
        if !output("\n") {
            return End::Interrupted;
        }
        // Leaving inspection leaves nothing else to do on this boot, so the
        // first exit says so and offers shutdown; a second exit leaves.
        let confirmed_exit = std::mem::take(&mut leaving);
        match command {
            "exit" if confirmed_exit => return End::Exit,
            "exit" => {
                leaving = true;
                if !output(EXIT_CHOICE) {
                    return End::Interrupted;
                }
            }
            "shutdown" => return End::Shutdown,
            "status" => {
                if !output(&status) {
                    return End::Interrupted;
                }
            }
            "ls" => match fs.read_dir(b"/home/operator") {
                Ok(entries) => {
                    for (name, attr) in entries {
                        if !output(&format!("{} {}\n", attr.size, render(&name))) {
                            return End::Interrupted;
                        }
                    }
                }
                Err(_) => {
                    if !output("Home unavailable.\n") {
                        return End::Interrupted;
                    }
                }
            },
            _ => {
                let Some(name) = command
                    .strip_prefix("cat ")
                    .filter(|s| !matches!(*s, "" | "." | "..") && !s.contains('/'))
                else {
                    if !output(help) {
                        return End::Interrupted;
                    }
                    continue;
                };
                let path = format!("/home/operator/{name}");
                let mut buf = [0; 512];
                let Some(n) = read(fs, path.as_bytes(), &mut buf) else {
                    if !output("File unavailable.\n") {
                        return End::Interrupted;
                    }
                    continue;
                };
                if !output(&format!("{}\n", render(&buf[..n]))) {
                    return End::Interrupted;
                }
            }
        }
    }
    End::Interrupted
}

#[cfg(target_os = "absd")]
pub fn run() -> ! {
    use absd_fsd::{recovery, write_guard};
    use absd_runtime::{read_within, startup_stream_handles, storage, write_within};
    let inspect = || -> Option<End> {
        let (input, output) = startup_stream_handles()?;
        storage::mount(false, false).ok()?;
        let mut fs = storage::take_mounted()?;
        let Err(recovery::Refusal::Unfenced(previous)) =
            write_guard::assess(&mut fs, write_guard::Resume::Never)
        else {
            return None;
        };
        Some(session(
            &mut fs,
            previous,
            || next_byte(|byte| read_within(input, byte, 30000)),
            |text| {
                let mut data = text.as_bytes();
                while !data.is_empty() {
                    match write_within(output, data, 500) {
                        Ok(n) if n > 0 => data = &data[n..],
                        _ => return false,
                    }
                }
                true
            },
            absd_runtime::sleep_ticks,
        ))
    };
    std::process::exit(inspect().unwrap_or(End::Interrupted) as i32)
}
#[cfg(test)]
#[path = "readonly_test.rs"]
mod tests;
