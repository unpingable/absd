#![cfg_attr(target_os = "absd", feature(restricted_std, absd_fs_ext))]

const USAGE: &str = "usage: net https-fetch [--timeout SECONDS] HTTPS_URL FILE\n       net https-fetch --trust\n       net https-fetch --redirect HOST HTTPS_URL | net https-fetch --follow HOST SHA256 FILE";

#[cfg(any(test, target_os = "absd"))]
fn fetch_args(args: &[String]) -> Result<(&str, &str, u64), &'static str> {
    use absd_native_tls_fixture::fetch::{MAX_TIMEOUT_MS, TIMEOUT_MS};

    match args {
        [url, file] if !url.starts_with('-') => Ok((url, file, TIMEOUT_MS)),
        [flag, seconds, url, file] if flag == "--timeout" => {
            let millis = seconds
                .parse::<u64>()
                .ok()
                .filter(|_| seconds.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|value| value.checked_mul(1000))
                .filter(|value| (1000..=MAX_TIMEOUT_MS).contains(value))
                .ok_or("timeout must be an integer from 1 to 60 seconds")?;
            Ok((url, file, millis))
        }
        _ => Err(USAGE),
    }
}

#[cfg(any(test, target_os = "absd"))]
fn destination(bytes: &[u8], host: &str) -> Result<absd_net::appnet::http::Url, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid redirect target")?;
    let target = absd_native_tls_fixture::fetch::url(text)?;
    if target.port != 443 || target.host != host {
        return Err("redirect outside requested host on port 443");
    }
    Ok(target)
}

#[cfg(any(test, target_os = "absd"))]
fn handoff(bytes: &[u8], host: &str) -> Result<absd_net::appnet::http::Url, &'static str> {
    // Detect a first command killed partway through the pipe write.
    destination(bytes.strip_suffix(b"\n").ok_or("incomplete redirect")?, host)
}

#[cfg(any(test, target_os = "absd"))]
fn check_digest(expected: &str, actual: &str) -> Result<(), &'static str> {
    if expected.len() != 64
        || !expected.bytes().all(|b| b.is_ascii_hexdigit())
        || !expected.eq_ignore_ascii_case(actual)
    {
        return Err("SHA-256 mismatch");
    }
    Ok(())
}

#[cfg(target_os = "absd")]
mod native {
    use absd_native_tls_fixture::{
        Hooks, Outcome,
        app_policy::Sample,
        fetch::{self, Civil, Fetch, Mode, Profile, Trust},
        roots,
    };
    use absd_net::{appnet::Client, datagram::channel::KernelPipe};
    use absd_runtime::civil_clock;
    use ring::digest::{Context, SHA256};
    use std::{
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        sync::Arc,
    };

    const PROFILE: &str = "/etc/https-fetch.conf";
    const ISSUER: &str = "/etc/https-issuer.der";
    const _: () = assert!(
        fetch::CLOCK_RTC == civil_clock::RTC
            && fetch::CLOCK_MANUAL == civil_clock::MANUAL
            && fetch::CLOCK_SNTP_UNAUTHENTICATED == civil_clock::SNTP_UNAUTHENTICATED
            && fetch::MIN_RTC_UNIX_SECONDS == civil_clock::MIN_RTC_UNIX_SECONDS
    );

    fn sample() -> Option<Sample> {
        Some(Sample {
            boot: absd_runtime::boot_id().ok()?,
            pit_ms: absd_runtime::boot_millis(),
            rtc_s: absd_runtime::hardware_rtc_seconds().ok()?,
        })
    }

    fn input(path: &str, limit: u64) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("{path}: {e}"))?;
        if bytes.is_empty() || bytes.len() as u64 > limit {
            return Err(format!("{path}: invalid input length"));
        }
        Ok(bytes)
    }

    /// Whether `path` exists. Only a plain "not found" counts as absent;
    /// any other answer refuses, so an unreadable profile is never taken
    /// for no profile.
    fn present(path: &str) -> Result<bool, String> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    fn selected() -> Result<Mode, String> {
        Ok(fetch::mode(present(PROFILE)?, present(ISSUER)?)?)
    }

    /// The profile file and the issuer certificate, when this command sees
    /// a pinned profile.
    fn provisioned() -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
        Ok(match selected()? {
            Mode::Pinned => Some((input(PROFILE, 4096)?, input(ISSUER, 4096)?)),
            Mode::RootStore => None,
        })
    }

    /// `--trust`: what decides a certificate. It asks the issuer, so it
    /// needs the `net` prefix; it resolves and connects to nothing.
    pub fn trust() -> Result<(), String> {
        absd_runtime::link_anchor();
        let (requests, replies) =
            absd_runtime::netchan::channel(0).ok_or("start with the shell net prefix")?;
        let files = provisioned()?;
        let profile = match &files {
            Some((profile, _)) => Some(Profile::parse(text(profile)?)?),
            None => None,
        };
        let trust = match (&files, &profile) {
            (Some((profile_file, issuer)), Some(profile)) => Trust::Pinned {
                profile,
                profile_file,
                issuer,
            },
            _ => Trust::Roots(roots::builtin()?),
        };
        let mut client = Client::attach(
            KernelPipe {
                request_reader: replies,
                reply_writer: requests,
            },
            |_| absd_runtime::sleep_ticks(1),
            5000,
        )
        .map_err(|e| format!("network scope: {e:?}"))?;
        fetch::confirm(&mut client, &trust).map_err(|e| e.to_string())?;
        match trust {
            Trust::Pinned { .. } => {
                println!("https-fetch trust: pinned issuer, {PROFILE} and {ISSUER}");
            }
            Trust::Roots(store) => println!(
                "https-fetch trust: built-in root store, {} roots, sha256={}, {}",
                store.len(),
                roots::SHA256,
                roots::SOURCE
            ),
        }
        Ok(())
    }

    fn text(bytes: &[u8]) -> Result<&str, &'static str> {
        std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 in configuration")
    }

    struct Output {
        path: PathBuf,
        staging: PathBuf,
        file: File,
        hash: Context,
        cleanup: bool,
    }

    impl Output {
        fn create(path: &Path) -> Result<Self, String> {
            if path.file_name().is_none() {
                return Err("an output filename is required".into());
            }
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("output lookup: {e}")),
                Ok(_) => return Err("output already exists".into()),
            }
            let mut id = [0; 16];
            getrandom::getrandom(&mut id).map_err(|_| "staging name entropy unavailable")?;
            let staging = path.with_file_name(format!(".https-fetch-{}.stage", fetch::hex(&id)));
            let file = File::create_new(&staging).map_err(|e| format!("output staging: {e}"))?;
            Ok(Self {
                path: path.into(),
                staging,
                file,
                hash: Context::new(&SHA256),
                cleanup: true,
            })
        }

        fn publish(
            mut self,
            guard: impl FnOnce() -> Result<(), &'static str>,
        ) -> Result<String, String> {
            self.file
                .sync_all()
                .map_err(|e| format!("output sync: {e}"))?;
            guard()?;
            match std::os::absd::fs::rename_noreplace(&self.staging, &self.path) {
                Ok(()) => self.cleanup = false,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err("output already exists".into());
                }
                Err(e) => {
                    self.cleanup = false;
                    return Err(format!(
                        "output rename refused or unknown: {e}. Staging: {}",
                        self.staging.display()
                    ));
                }
            }
            Ok(fetch::hex(self.hash.clone().finish().as_ref()))
        }
    }

    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let n = self.file.write(bytes)?;
            self.hash.update(&bytes[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file.flush()
        }
    }

    impl Drop for Output {
        fn drop(&mut self) {
            if self.cleanup {
                if let Err(e) = fs::remove_file(&self.staging) {
                    eprintln!(
                        "https-fetch: staging cleanup {}: {e}",
                        self.staging.display()
                    );
                }
            }
        }
    }

    pub fn command(args: &[String]) -> Result<(), String> {
        absd_runtime::link_anchor();
        // A separate process per request keeps each issuer scope single-use.
        // The pipe carries only a bounded URL, never a socket or a grant.
        let (target, output, timeout_ms, redirect, expected) = match args {
            [flag, host, url] if flag == "--redirect" => {
                (fetch::url(url)?, None, fetch::TIMEOUT_MS, Some(host), None)
            }
            [flag, host, digest, file] if flag == "--follow" => {
                let mut bytes = Vec::new();
                io::stdin()
                    .take(1302)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "reading redirect failed")?;
                (
                    super::handoff(&bytes, host)?,
                    Some(file.as_str()),
                    fetch::TIMEOUT_MS,
                    None,
                    Some(digest),
                )
            }
            _ => {
                let (url, file, timeout) = super::fetch_args(args)?;
                (fetch::url(url)?, Some(file), timeout, None, None)
            }
        };
        if absd_runtime::nic::handle() != 0 || absd_runtime::has_block_device() {
            return Err("unexpected raw device authority".into());
        }
        let (requests, replies) =
            absd_runtime::netchan::channel(0).ok_or("start with the shell net prefix")?;

        let files = provisioned()?;
        let profile = match &files {
            Some((profile, _)) => Some(Profile::parse(text(profile)?)?),
            None => None,
        };
        let trust = match (&files, &profile) {
            (Some((profile_file, issuer)), Some(profile)) => Trust::Pinned {
                profile,
                profile_file,
                issuer,
            },
            _ => Trust::Roots(roots::builtin()?),
        };
        let civil = civil_clock::info().map_err(|e| format!("system clock unavailable ({e})"))?;
        let time = Arc::new(fetch::system_time(
            Civil {
                source: civil.source,
                unix_ns: civil.unix_ns,
            },
            sample,
        )?);
        trust.check(&target, &time)?;
        let start = absd_runtime::boot_millis();
        let deadline = fetch::deadline(start, timeout_ms)?;

        let mut result = output
            .map(|file| Output::create(Path::new(file)))
            .transpose()?;
        let fetch = Fetch {
            target: &target,
            trust: trust.clone(),
            time: time.clone(),
        };
        let pipe = KernelPipe {
            request_reader: replies,
            reply_writer: requests,
        };
        let hooks = Hooks {
            now_ms: absd_runtime::boot_millis,
            pause_ms: |_| absd_runtime::sleep_ticks(1),
            // The shell cancels by retiring the child and its issued scope.
            cancelled: || false,
            io_event: |_| {},
            phase_event: |_| {},
        };
        let report = match &mut result {
            Some(file) => fetch.receive_with_timeout(pipe, start, timeout_ms, hooks, file),
            None => fetch.receive_location(pipe, start, timeout_ms, hooks),
        }
        .map_err(|e| e.to_string())?;
        if report.outcome != Outcome::Success {
            return Err(format!(
                "{} phase={} TLS={} HTTP={} transport={:?}",
                report.outcome.code(),
                report.phase.code(),
                report.tls_error_code.unwrap_or("-"),
                report.http_error_code.unwrap_or("-"),
                report.native_error
            ));
        }
        let leaf = report.leaf_der.ok_or("missing authenticated certificate")?;
        let guard = || {
            let bounds = time.bounds().ok_or("time unavailable before publication")?;
            trust.verify(&leaf, &report.intermediates_der, &target.host, bounds)?;
            time.checked_after(bounds)
                .ok_or("certificate time interval changed")?;
            let now = absd_runtime::boot_millis();
            if now < start || now >= deadline {
                return Err("fetch deadline before publication");
            }
            Ok(())
        };
        if let Some(host) = redirect {
            let bytes = report.document.ok_or("missing redirect")?;
            super::destination(&bytes, host)?;
            guard()?;
            let mut out = io::stdout().lock();
            out.write_all(&bytes)
                .and_then(|()| out.write_all(b"\n"))
                .and_then(|()| out.flush())
                .map_err(|_| "redirect output failed")?;
            return Ok(());
        }
        let result = result.ok_or("missing output")?;
        if let Some(expected) = expected {
            super::check_digest(expected, &fetch::hex(result.hash.clone().finish().as_ref()))?;
        }
        let digest = result.publish(guard)?;
        println!("https-fetch bytes={} sha256={digest}", report.http_body);
        Ok(())
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args().skip(1).take(5).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    #[cfg(target_os = "absd")]
    let result = if args == ["--trust"] {
        native::trust()
    } else {
        native::command(&args)
    };
    #[cfg(not(target_os = "absd"))]
    let result: Result<(), String> = Err("https-fetch requires the ABSD application grant".into());
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("https-fetch: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_hop_is_a_single_https_authority() {
        let host = "release-assets.githubusercontent.com";
        let target = destination(
            b"https://release-assets.githubusercontent.com/a?x=y%20z&n=1",
            host,
        )
        .unwrap();
        assert_eq!(target.path, "/a?x=y%20z&n=1");
        let line = b"https://release-assets.githubusercontent.com/a?x=y%20z&n=1\n";
        assert_eq!(handoff(line, host).unwrap(), target);
        for end in 0..line.len() {
            assert!(handoff(&line[..end], host).is_err());
        }
        assert!(handoff(&[line.as_slice(), line.as_slice()].concat(), host).is_err());
        for bad in [
            "http://release-assets.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com.other/a",
            "https://release-assets.githubusercontent.com@other/a",
            "https://release-assets.githubusercontent.com:8443/a",
            "https://release-assets.githubusercontent.com/a\\x",
            "https://release-assets.githubusercontent.com/a#x",
            "https://release-assets.githubusercontent.com/a\r\n",
            "/a",
            "//other/a",
            "",
            "https://127.0.0.1/",
        ] {
            assert!(destination(bad.as_bytes(), host).is_err(), "{bad}");
        }
    }

    #[test]
    fn supplied_digest_must_match_whole_file() {
        let hash = "ab".repeat(32);
        assert!(check_digest(&hash.to_uppercase(), &hash).is_ok());
        for wrong in [
            String::new(),
            hash[1..].into(),
            "ac".repeat(32),
            "gg".repeat(32),
        ] {
            assert!(check_digest(&wrong, &hash).is_err());
        }
    }

    fn fetch(args: &[&str]) -> Result<(String, String, u64), &'static str> {
        let args: Vec<_> = args.iter().map(|arg| arg.to_string()).collect();
        fetch_args(&args).map(|(url, file, timeout)| (url.into(), file.into(), timeout))
    }

    #[test]
    fn fetch_timeout_is_an_explicit_bounded_override() {
        let url = "https://sources.example/archive";
        assert_eq!(fetch(&[url, "archive"]).unwrap().2, 10_000);
        assert_eq!(
            fetch(&["--timeout", "60", url, "archive"]).unwrap().2,
            60_000
        );
        assert_eq!(fetch(&["--timeout", "1", url, "archive"]).unwrap().2, 1_000);
        for invalid in ["0", "61", "+30", "1.5", "999999999999999999999"] {
            assert!(
                fetch(&["--timeout", invalid, url, "archive"]).is_err(),
                "{invalid}"
            );
        }
        assert!(fetch(&["--timeout", "30", url]).is_err());
        assert!(fetch(&["--timeout", "30", url, "archive", "extra"]).is_err());
    }

    #[test]
    fn no_file_or_argument_supplies_validity_time() {
        // The retired spellings are assembled here, so this file does not
        // contain them, and the source is read from disk: the TLS source
        // gate admits neither compile-time concatenation nor inclusion.
        let join = |parts: [&str; 2]| parts.concat();
        assert!(fetch(&[join(["--sam", "ple"]).as_str()]).is_err());
        assert!(!USAGE.contains("sample"));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/bin/https_fetch.rs");
        let source = std::fs::read_to_string(path).unwrap();
        for retired in [
            join([".https", "-time"]),
            join(["/ho", "me/"]),
            join(["fetch::", "anchor"]),
            join(["--sam", "ple"]),
        ] {
            assert!(!source.contains(&retired), "{retired}");
        }
        assert!(source.contains(&join(["fetch::", "system_time("])));
    }
}
