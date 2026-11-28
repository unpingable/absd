#![cfg_attr(target_os = "absd", feature(restricted_std, absd_fs_ext))]

const USAGE: &str =
    "usage: net https-fetch [--timeout SECONDS] HTTPS_URL FILE | https-fetch --sample";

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

#[cfg(target_os = "absd")]
mod native {
    use absd_native_tls_fixture::{
        Hooks, Outcome,
        app_policy::{AppTime, Sample, verify_direct},
        fetch::{self, Fetch, Profile},
    };
    use absd_net::datagram::channel::KernelPipe;
    use ring::digest::{Context, SHA256};
    use std::{
        fs::{self, File},
        io::{self, Read, Write},
        path::{Path, PathBuf},
        sync::Arc,
    };

    const PROFILE: &str = "/etc/https-fetch.conf";
    const ISSUER: &str = "/etc/https-issuer.der";
    const ANCHOR: &str = "/home/operator/.https-time";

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
        if args == ["--sample"] {
            print!(
                "{}",
                fetch::sample_text(sample().ok_or("clock sample refused")?)
            );
            return Ok(());
        }
        let (url, output, timeout_ms) = super::fetch_args(args)?;
        if absd_runtime::nic::handle() != 0 || absd_runtime::has_block_device() {
            return Err("unexpected raw device authority".into());
        }
        let (requests, replies) =
            absd_runtime::netchan::channel(0).ok_or("start with the shell net prefix")?;
        let target = fetch::url(url)?;
        let profile = Profile::parse(text(&input(PROFILE, 4096)?)?)?;
        let issuer = input(ISSUER, 4096)?;
        let time = Arc::new(AppTime::new(
            fetch::anchor(text(&input(ANCHOR, 512)?)?)?,
            sample,
        )?);
        profile.check(&target, &issuer, &time)?;
        let start = absd_runtime::boot_millis();
        let deadline = fetch::deadline(start, timeout_ms)?;

        let mut result = Output::create(Path::new(output))?;
        let report = Fetch {
            target: &target,
            profile: &profile,
            issuer: &issuer,
            time: time.clone(),
        }
        .receive_with_timeout(
            KernelPipe {
                request_reader: replies,
                reply_writer: requests,
            },
            start,
            timeout_ms,
            Hooks {
                now_ms: absd_runtime::boot_millis,
                pause_ms: |_| absd_runtime::sleep_ticks(1),
                // The shell cancels by retiring the child and its issued scope.
                cancelled: || false,
                io_event: |_| {},
                phase_event: |_| {},
            },
            &mut result,
        )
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
        let digest = result.publish(|| {
            let bounds = time.bounds().ok_or("time unavailable before publication")?;
            verify_direct(&issuer, &profile.issuer_spki(), &leaf, &target.host, bounds)?;
            time.checked_after(bounds)
                .ok_or("certificate time interval changed")?;
            let now = absd_runtime::boot_millis();
            if now < start || now >= deadline {
                return Err("fetch deadline before publication");
            }
            Ok(())
        })?;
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
    let result = native::command(&args);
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
}
