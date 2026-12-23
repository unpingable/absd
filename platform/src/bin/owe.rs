#![cfg_attr(target_os = "absd", feature(restricted_std))]

#[cfg(target_os = "absd")] // Native item transport.
#[path = "../item_command.rs"]
mod item_command;

#[cfg(any(target_os = "absd", test))]
use absd_fs::OpenFlags;
#[cfg(any(target_os = "absd", test))]
use absd_fsd::journal::Store;
#[cfg(any(target_os = "absd", test))]
use absd_utils::owe::MAX_HEALTH_BYTES;
#[cfg(target_os = "absd")]
use absd_utils::owe::{ACQUISITION_LIMIT_TICKS, observe, unavailable};
use absd_utils::owe::{HELP, Observation, Options, parse, render, unavailable_without_boot};
use std::io::Write as _;

#[cfg(any(target_os = "absd", test))]
const PATH: &[u8] = b"/var/log/journal-health";

#[cfg(any(target_os = "absd", test))]
fn read_sample<S: Store>(store: &mut S) -> Result<Vec<u8>, String> {
    let handle = store
        .open(
            PATH,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .map_err(|error| format!("open journal-health: {error:?}"))?;
    let mut bytes = vec![0; MAX_HEALTH_BYTES + 1];
    let mut used = 0;
    let mut failure = None;
    while used < bytes.len() {
        match store.read_at(handle, used as u64, &mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(error) => {
                failure = Some(format!("read journal-health: {error:?}"));
                break;
            }
        }
    }
    if let Err(error) = store.close(handle)
        && failure.is_none()
    {
        failure = Some(format!("close journal-health: {error:?}"));
    }
    if let Some(error) = failure {
        return Err(error);
    }
    if used > MAX_HEALTH_BYTES {
        return Err(format!("journal-health exceeds {MAX_HEALTH_BYTES} bytes"));
    }
    bytes.truncate(used);
    Ok(bytes)
}

#[cfg(target_os = "absd")]
fn native_observation() -> Observation {
    let started = absd_runtime::ticks();
    let expected_boot = match absd_runtime::boot_id() {
        Ok(boot) => boot,
        Err(error) => {
            return unavailable_without_boot(
                &format!("boot identity refused: {error}"),
                absd_runtime::ticks().saturating_sub(started),
            );
        }
    };
    let deadline = std::rc::Rc::new(std::cell::Cell::new(
        started.saturating_add(ACQUISITION_LIMIT_TICKS),
    ));
    let now = absd_runtime::ticks();
    if now >= deadline.get() {
        return unavailable(
            "journal-health acquisition deadline expired",
            expected_boot,
            now.saturating_sub(started),
        );
    }
    if let Err(refusal) = absd_runtime::fsd::check_server_before(0, false, deadline.get()) {
        return unavailable(
            &refusal.line(),
            expected_boot,
            absd_runtime::ticks().saturating_sub(started),
        );
    }
    let rpc_deadline = deadline.clone();
    let mut store = absd_fsd::journal_rpc::RpcStore::new(move |frame| {
        let now = absd_runtime::ticks();
        absd_fsd::journal_rpc::bounded_request(frame, now, rpc_deadline.get(), |frame, ticks| {
            let operation_deadline = now.saturating_add(ticks).min(rpc_deadline.get());
            absd_runtime::fsd::request_on_before(0, frame, operation_deadline)
        })
    });
    let result = read_sample(&mut store);
    let acquisition_ticks = absd_runtime::ticks().saturating_sub(started);
    match result {
        Ok(bytes) => observe(&bytes, expected_boot, acquisition_ticks),
        Err(error) => unavailable(&error, expected_boot, acquisition_ticks),
    }
}

#[cfg(not(target_os = "absd"))]
fn native_observation() -> Observation {
    unavailable_without_boot("native journal-health acquisition requires ABSD", 0)
}

fn emit(bytes: &[u8]) -> std::io::Result<()> {
    let mut output = std::io::stdout().lock();
    output.write_all(bytes)?;
    output.flush()
}

fn main() {
    #[cfg(target_os = "absd")]
    absd_runtime::link_anchor();
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(target_os = "absd")] // Native item transport.
    if args.first().is_some_and(|arg| arg == "item") {
        item_command::run(absd_runtime::observation::item::Question::Owe, &args);
    }
    match parse(&args) {
        Ok(Options::Help) => {
            if emit(HELP.as_bytes()).is_err() {
                std::process::exit(74);
            }
        }
        Ok(Options::Logd) => {
            let observation = native_observation();
            match render(&observation) {
                Ok((bytes, exit)) => {
                    if emit(&bytes).is_err() {
                        std::process::exit(74);
                    }
                    std::process::exit(exit.code());
                }
                Err(error) => {
                    eprintln!("owe: {error}");
                    std::process::exit(74);
                }
            }
        }
        Err(error) => {
            eprintln!("owe: {error}\n{HELP}");
            std::process::exit(64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use absd_fs::{Attr, Error, OpenFlags};
    use absd_fsd::journal::Store;
    use absd_utils::owe::*;

    struct Fixture {
        data: Vec<u8>,
        closed: Option<u64>,
        fail_open: bool,
        fail_read: bool,
        fail_close: bool,
    }

    impl Fixture {
        fn new(data: Vec<u8>) -> Self {
            Self {
                data,
                closed: None,
                fail_open: false,
                fail_read: false,
                fail_close: false,
            }
        }
    }

    impl Store for Fixture {
        fn mkdir(&mut self, _: &[u8]) -> Result<(), Error> {
            Err(Error::Invalid)
        }
        fn open(&mut self, path: &[u8], flags: OpenFlags) -> Result<u64, Error> {
            assert_eq!(path, b"/var/log/journal-health");
            assert!(
                flags.read && !flags.write && !flags.create && !flags.create_new && !flags.truncate
            );
            if self.fail_open {
                Err(Error::Denied)
            } else {
                Ok(7)
            }
        }
        fn close(&mut self, handle: u64) -> Result<(), Error> {
            self.closed = Some(handle);
            if self.fail_close {
                Err(Error::Device(-110))
            } else {
                Ok(())
            }
        }
        fn fstat(&mut self, _: u64) -> Result<Attr, Error> {
            Err(Error::Invalid)
        }
        fn read_at(&mut self, handle: u64, offset: u64, output: &mut [u8]) -> Result<usize, Error> {
            assert_eq!(handle, 7);
            if self.fail_read {
                return Err(Error::Device(-110));
            }
            let offset = offset as usize;
            if offset >= self.data.len() {
                return Ok(0);
            }
            let count = output.len().min(self.data.len() - offset);
            output[..count].copy_from_slice(&self.data[offset..offset + count]);
            Ok(count)
        }
        fn write_at(&mut self, _: u64, _: u64, _: &[u8]) -> Result<usize, Error> {
            Err(Error::Invalid)
        }
        fn set_len(&mut self, _: u64, _: u64) -> Result<(), Error> {
            Err(Error::Invalid)
        }
        fn rename(&mut self, _: &[u8], _: &[u8], _: bool) -> Result<(), Error> {
            Err(Error::Invalid)
        }
        fn unlink(&mut self, _: &[u8]) -> Result<(), Error> {
            Err(Error::Invalid)
        }
        fn sync(&mut self) -> Result<(), Error> {
            Err(Error::Invalid)
        }
    }

    #[test]
    fn sample_read_is_bounded_and_closes() {
        let mut store = Fixture::new(vec![b'x'; MAX_HEALTH_BYTES]);
        assert_eq!(
            read_sample(&mut store).unwrap(),
            vec![b'x'; MAX_HEALTH_BYTES]
        );
        assert_eq!(store.closed, Some(7));
        let mut oversized = Fixture::new(vec![b'x'; MAX_HEALTH_BYTES + 1]);
        assert!(read_sample(&mut oversized).unwrap_err().contains("2048"));
        assert_eq!(oversized.closed, Some(7));
    }

    #[test]
    fn short_read_is_complete_and_close_is_attempted_after_read_failure() {
        let mut store = Fixture::new(b"short".to_vec());
        assert_eq!(read_sample(&mut store).unwrap(), b"short");
        assert_eq!(store.closed, Some(7));
        store.fail_read = true;
        let error = read_sample(&mut store).unwrap_err();
        assert!(error.contains("read journal-health"));
        assert_eq!(store.closed, Some(7));
    }

    #[test]
    fn open_and_close_failures_are_not_successful_samples() {
        let mut store = Fixture::new(Vec::new());
        store.fail_open = true;
        assert!(
            read_sample(&mut store)
                .unwrap_err()
                .contains("open journal-health")
        );
        assert_eq!(store.closed, None);
        let mut store = Fixture::new(b"sample".to_vec());
        store.fail_close = true;
        assert!(
            read_sample(&mut store)
                .unwrap_err()
                .contains("close journal-health")
        );
        assert_eq!(store.closed, Some(7));
    }

    #[test]
    fn invalid_trailing_data_is_handed_to_the_fail_closed_model() {
        let mut store = Fixture::new(b"journal boot=bad trailing".to_vec());
        let bytes = read_sample(&mut store).unwrap();
        assert_eq!(observe(&bytes, [1; 16], 9).state, State::Unknown);
    }

    #[test]
    fn deadline_expiry_does_not_issue_another_request() {
        let called = std::cell::Cell::new(false);
        let result = absd_fsd::journal_rpc::bounded_request(Vec::new(), 1000, 1000, |_, _| {
            called.set(true);
            Ok((0, Vec::new()))
        });
        assert_eq!(result, Err(-110));
        assert!(!called.get());
    }
}
