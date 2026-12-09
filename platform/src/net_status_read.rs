//! Shared bounded-byte acquisition used by the native command and host path cases.
use absd_fsd::net_status::{self as sample, Record, View};
use absd_fsd::recovery;
use std::io::{self, Read};
use std::path::Path;

pub struct Retained {
    pub record: Record,
    pub age: u64,
}

/// The two application network lines of `net-status`: where the policy in
/// force came from, and live grants against capacity. `None` for a sample
/// older than version 3, which says nothing of either.
// Unused by some includers of this file.
#[allow(dead_code)]
pub fn application_lines(record: &Record) -> Option<[String; 2]> {
    use absd_fsd::net_status::AppPolicy;
    let appnet = record.appnet?;
    let from = if appnet.generation == 0 {
        "configuration not generation-managed".to_string()
    } else {
        format!("configuration generation {}", appnet.generation)
    };
    let policy = match appnet.policy {
        AppPolicy::Default => format!("built-in interactive default (any name, ports 80 and 443), {from}"),
        AppPolicy::File => format!("/etc/net-access.conf, {from}"),
        AppPolicy::None => format!("no policy, {from}; every request refused; config migrate REV net-access installs the default"),
        AppPolicy::Invalid => format!("/etc/net-access.conf invalid, {from}; every request refused"),
    };
    Some([
        format!("application network: {policy}"),
        format!("application grants: {} live of {} at sample", appnet.live, appnet.capacity),
    ])
}

/// The acquisition's byte source. A byte limit alone is not a time deadline;
/// callers that need one supply a transport that bounds every operation.
pub trait ByteSource {
    fn read(&mut self, path: &Path, limit: usize) -> io::Result<Vec<u8>>;
    fn end(&mut self) -> u64;
}

// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
struct Files<F>(Option<F>);
impl<F: FnOnce() -> u64> ByteSource for Files<F> {
    fn read(&mut self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        let file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.take((limit + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized observation",
            ));
        }
        Ok(bytes)
    }
    fn end(&mut self) -> u64 {
        self.0.take().expect("one acquisition end")()
    }
}

fn current_recovery(
    source: &mut impl ByteSource,
    directory: &Path,
    boot: &[u8; 32],
) -> Result<u64, &'static str> {
    let name = Path::new(recovery::PROJECTION)
        .file_name()
        .expect("fixed recovery filename");
    let bytes = source
        .read(&directory.join(name), recovery::LEDGER_BYTES)
        .map_err(|_| "recovery_unavailable")?;
    if bytes.len() != recovery::LEDGER_BYTES {
        return Err("recovery_malformed");
    }
    let ledger = recovery::parse_ledger(&bytes)
        .filter(|ledger| ledger.seq != 0)
        .ok_or("recovery_malformed")?;
    if &ledger.boot != boot {
        return Err("recovery_wrong_boot");
    }
    Ok(ledger.seq)
}

pub fn acquire_from(
    source: &mut impl ByteSource,
    directory: &Path,
    boot: &[u8; 32],
    start: u64,
) -> Result<Retained, &'static str> {
    let before = current_recovery(source, directory, boot)?;
    let bytes = source
        .read(
            &directory.join(
                Path::new(sample::PATH)
                    .file_name()
                    .expect("fixed sample filename"),
            ),
            sample::BYTES,
        )
        .map_err(|_| "sample_unavailable")?;
    let record = Record::parse(&bytes).ok_or("sample_malformed")?;
    let after = current_recovery(source, directory, boot)?;
    if before != after {
        return Err("recovery_changed_during_acquisition");
    }
    let age = match record.bind(Some(boot), Some(after), start, source.end()) {
        View::Retained { age } => age,
        View::Stale => return Err("stale"),
        View::WrongBoot => return Err("wrong_boot"),
        View::MalformedInterval => return Err("invalid_interval"),
        _ => return Err("binding_unavailable"),
    };
    Ok(Retained { record, age })
}

/// Existing file-based API. This preserves byte and binding checks; its
/// ordinary std file I/O does not promise a transport deadline.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub fn acquire(
    directory: &Path,
    boot: &[u8; 32],
    start: u64,
    end: impl FnOnce() -> u64,
) -> Result<Retained, &'static str> {
    acquire_from(&mut Files(Some(end)), directory, boot, start)
}
