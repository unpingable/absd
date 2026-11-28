#![cfg_attr(target_os = "absd", feature(restricted_std))]
//! Init-private read-only inspection of the one maintenance target. The
//! report, or the refusal, goes to the console and to
//! `absd_fsd::maintenance::REPORT` through the inspector's file server
//! channel, where the operator's sessions read it.

#[cfg(target_os = "absd")]
use absd_fsd::maintenance::{REPORT, decode, inspect, render};
#[cfg(target_os = "absd")]
use absd_runtime::{maintenance_handle, storage};

#[cfg(target_os = "absd")]
fn run() -> Result<String, String> {
    let target = maintenance_handle();
    if target == 0 {
        return Err("no-target".into());
    }
    let before =
        storage::maintenance_record(target).map_err(|error| format!("identity-error={error}"))?;
    let (identity, before_effects) =
        decode(&before).map_err(|_| "identity-malformed".to_string())?;
    let configured = option_env!("ABSD_MAINTENANCE_PRESERVE").unwrap_or("");
    let mut paths = Vec::new();
    for path in configured.split_ascii_whitespace() {
        if !path.starts_with('/') || paths.len() == 8 {
            return Err("usage".into());
        }
        paths.push(path.as_bytes().to_vec());
    }
    if paths.is_empty() {
        return Err("preservation-set-required".into());
    }
    let borrowed: Vec<&[u8]> = paths.iter().map(Vec::as_slice).collect();
    let before_writes = storage::device_writes();
    let before_flushes = storage::device_flushes();
    let device = storage::maintenance_device(target).map_err(|error| format!("layout={error:?}"))?;
    let report = inspect(device, identity, &borrowed, || {
        (
            storage::device_writes() - before_writes,
            storage::device_flushes() - before_flushes,
        )
    })
    .map_err(|error| format!("mount={error:?}"))?;
    let after =
        storage::maintenance_record(target).map_err(|error| format!("recheck-error={error}"))?;
    let (after_identity, after_effects) =
        decode(&after).map_err(|_| "recheck-malformed".to_string())?;
    if after_identity != report.identity {
        return Err("identity-changed".into());
    }
    let actual_effects = (
        after_effects.0 - before_effects.0,
        after_effects.1 - before_effects.1,
    );
    if actual_effects != (report.target_writes, report.target_flushes) {
        return Err("effect-accounting-mismatch".into());
    }
    let text = render(&report);
    print!("{text}");
    if actual_effects != (0, 0) {
        return Err("target-effects-not-zero".into());
    }
    Ok(text)
}

/// Leaves `text` where the operator's sessions read it. The export is
/// reported separately from the inspection: a report that could not be
/// written is still a report, printed above.
#[cfg(target_os = "absd")]
fn export(text: &str) -> Result<(), String> {
    let path = std::str::from_utf8(REPORT).map_err(|_| "report-path".to_string())?;
    std::fs::write(path, text.as_bytes()).map_err(|error| format!("{error}"))?;
    println!("ABSD_MAINTENANCE_EXPORTED path={path} bytes={}", text.len());
    Ok(())
}

#[cfg(target_os = "absd")]
fn main() {
    let (text, status) = match run() {
        Ok(text) => (text, 0),
        Err(reason) => {
            let line = format!("ABSD_MAINTENANCE_REFUSED v1 reason={reason}\n");
            print!("{line}");
            (line, 3)
        }
    };
    if let Err(reason) = export(&text) {
        println!("ABSD_MAINTENANCE_EXPORT_FAILED reason={reason}");
        std::process::exit(if status == 0 { 4 } else { status });
    }
    std::process::exit(status);
}

#[cfg(not(target_os = "absd"))]
fn main() {
    eprintln!("maintenance-inspector requires an ABSD maintenance target handle");
    std::process::exit(2);
}
