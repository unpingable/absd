//! Display labels (kernel docs/PROCESS-STARTUP.md "Display labels"): what a
//! parent declares about a child for the operator to read, like argv[0]. The
//! kernel bounds the bytes; it never verifies them. A label is not the
//! executable's identity and nothing may key policy on it.
pub const RECORD_BYTES: usize = 40;
pub const MAX: usize = 32;
/// `spawn_construct(0, 0, PROBE)` returns `V1` on a kernel that takes labels;
/// an older kernel refuses the nonzero third argument with -22.
pub const PROBE: u64 = 0x4c41_424c;
pub const V1: i64 = 0x4c41_424c_0001;
/// Process-record words 15..=19: length, then 32 zero-padded bytes.
pub const RECORD_WORD: usize = 15;

pub fn byte_allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-')
}

/// The record for an executable path: its last component, sent only when it
/// is already a valid label (1..=32 bytes from the allowed set). Anything
/// else gets no label: nothing is truncated or rewritten, and arguments are
/// never part of it (they are not in the path).
pub fn record_for_path(path: &[u8]) -> Option<[u8; RECORD_BYTES]> {
    let name = path.rsplit(|&byte| byte == b'/').next()?;
    if name.is_empty() || name.len() > MAX || !name.iter().all(|&byte| byte_allowed(byte)) {
        return None;
    }
    let mut record = [0u8; RECORD_BYTES];
    record[..8].copy_from_slice(&(name.len() as u64).to_le_bytes());
    record[8..8 + name.len()].copy_from_slice(name);
    Some(record)
}

/// Label words that are not the canonical record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Malformed;

/// The label in a process record's words 15..=19: Ok(None) when absent (all
/// zero, as from an older kernel), Err when the words are not canonical.
pub fn decode(record: &[u8]) -> Result<Option<&str>, Malformed> {
    let at = RECORD_WORD * 8;
    let words = record.get(at..at + RECORD_BYTES).ok_or(Malformed)?;
    let len = u64::from_le_bytes(words[..8].try_into().map_err(|_| Malformed)?);
    let body = &words[8..];
    if len == 0 {
        return if body.iter().all(|&byte| byte == 0) { Ok(None) } else { Err(Malformed) };
    }
    if len > MAX as u64 {
        return Err(Malformed);
    }
    let (name, padding) = body.split_at(len as usize);
    if !name.iter().all(|&byte| byte_allowed(byte)) || padding.iter().any(|&byte| byte != 0) {
        return Err(Malformed);
    }
    core::str::from_utf8(name).map(Some).map_err(|_| Malformed)
}

/// Ask once whether the kernel takes labels, then remember the answer in
/// `state` (0 not asked, 1 yes, 2 no). `probe` runs the capability query; an
/// older kernel's -22 (or anything other than V1) means no labels are sent.
pub fn negotiate(state: &core::sync::atomic::AtomicU8, probe: impl FnOnce() -> i64) -> bool {
    use core::sync::atomic::Ordering;
    match state.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let yes = probe() == V1;
            state.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
            yes
        }
    }
}
